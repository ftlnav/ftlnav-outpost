use crate::{
    app::{App, Command, Job},
    config::Config,
    federation::{self, Exchange, Reply},
    operations, store,
};
use anyhow::{Context, Result, bail, ensure};
use ftlnav_spec::MAX_BODY_BYTES;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    os::unix::fs::{FileTypeExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    signal::unix::{SignalKind, signal},
    sync::{Mutex, Semaphore},
    task::JoinSet,
    time::{self, MissedTickBehavior},
};
use uuid::Uuid;

#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum Response {
    Error { error: String },
    Success { result: Value },
}

pub async fn call(root: &Path, command: Command) -> Result<Value> {
    store::check_directory(root)?;
    let mut stream = UnixStream::connect(root.join("admin.sock"))
        .await
        .context("Outpost service is unavailable")?;
    send(&mut stream, &command).await?;
    match time::timeout(Duration::from_secs(30), receive(&mut stream)).await?? {
        Response::Success { result } => Ok(result),
        Response::Error { error } => bail!(error),
    }
}

pub async fn run(layout: &ftlnav_ops::instance::Layout) -> Result<()> {
    let root = layout.state.as_path();
    let _lock = store::service_lock(root)?;
    operations::recover_transaction(root)?;
    crate::activation::recover_before_start(layout).await?;
    let config: Config = store::load_private(root, "instance.json")?;
    let socket = root.join("admin.sock");
    let listener = local_listener(&socket)?;
    let _socket = SocketCleanup(socket);
    let app = App::start(root, config).await?;
    let sync_secs = app.sync_secs();
    let app = Arc::new(Mutex::new(app));
    let local_clients = Arc::new(Semaphore::new(16));
    let mut sync_jobs = JoinSet::new();
    let mut pending = BTreeSet::new();
    let mut next_due = BTreeMap::<Uuid, (Instant, u32)>::new();
    let mut ticker = time::interval(Duration::from_secs(1));
    ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut terminate = signal(SignalKind::terminate())?;
    let interrupt = tokio::signal::ctrl_c();
    tokio::pin!(interrupt);
    loop {
        tokio::select! {
            _ = &mut interrupt => break,
            _ = terminate.recv() => break,
            accepted = listener.accept() => {
                let (stream, _) = accepted?;
                if let Ok(permit) = local_clients.clone().try_acquire_owned() {
                    let app = app.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        let _ = local_request(stream, app).await;
                    });
                }
            }
            _ = ticker.tick() => {
                let mut instance = app.lock().await;
                instance.reconcile().await;
                for id in instance.pair_ids() {
                    if pending.len() >= 4 { break; }
                    if pending.contains(&id) || next_due.get(&id).is_some_and(|(due, _)| *due > Instant::now()) {
                        continue;
                    }
                    match instance.job(id) {
                        Ok(Some(job)) => { pending.insert(id); sync_jobs.spawn(exchange(job)); }
                        Ok(None) => {},
                        Err(_) => { next_due.insert(id, (Instant::now() + Duration::from_secs(sync_secs), 0)); }
                    }
                }
            }
            Some(joined) = sync_jobs.join_next(), if !sync_jobs.is_empty() => {
                let (id, reply, terminal_sent) = joined.context("Hub sync task failed")?;
                pending.remove(&id);
                let failure = if reply.is_err() {
                    next_due.get(&id).map_or(1, |(_, previous)| previous.saturating_add(1))
                } else { 0 };
                let delay = if failure == 0 { sync_secs } else {
                    let jitter = u64::from(id.as_bytes()[0] % 4);
                    (sync_secs.saturating_mul(1u64 << failure.min(3)) + jitter).min(60)
                };
                next_due.insert(id, (Instant::now() + Duration::from_secs(delay), failure));
                app.lock().await.complete(id, reply, terminal_sent).await?;
            }
        }
    }
    sync_jobs.shutdown().await;
    app.lock().await.stop().await;
    Ok(())
}

async fn exchange(job: Job) -> (Uuid, Result<Reply>, bool) {
    let terminal_sent = matches!(&job.exchange, Exchange::Sync(_, body) if body.terminated);
    let response = federation::send(job.origin, job.ca, job.secret, job.exchange).await;
    (job.id, response, terminal_sent)
}

async fn local_request(mut stream: UnixStream, app: Arc<Mutex<App>>) -> Result<()> {
    use ftlnav_ops::local_admin::{self as api, Frame};
    let outcome = match api::receive(&mut stream).await {
        Ok(Frame::Read(request)) => {
            let observation = app.lock().await.snapshot(&request);
            match observation {
                Ok(view) => view.encode().await.map_err(anyhow::Error::msg),
                Err(code) => Err(anyhow::Error::msg(code)),
            }
        }
        Ok(Frame::Legacy(command)) => app.lock().await.admin(command).await,
        Err(code) => Err(anyhow::Error::msg(code)),
    };
    let response = match outcome {
        Ok(result) => Response::Success { result },
        Err(error) => Response::Error {
            error: error.to_string(),
        },
    };
    time::timeout(Duration::from_secs(3), send(&mut stream, &response)).await?
}

async fn send(stream: &mut UnixStream, value: &impl Serialize) -> Result<()> {
    let bytes = serde_json::to_vec(value)?;
    ensure!(
        bytes.len() <= MAX_BODY_BYTES,
        "local message exceeds size limit"
    );
    stream.write_all(&bytes).await?;
    stream.shutdown().await?;
    Ok(())
}

async fn receive<T: DeserializeOwned>(stream: &mut UnixStream) -> Result<T> {
    let mut bytes = Vec::new();
    stream
        .take((MAX_BODY_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .await?;
    ensure!(
        bytes.len() <= MAX_BODY_BYTES,
        "local message exceeds size limit"
    );
    serde_json::from_slice(&bytes).context("invalid local message")
}

fn local_listener(path: &Path) -> Result<UnixListener> {
    if let Ok(metadata) = std::fs::symlink_metadata(path) {
        ensure!(
            metadata.file_type().is_socket(),
            "existing admin path is not a socket"
        );
        std::fs::remove_file(path)?;
    }
    let listener = UnixListener::bind(path).context("bind protected local admin socket")?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

struct SocketCleanup(PathBuf);

impl Drop for SocketCleanup {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

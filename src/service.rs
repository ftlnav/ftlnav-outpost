use crate::{
    app::{App, Command, Job},
    config::Config,
    federation::{self, Exchange, Reply},
    operations, store,
};
use anyhow::{Context, Result, bail, ensure};
use ftlnav_ops::{
    command::CertificateAction,
    instance::Layout,
    local_admin::{self as api, Frame},
    local_admin_v2 as v2,
};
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

struct Shared {
    layout: Layout,
    app: Mutex<App>,
    coordinator: Mutex<v2::OperationCoordinator>,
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
    let shared = Arc::new(Shared {
        layout: layout.clone(),
        app: Mutex::new(app),
        coordinator: Mutex::new(v2::OperationCoordinator::open(root)),
    });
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
                    let shared = shared.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        let _ = local_request(stream, shared).await;
                    });
                }
            }
            _ = ticker.tick() => {
                let mut instance = shared.app.lock().await;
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
                shared.app.lock().await.complete(id, reply, terminal_sent).await?;
            }
        }
    }
    sync_jobs.shutdown().await;
    shared.app.lock().await.stop().await;
    Ok(())
}

async fn exchange(job: Job) -> (Uuid, Result<Reply>, bool) {
    let terminal_sent = matches!(&job.exchange, Exchange::Sync(_, body) if body.terminated);
    let response = federation::send(job.origin, job.ca, job.secret, job.exchange).await;
    (job.id, response, terminal_sent)
}

async fn local_request(mut stream: UnixStream, shared: Arc<Shared>) -> Result<()> {
    match api::receive(&mut stream).await {
        Ok(Frame::V2(request)) => {
            let envelope = handle_v2(&shared, request).await;
            let bytes = match envelope.encode() {
                Ok(bytes) => bytes,
                Err(err) => {
                    let fallback = v2::ResponseEnvelope::err(
                        envelope.request_id,
                        envelope.instance_id,
                        envelope.revision,
                        envelope.observed_at,
                        err,
                    );
                    serde_json::to_vec(&fallback)?
                }
            };
            time::timeout(Duration::from_secs(5), async {
                stream.write_all(&bytes).await?;
                stream.shutdown().await?;
                Ok::<(), anyhow::Error>(())
            })
            .await?
        }
        other => {
            let outcome = match other {
                Ok(Frame::Read(request)) => {
                    let observation = shared.app.lock().await.snapshot(&request);
                    match observation {
                        Ok(view) => view.encode().await.map_err(anyhow::Error::msg),
                        Err(code) => Err(anyhow::Error::msg(code)),
                    }
                }
                Ok(Frame::Legacy(command)) => shared.app.lock().await.admin(command).await,
                Ok(Frame::V2(_)) => unreachable!(),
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
    }
}

async fn handle_v2(shared: &Shared, request: v2::Request) -> v2::ResponseEnvelope {
    let (instance_id, revision) = {
        let app = shared.app.lock().await;
        (app.instance_id_string(), app.state_revision())
    };
    let observed_at = v2::now_utc();
    if let Err(err) = request.check_instance(v2::Product::Outpost, &instance_id) {
        return v2::ResponseEnvelope::err(
            request.request_id,
            instance_id,
            revision,
            observed_at,
            err,
        );
    }
    let result = dispatch_v2(shared, &request).await;
    let final_rev = shared.app.lock().await.state_revision();
    let final_obs = v2::now_utc();
    match result {
        Ok(value) => {
            v2::ResponseEnvelope::ok(request.request_id, instance_id, final_rev, final_obs, value)
        }
        Err(err) => {
            v2::ResponseEnvelope::err(request.request_id, instance_id, final_rev, final_obs, err)
        }
    }
}

async fn dispatch_v2(shared: &Shared, request: &v2::Request) -> Result<Value, v2::ErrorBody> {
    use crate::app::admin_v2::{
        CoreActionPayload, EndpointEditPayload, build_backup, domain_err, parse_params,
        parse_protocol, require_resource_uuid,
    };
    use v2::{
        Action, CommitOutcome, CommitParams, CommitReady, DeliveryParams, ErrorBody, ErrorCode,
        IdParams, ListParams, Method, OperationState, PlanParams,
    };

    match request.method {
        Method::Snapshot => {
            let list: ListParams = parse_params(&request.params)?;
            let offset = list.validate()? as u32;
            let v1_req = api::Request {
                operation: api::Operation::LocalSnapshot,
                version: api::VERSION,
                product: "outpost".into(),
                instance_id: request.instance_id.clone(),
                offset,
                limit: list.limit,
            };
            let obs = shared
                .app
                .lock()
                .await
                .snapshot(&v1_req)
                .map_err(|code| ErrorBody::new(ErrorCode::Unavailable, code))?;
            obs.encode()
                .await
                .map_err(|code| ErrorBody::new(ErrorCode::Unavailable, code))
        }
        Method::CoresCatalog => {
            operations::core(&shared.layout, operations::CoreAction::List, false)
                .await
                .map_err(domain_err)
        }
        Method::CertificatesStatus => {
            let leaves = shared.app.lock().await.certificate_leaves();
            let mut certificates = Vec::with_capacity(leaves.len());
            for (role, path) in leaves {
                certificates.push(api::certificate(role, &path).await);
            }
            let renewable = ftlnav_ops::certificate::Certificates::new(&shared.layout)
                .renewable()
                .unwrap_or(false);
            let beacon_layout = operations::beacon_layout(&shared.layout);
            let beacon_renewable = ftlnav_ops::certificate::Certificates::new(&beacon_layout)
                .renewable()
                .unwrap_or(false);
            let timer_next = match ftlnav_ops::lifecycle::Services::new(&shared.layout) {
                Ok(s) => s.renewal_status().await.ok().flatten(),
                Err(_) => None,
            };
            Ok(serde_json::json!({
                "certificates": certificates,
                "managed_renewable": renewable,
                "beacon_renewable": beacon_renewable,
                "next_scheduled_renewal": timer_next,
            }))
        }
        Method::LifecycleStatus => {
            let unit_status = match ftlnav_ops::lifecycle::Services::new(&shared.layout) {
                Ok(services) => services.status().await.ok(),
                Err(_) => None,
            };
            Ok(serde_json::json!({
                "service": "running",
                "pid": std::process::id(),
                "systemd": unit_status,
            }))
        }
        Method::OperationsGet => {
            let p: IdParams = parse_params(&request.params)?;
            let coord = shared.coordinator.lock().await;
            let op = coord
                .get_operation(&p.id)
                .ok_or_else(|| ErrorBody::new(ErrorCode::NotFound, "unknown operation"))?;
            serde_json::to_value(op)
                .map_err(|_| ErrorBody::new(ErrorCode::Unavailable, "encode operation failed"))
        }
        Method::OperationsList => {
            let query: ListParams = parse_params(&request.params)?;
            let items = shared.coordinator.lock().await.list_operations();
            let (page, next_cursor, total) = query.page(items)?;
            Ok(serde_json::json!({"items": page, "total": total, "next_cursor": next_cursor}))
        }
        Method::OperationsPlan => {
            let p: PlanParams = parse_params(&request.params)?;
            let (rev, digest, impact) = {
                let app = shared.app.lock().await;
                let rev = app.state_revision();
                let digest = app.config_digest();
                let impact = app.v2_plan(p.action, p.resource_id.as_deref(), &p.payload)?;
                (rev, digest, impact)
            };
            let mut coord = shared.coordinator.lock().await;
            let plan = coord.create_plan(&p, &rev, Some(&digest), impact, v2::now_unix())?;
            serde_json::to_value(plan)
                .map_err(|_| ErrorBody::new(ErrorCode::Unavailable, "encode plan failed"))
        }
        Method::OperationsCommit => {
            let p: CommitParams = parse_params(&request.params)?;
            let (current_rev, current_digest) = {
                let app = shared.app.lock().await;
                (app.state_revision(), app.config_digest())
            };
            let ticket = {
                let mut coord = shared.coordinator.lock().await;
                match coord.prepare_commit(
                    &p,
                    &current_rev,
                    Some(&current_digest),
                    v2::now_unix(),
                )? {
                    CommitReady::Replay(record) => {
                        return serde_json::to_value(record).map_err(|_| {
                            ErrorBody::new(ErrorCode::Unavailable, "encode operation failed")
                        });
                    }
                    CommitReady::Execute(ticket) => ticket,
                }
            };
            // Release app lock before calling operations::* / activation::* which
            // call back over admin.sock with Command::Reconfigure / Reload*.
            let exec: Result<Value, ErrorBody> = match ticket.action {
                Action::EndpointEdit => {
                    let id = require_resource_uuid(ticket.resource_id.as_deref())?;
                    let ep: EndpointEditPayload = parse_params(&ticket.payload)?;
                    let bind = ep
                        .bind
                        .as_deref()
                        .map(|s| {
                            s.parse::<std::net::SocketAddr>().map_err(|_| {
                                ErrorBody::new(ErrorCode::ValidationFailed, "invalid bind address")
                            })
                        })
                        .transpose()?;
                    operations::edit_endpoint(
                        &shared.layout,
                        id,
                        bind,
                        ep.label,
                        ep.advertise_host,
                        ep.advertise_port,
                        operations::Apply::edit(false, Some(current_digest.clone())),
                    )
                    .await
                    .map_err(domain_err)
                }
                Action::CoreUse => {
                    let cp: CoreActionPayload = parse_params(&ticket.payload)?;
                    let protocol = parse_protocol(&cp.protocol)?;
                    operations::core(
                        &shared.layout,
                        operations::CoreAction::Use {
                            protocol,
                            archive: cp.archive.map(PathBuf::from),
                            plan: false,
                            if_digest: Some(current_digest.clone()),
                        },
                        false,
                    )
                    .await
                    .map_err(domain_err)
                }
                Action::CoreRollback => {
                    let cp: CoreActionPayload = parse_params(&ticket.payload)?;
                    let protocol = parse_protocol(&cp.protocol)?;
                    operations::core(
                        &shared.layout,
                        operations::CoreAction::Rollback {
                            protocol,
                            plan: false,
                            if_digest: Some(current_digest.clone()),
                        },
                        false,
                    )
                    .await
                    .map_err(domain_err)
                }
                Action::CertificateRenew => {
                    let host = shared.app.lock().await.managed_tls_host();
                    crate::activation::certificate(
                        &shared.layout,
                        None,
                        CertificateAction::Renew,
                        None,
                        host.as_deref(),
                    )
                    .await
                    .map_err(domain_err)
                }
                Action::CertificateSchedule => {
                    let services =
                        ftlnav_ops::lifecycle::Services::new(&shared.layout).map_err(domain_err)?;
                    let timer = services.install_renewal().await.map_err(domain_err)?;
                    Ok(serde_json::json!({"timer": timer}))
                }
                Action::BeaconRenew => {
                    let host = shared.app.lock().await.beacon_hostname().ok_or_else(|| {
                        ErrorBody::new(ErrorCode::NotSupported, "managed Beacon not configured")
                    })?;
                    crate::activation::change(
                        &shared.layout,
                        None,
                        CertificateAction::Renew,
                        None,
                        &host,
                        true,
                    )
                    .await
                    .map_err(domain_err)
                }
                Action::BeaconSchedule => {
                    let beacon_layout = operations::beacon_layout(&shared.layout);
                    let renewable = ftlnav_ops::certificate::Certificates::new(&beacon_layout)
                        .renewable()
                        .map_err(domain_err)?;
                    if !renewable {
                        return Err(ErrorBody::new(
                            ErrorCode::NotSupported,
                            "Beacon certificate is externally managed",
                        ));
                    }
                    let services =
                        ftlnav_ops::lifecycle::Services::new(&shared.layout).map_err(domain_err)?;
                    let timer = services
                        .install_beacon_renewal()
                        .await
                        .map_err(domain_err)?;
                    Ok(serde_json::json!({"timer": timer}))
                }
                Action::BackupCreate => build_backup(&shared.layout),
                _ => {
                    let mut app = shared.app.lock().await;
                    app.v2_execute_in_app(
                        ticket.action,
                        ticket.resource_id.as_deref(),
                        &ticket.payload,
                    )
                    .await
                }
            };
            let rev_after = shared.app.lock().await.state_revision();
            let outcome = match exec {
                Ok(summary) => CommitOutcome {
                    state: OperationState::Succeeded,
                    revision_after: rev_after,
                    summary: Some(summary),
                    error: None,
                    delivery: None,
                },
                Err(err) => CommitOutcome {
                    state: OperationState::Failed,
                    revision_after: rev_after,
                    summary: None,
                    error: Some(err),
                    delivery: None,
                },
            };
            let mut coord = shared.coordinator.lock().await;
            let record = coord.record_outcome(&ticket, outcome, v2::now_unix())?;
            serde_json::to_value(record)
                .map_err(|_| ErrorBody::new(ErrorCode::Unavailable, "encode operation failed"))
        }
        Method::OperationsDelivery => {
            let p: DeliveryParams = parse_params(&request.params)?;
            let mut coord = shared.coordinator.lock().await;
            let delivered = coord.consume_delivery(&p, v2::now_unix())?;
            serde_json::to_value(delivered)
                .map_err(|_| ErrorBody::new(ErrorCode::Unavailable, "encode delivery failed"))
        }
        other => shared.app.lock().await.v2_read_sync(other, &request.params),
    }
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

//! Owns the proxy processes and their live authorizations. Outpost never implements the wire transport.

mod process;
mod reality;
mod tls;

pub use tls::check_reality_target;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use anyhow::{Context, Result, bail, ensure};
use axum::extract::{DefaultBodyLimit, State};
use axum::routing::post;
use axum::{Json, Router};
use ftlnav_spec::{EndpointHealth, ProxyCredential};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tokio::process::Child;
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::config::{EndpointConfig, EngineConfig};
use crate::store::{create_directory, private_write};

pub struct EngineFleet {
    slots: BTreeMap<Uuid, Slot>,
}

impl EngineFleet {
    #[cfg(test)]
    pub(crate) fn empty() -> Self {
        Self {
            slots: BTreeMap::new(),
        }
    }

    pub async fn start(
        root: &Path,
        endpoints: &[EndpointConfig],
        allow_reality: bool,
    ) -> Result<Self> {
        ensure!(
            cfg!(target_os = "linux"),
            "proxy engine supervision requires Linux"
        );
        let dir = root.join("engines");
        create_directory(&dir)?;
        let mut slots = BTreeMap::new();
        for endpoint in endpoints {
            ensure!(!slots.contains_key(&endpoint.id), "duplicate endpoint id");
            let mut slot = Slot::new(dir.join(endpoint.id.to_string()), endpoint.clone()).await?;
            if allow_reality || !matches!(endpoint.core, EngineConfig::XrayReality { .. }) {
                slot.start()
                    .await
                    .with_context(|| format!("could not start endpoint {}", endpoint.id))?;
            }
            slots.insert(endpoint.id, slot);
        }
        Ok(Self { slots })
    }

    pub async fn apply(
        &mut self,
        endpoint_id: Uuid,
        credentials: &[(Uuid, ProxyCredential)],
    ) -> Result<()> {
        let slot = self
            .slots
            .get_mut(&endpoint_id)
            .context("unknown engine endpoint")?;
        let result = slot.apply(credentials).await;
        if result.is_err() {
            // The API may have applied only part of the changed set. Uncertain state must not remain live.
            slot.stop().await?;
        }
        result
    }

    /// Replace exactly one owned process. All other slots, including their
    /// authenticators and process start times, stay untouched.
    pub async fn replace(&mut self, endpoint: EndpointConfig) -> Result<()> {
        let id = endpoint.id;
        let old = self.slots.get_mut(&id).context("unknown engine endpoint")?;
        let prior = old.endpoint.clone();
        old.stop().await?;
        let dir = old.dir.clone();
        let candidate = Slot::new(dir, endpoint).await;
        let mut candidate = match candidate {
            Ok(candidate) => candidate,
            Err(failure) => {
                old.endpoint = prior;
                if let Err(recovery) = async {
                    old.start().await?;
                    old.apply(&[]).await
                }
                .await
                {
                    let _ = old.stop().await;
                    bail!(
                        "target authenticator failed ({failure}); prior target could not recover ({recovery})"
                    );
                }
                bail!("target authenticator failed and prior target was restored: {failure}");
            }
        };
        let result = async {
            candidate.start().await?;
            candidate.apply(&[]).await
        }
        .await;
        if let Err(failure) = result {
            let _ = candidate.stop().await;
            // Reopen empty. The caller re-evaluates authorization after startup.
            old.endpoint = prior;
            if let Err(recovery) = async {
                old.start().await?;
                old.apply(&[]).await
            }
            .await
            {
                let _ = old.stop().await;
                bail!(
                    "target core failed ({failure}); prior target could not recover ({recovery})"
                );
            }
            bail!("target core failed and prior target was restored: {failure}");
        }
        self.slots.insert(id, candidate);
        Ok(())
    }

    pub fn health(&mut self, endpoint_id: Uuid) -> EndpointHealth {
        if self.slots.get_mut(&endpoint_id).is_some_and(Slot::alive) {
            EndpointHealth::Ready
        } else {
            EndpointHealth::Unavailable
        }
    }

    pub fn pid(&self, endpoint_id: Uuid) -> Option<u32> {
        self.slots
            .get(&endpoint_id)?
            .child
            .as_ref()
            .and_then(Child::id)
    }

    pub async fn stop_one(&mut self, endpoint_id: Uuid) -> Result<()> {
        self.slots
            .get_mut(&endpoint_id)
            .context("unknown engine endpoint")?
            .stop()
            .await
    }

    pub fn metrics(&self) -> Vec<serde_json::Value> {
        self.slots.values().map(|slot| {
            let pid = slot.child.as_ref().and_then(Child::id);
            let rss_kib = pid.and_then(|pid| {
                let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
                status.lines().find_map(|line| {
                    line.strip_prefix("VmRSS:")?.split_whitespace().next()?.parse::<u64>().ok()
                })
            });
            let cpu_ticks = pid.and_then(|pid| {
                let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
                let (_, fields) = stat.rsplit_once(") ")?;
                let mut fields = fields.split_whitespace().skip(11);
                let user = fields.next()?.parse::<u64>().ok()?;
                let system = fields.next()?.parse::<u64>().ok()?;
                user.checked_add(system)
            });
            json!({"endpoint_id": slot.endpoint.id, "pid": pid, "rss_kib": rss_kib, "cpu_ticks": cpu_ticks})
        }).collect()
    }

    pub async fn shutdown(&mut self) {
        for slot in self.slots.values_mut() {
            let _ = slot.stop().await;
        }
    }
}

pub async fn check_endpoint(endpoint: &EndpointConfig) -> Result<()> {
    check_endpoint_material(endpoint, true).await
}

pub async fn check_endpoint_without_target(endpoint: &EndpointConfig) -> Result<()> {
    check_endpoint_material(endpoint, false).await
}

async fn check_endpoint_material(endpoint: &EndpointConfig, probe: bool) -> Result<()> {
    tls::validate_material(endpoint, probe).await?;
    let mut program = process::command(endpoint_executable(endpoint), None);
    program.arg("version");
    process::checked_output(program, None, "proxy core version check").await?;
    Ok(())
}

fn endpoint_executable(endpoint: &EndpointConfig) -> &Path {
    match &endpoint.core {
        EngineConfig::Hysteria2 { executable, .. }
        | EngineConfig::XrayReality { executable, .. } => executable,
    }
}

struct Slot {
    dir: PathBuf,
    endpoint: EndpointConfig,
    child: Option<Child>,
    live: Live,
}

enum Live {
    Hysteria(HysteriaAuth),
    Reality(BTreeMap<Uuid, Uuid>),
}

impl Slot {
    async fn new(dir: PathBuf, endpoint: EndpointConfig) -> Result<Self> {
        create_directory(&dir)?;
        let dir = dir
            .canonicalize()
            .context("resolve engine working directory")?;
        let live = match &endpoint.core {
            EngineConfig::Hysteria2 { .. } => Live::Hysteria(HysteriaAuth::new().await?),
            EngineConfig::XrayReality { .. } => Live::Reality(BTreeMap::new()),
        };
        Ok(Self {
            dir,
            endpoint,
            child: None,
            live,
        })
    }

    async fn start(&mut self) -> Result<()> {
        tls::validate_material(&self.endpoint, false).await?;
        let bind = self.endpoint.bind;
        let executable = endpoint_executable(&self.endpoint);
        let mut command = process::command(executable, Some(&self.dir));
        let udp = match (&self.endpoint.core, &mut self.live) {
            (
                EngineConfig::Hysteria2 {
                    certificate,
                    key,
                    server_name,
                    ..
                },
                Live::Hysteria(auth),
            ) => {
                std::net::UdpSocket::bind(bind)
                    .context("Hysteria UDP bind address is unavailable")?;
                ensure!(
                    !auth.task.is_finished(),
                    "Hysteria local authenticator exited"
                );
                let data = json!({
                    "listen": bind.to_string(),
                    "tls": {"cert": certificate, "key": key, "sniGuard": "strict"},
                    "auth": {"type": "http", "http": {"url": &auth.url}},
                });
                ensure!(!server_name.is_empty(), "Hysteria server name is required");
                private_write(&self.dir, "core.json", &serde_json::to_vec(&data)?)?;
                command.args(["server", "--config", "core.json"]);
                true
            }
            (
                EngineConfig::XrayReality {
                    target,
                    server_name,
                    private_key,
                    short_id,
                    ..
                },
                Live::Reality(users),
            ) => {
                std::net::TcpListener::bind(bind)
                    .context("Xray TCP bind address is unavailable")?;
                reality::clear_socket(&self.dir)?;
                let data = reality::config(bind, target, server_name, &private_key.0, short_id);
                private_write(&self.dir, "core.json", &serde_json::to_vec(&data)?)?;
                let mut check = process::command(executable, Some(&self.dir));
                check.args(["run", "-test", "-config", "core.json"]);
                process::checked_output(check, None, "Xray config validation").await?;
                command.args(["run", "-config", "core.json"]);
                users.clear();
                false
            }
            _ => bail!("wrong engine bound to endpoint"),
        };

        let mut child = command.spawn().context("spawn owned proxy core")?;
        let startup = async {
            process::wait_until_listening(&mut child, bind.port(), udp).await?;
            if !udp {
                reality::assert_count(executable, &self.dir, 0).await?;
            }
            Ok(())
        }
        .await;
        if startup.is_ok() {
            self.child = Some(child);
        } else {
            process::terminate(&mut child).await?;
        }
        startup
    }

    async fn apply(&mut self, credentials: &[(Uuid, ProxyCredential)]) -> Result<()> {
        if let Live::Hysteria(auth) = &self.live {
            auth.update(credentials)?;
        }
        if !self.alive() {
            self.child.take();
            self.start().await?;
        }
        if let Live::Reality(users) = &mut self.live {
            reality::update(
                endpoint_executable(&self.endpoint),
                &self.dir,
                self.endpoint.bind,
                users,
                credentials,
            )
            .await?;
        }
        ensure!(
            self.alive(),
            "proxy core exited during authorization update"
        );
        Ok(())
    }

    fn alive(&mut self) -> bool {
        if matches!(&self.live, Live::Hysteria(auth) if auth.task.is_finished()) {
            return false;
        }
        self.child
            .as_mut()
            .is_some_and(|child| matches!(child.try_wait(), Ok(None)))
    }

    async fn stop(&mut self) -> Result<()> {
        let reset = match &mut self.live {
            Live::Reality(users) => {
                users.clear();
                Ok(())
            }
            Live::Hysteria(auth) => auth.update(&[]),
        };
        if let Some(child) = &mut self.child {
            process::terminate(child).await?;
            self.child.take();
        }
        reset
    }
}

type Passwords = Arc<RwLock<Vec<(Uuid, [u8; 32])>>>;

struct HysteriaAuth {
    url: String,
    passwords: Passwords,
    task: JoinHandle<()>,
}

impl HysteriaAuth {
    async fn new() -> Result<Self> {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
        let path = format!("/auth/{}", Uuid::new_v4());
        let url = format!("http://{}{}", listener.local_addr()?, path);
        let passwords = Passwords::default();
        let router = Router::new()
            .route(&path, post(authorize))
            .layer(DefaultBodyLimit::max(4096))
            .with_state(passwords.clone());
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        Ok(Self {
            url,
            passwords,
            task,
        })
    }

    fn update(&self, credentials: &[(Uuid, ProxyCredential)]) -> Result<()> {
        let mut seen = BTreeSet::new();
        let mut identifiers = BTreeSet::new();
        let mut next = Vec::with_capacity(credentials.len());
        for (id, credential) in credentials {
            let ProxyCredential::Hysteria2 { password } = credential else {
                bail!("wrong credential protocol for Hysteria endpoint");
            };
            ensure!(
                !password.0.is_empty() && password.0.len() <= 128,
                "invalid Hysteria credential"
            );
            let digest: [u8; 32] = Sha256::digest(password.0.as_bytes()).into();
            ensure!(
                seen.insert(digest) && identifiers.insert(*id),
                "duplicate Hysteria credential"
            );
            next.push((*id, digest));
        }
        *self
            .passwords
            .write()
            .map_err(|_| anyhow::anyhow!("Hysteria authenticator state unavailable"))? = next;
        Ok(())
    }
}

impl Drop for HysteriaAuth {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[derive(Deserialize)]
struct AuthRequest {
    auth: String,
}

async fn authorize(
    State(passwords): State<Passwords>,
    Json(request): Json<AuthRequest>,
) -> Json<serde_json::Value> {
    let candidate = Sha256::digest(request.auth.as_bytes());
    let mut matched = None;
    if let Ok(entries) = passwords.read() {
        for (id, digest) in entries.iter() {
            if bool::from(digest.as_slice().ct_eq(candidate.as_slice())) {
                matched = Some(*id);
            }
        }
    }
    Json(match matched {
        Some(id) => json!({"ok": true, "id": id}),
        None => json!({"ok": false, "id": ""}),
    })
}

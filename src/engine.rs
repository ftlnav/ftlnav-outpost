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
use crate::live_flows::{LiveFlowHub, spawn_core_pipe_drain};
use crate::store::{create_directory, private_write};
use std::process::Stdio;

#[derive(Clone, Debug)]
pub struct TelemetryTarget {
    pub endpoint_id: Uuid,
    pub protocol: &'static str,
    pub counter_epoch: u64,
    pub alive: bool,
    pub source: TelemetrySource,
}

#[derive(Clone, Debug)]
pub enum TelemetrySource {
    Hysteria2 { url: String, secret: String },
    Xray { dir: PathBuf },
}

pub struct EngineFleet {
    slots: BTreeMap<Uuid, Slot>,
    live_flows: Arc<LiveFlowHub>,
}

impl EngineFleet {
    #[cfg(test)]
    pub(crate) fn empty() -> Self {
        Self {
            slots: BTreeMap::new(),
            live_flows: LiveFlowHub::new(
                ftlnav_ops::local_admin_v2::LiveFlowMode::OnDemand,
                300,
                true,
            ),
        }
    }

    pub async fn start(
        root: &Path,
        endpoints: &[EndpointConfig],
        allow_reality: bool,
        live_flows: Arc<LiveFlowHub>,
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
            let mut slot = Slot::new(
                dir.join(endpoint.id.to_string()),
                endpoint.clone(),
                Arc::clone(&live_flows),
            )
            .await?;
            if allow_reality || !matches!(endpoint.core, EngineConfig::XrayReality { .. }) {
                slot.start()
                    .await
                    .with_context(|| format!("could not start endpoint {}", endpoint.id))?;
            }
            slots.insert(endpoint.id, slot);
        }
        Ok(Self { slots, live_flows })
    }

    pub fn live_flow_capabilities(&self) -> ftlnav_ops::local_admin_v2::LiveFlowCapabilities {
        self.live_flows.capabilities_with_geo()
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
        let next_epoch = old.counter_epoch;
        let candidate = Slot::new(dir, endpoint, Arc::clone(&self.live_flows)).await;
        let mut candidate = match candidate {
            Ok(mut candidate) => {
                candidate.counter_epoch = next_epoch;
                candidate
            }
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

    pub fn telemetry_targets(&mut self) -> Vec<TelemetryTarget> {
        self.slots
            .values_mut()
            .filter_map(|slot| {
                let alive = slot.alive();
                let (protocol, source) = match &slot.live {
                    Live::Hysteria {
                        stats_url: Some(url),
                        stats_secret: Some(secret),
                        ..
                    } => (
                        "hysteria2",
                        TelemetrySource::Hysteria2 {
                            url: url.clone(),
                            secret: secret.clone(),
                        },
                    ),
                    Live::Hysteria { .. } => return None,
                    Live::Reality(_) => (
                        "vless_reality",
                        TelemetrySource::Xray {
                            dir: slot.dir.clone(),
                        },
                    ),
                };
                Some(TelemetryTarget {
                    endpoint_id: slot.endpoint.id,
                    protocol,
                    counter_epoch: slot.counter_epoch,
                    alive,
                    source,
                })
            })
            .collect()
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
    counter_epoch: u64,
    live: Live,
    live_flows: Arc<LiveFlowHub>,
    pipe_tasks: Vec<JoinHandle<()>>,
}

enum Live {
    Hysteria {
        auth: HysteriaAuth,
        stats_url: Option<String>,
        stats_secret: Option<String>,
    },
    Reality(BTreeMap<Uuid, Uuid>),
}

fn generate_stats_secret() -> Result<String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|_| anyhow::anyhow!("system randomness unavailable"))?;
    Ok(hex::encode(bytes))
}

fn reserve_loopback_port() -> Result<u16> {
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .context("reserve loopback port for Hysteria trafficStats")?;
    Ok(listener.local_addr()?.port())
}

impl Slot {
    async fn new(
        dir: PathBuf,
        endpoint: EndpointConfig,
        live_flows: Arc<LiveFlowHub>,
    ) -> Result<Self> {
        create_directory(&dir)?;
        let dir = dir
            .canonicalize()
            .context("resolve engine working directory")?;
        let live = match &endpoint.core {
            EngineConfig::Hysteria2 { .. } => Live::Hysteria {
                auth: HysteriaAuth::new().await?,
                stats_url: None,
                stats_secret: None,
            },
            EngineConfig::XrayReality { .. } => Live::Reality(BTreeMap::new()),
        };
        Ok(Self {
            dir,
            endpoint,
            child: None,
            counter_epoch: 0,
            live,
            live_flows,
            pipe_tasks: Vec::new(),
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
                Live::Hysteria {
                    auth,
                    stats_url,
                    stats_secret,
                },
            ) => {
                std::net::UdpSocket::bind(bind)
                    .context("Hysteria UDP bind address is unavailable")?;
                ensure!(
                    !auth.task.is_finished(),
                    "Hysteria local authenticator exited"
                );
                let stats_port = reserve_loopback_port()?;
                let secret = generate_stats_secret()?;
                let listen_addr = format!("127.0.0.1:{stats_port}");
                let data = json!({
                    "listen": bind.to_string(),
                    "tls": {"cert": certificate, "key": key, "sniGuard": "strict"},
                    "auth": {"type": "http", "http": {"url": &auth.url}},
                    "trafficStats": {
                        "listen": listen_addr,
                        "secret": &secret,
                    },
                });
                ensure!(!server_name.is_empty(), "Hysteria server name is required");
                private_write(&self.dir, "core.json", &serde_json::to_vec(&data)?)?;
                *stats_url = Some(format!("http://127.0.0.1:{stats_port}/traffic"));
                *stats_secret = Some(secret);
                command
                    .env("HYSTERIA_LOG_FORMAT", "json")
                    .env("HYSTERIA_LOG_LEVEL", "debug")
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .args([
                        "server",
                        "--disable-update-check",
                        "--log-format",
                        "json",
                        "--log-level",
                        "debug",
                        "--config",
                        "core.json",
                    ]);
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
                command.stdout(Stdio::piped()).stderr(Stdio::piped()).args([
                    "run",
                    "-config",
                    "core.json",
                ]);
                users.clear();
                false
            }
            _ => bail!("wrong engine bound to endpoint"),
        };

        for task in self.pipe_tasks.drain(..) {
            task.abort();
        }
        let mut child = command.spawn().context("spawn owned proxy core")?;
        let proto = if udp { "hysteria2" } else { "vless_reality" };
        if let Some(stdout) = child.stdout.take() {
            self.pipe_tasks.push(spawn_core_pipe_drain(
                stdout,
                Arc::clone(&self.live_flows),
                self.endpoint.id,
                proto,
            ));
        }
        if let Some(stderr) = child.stderr.take() {
            self.pipe_tasks.push(spawn_core_pipe_drain(
                stderr,
                Arc::clone(&self.live_flows),
                self.endpoint.id,
                proto,
            ));
        }
        let startup = async {
            process::wait_until_listening(&mut child, bind.port(), udp).await?;
            if !udp {
                reality::assert_count(executable, &self.dir, 0).await?;
            }
            Ok(())
        }
        .await;
        if startup.is_ok() {
            self.counter_epoch = self.counter_epoch.saturating_add(1);
            self.child = Some(child);
        } else {
            process::terminate(&mut child).await?;
        }
        startup
    }

    async fn apply(&mut self, credentials: &[(Uuid, ProxyCredential)]) -> Result<()> {
        if let Live::Hysteria { auth, .. } = &self.live {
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
        if matches!(&self.live, Live::Hysteria { auth, .. } if auth.task.is_finished()) {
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
            Live::Hysteria { auth, .. } => auth.update(&[]),
        };
        for task in self.pipe_tasks.drain(..) {
            task.abort();
        }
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

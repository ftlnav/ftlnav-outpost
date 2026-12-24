pub(crate) mod admin_v2;
mod reload;
mod snapshot;

use crate::{
    beacon::Beacon,
    config::{Config, EngineConfig},
    engine::EngineFleet,
    federation::{self, Exchange, Pair, Reply, State, now},
    store::{self, Database},
};
use anyhow::{Context, Result, ensure};
use ftlnav_spec::*;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use uuid::Uuid;

#[derive(Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
#[allow(clippy::large_enum_variant)]
pub enum Command {
    Status,
    Endpoints,
    List,
    Reconfigure {
        expected_digest: String,
        target: Uuid,
        next: Config,
    },
    ReloadBeacon,
    ReloadHysteria,
    Join {
        origin: String,
        hub_id: Uuid,
        invitation: Secret,
        ca_file: Option<PathBuf>,
    },
    Grant {
        id: Uuid,
        endpoints: Vec<Uuid>,
        quota: u32,
        ttl_secs: u64,
    },
    Revoke {
        id: Uuid,
    },
}

pub struct App {
    config: Config,
    store: Database,
    state: State,
    engines: EngineFleet,
    beacon: Option<Beacon>,
    ready: BTreeMap<Uuid, EndpointHealth>,
    quarantined: BTreeSet<Uuid>,
    retired_authorizations: BTreeMap<Uuid, BTreeSet<Uuid>>,
}

pub struct TelemetryPushJob {
    pub local_id: Uuid,
    pub pair_id: Uuid,
    pub grant_id: Uuid,
    pub outpost_instance_id: String,
    pub origin: String,
    pub ca: Option<PathBuf>,
    pub secret: Secret,
    pub allowed_endpoints: BTreeSet<String>,
    pub allowed_authz: BTreeSet<String>,
}

pub struct Job {
    pub id: Uuid,
    pub origin: String,
    pub ca: Option<PathBuf>,
    pub secret: Secret,
    pub exchange: Exchange,
}

impl App {
    pub async fn start(
        root: &Path,
        config: Config,
        live_flows: std::sync::Arc<crate::live_flows::LiveFlowHub>,
    ) -> Result<Self> {
        let (mut store, mut state, fresh): (_, State, _) = Database::open(root)?;
        let journal = root.join("revoked-pairs.json");
        if journal.exists() {
            let revoked: BTreeSet<Uuid> = store::load_private(root, "revoked-pairs.json")?;
            state.locally_revoked.extend(revoked);
        }
        let journal = root.join("revoked-authorizations.json");
        let retired_authorizations: BTreeMap<Uuid, BTreeSet<Uuid>> = if journal.exists() {
            store::load_private(root, "revoked-authorizations.json")?
        } else {
            BTreeMap::new()
        };
        for (id, pair) in &mut state.pairs {
            if state.locally_revoked.contains(id) {
                pair.local_revoke = true;
            }
            if !fresh {
                pair.clear_unverified_state();
            }
            if let Some(ids) = retired_authorizations.get(id) {
                pair.terminal_ids.extend(ids);
                for revoked in ids {
                    if let Some(entry) = pair.entries.get_mut(revoked) {
                        entry.terminal = true;
                        entry.credential = None;
                    }
                }
            }
        }
        if !fresh {
            store.write(&state)?;
        }
        let beacon = match &config.beacon {
            Some(config) => match Beacon::start(config).await {
                Ok(listener) => Some(listener),
                Err(error) => {
                    eprintln!("managed Beacon unavailable, REALITY disabled: {error}");
                    None
                }
            },
            None => None,
        };
        let engines = EngineFleet::start(
            root,
            &config.endpoints,
            config.beacon.is_none() || beacon.is_some(),
            live_flows,
        )
        .await?;
        let mut app = Self {
            config,
            store,
            state,
            engines,
            beacon,
            ready: BTreeMap::new(),
            quarantined: BTreeSet::new(),
            retired_authorizations,
        };
        app.reconcile().await;
        Ok(app)
    }

    pub(crate) fn update_live_flow_config(
        &mut self,
        root: &Path,
        mode: ftlnav_ops::local_admin_v2::LiveFlowMode,
        grace_secs: Option<u64>,
        clear_on_idle: Option<bool>,
    ) -> Result<()> {
        self.config.live_flow_mode = mode;
        if let Some(secs) = grace_secs {
            self.config.live_flow_grace_secs = crate::live_flows::clamp_grace_secs(secs);
        }
        if let Some(clear) = clear_on_idle {
            self.config.live_flow_clear_on_idle = clear;
        }
        let bytes = serde_json::to_vec_pretty(&self.config)?;
        store::private_write(root, "instance.json", &bytes)?;
        Ok(())
    }

    pub fn telemetry_collection_context(
        &mut self,
    ) -> (
        String,
        Vec<crate::engine::TelemetryTarget>,
        BTreeMap<Uuid, BTreeSet<String>>,
    ) {
        let instant = now();
        let targets = self.engines.telemetry_targets();
        let mut active_authz: BTreeMap<Uuid, BTreeSet<String>> = BTreeMap::new();
        for pair in self.state.pairs.values() {
            for entry in pair.entries.values() {
                if pair.usable(entry, instant) {
                    active_authz
                        .entry(entry.desired.endpoint_id)
                        .or_default()
                        .insert(entry.desired.authz_id.to_string());
                }
            }
        }
        (self.config.instance_id.to_string(), targets, active_authz)
    }

    #[allow(clippy::type_complexity)]
    pub fn endpoint_geo_context(
        &self,
    ) -> (
        Vec<(u16, String, &'static str)>,
        Option<(String, u16)>,
        Option<ftlnav_ops::local_admin_v2::GeoPoint>,
    ) {
        let mut bind_ports = Vec::with_capacity(self.config.endpoints.len());
        let mut first_adv: Option<(String, u16)> = None;
        for ep in &self.config.endpoints {
            let proto = match ep.core {
                EngineConfig::Hysteria2 { .. } => "hysteria2",
                EngineConfig::XrayReality { .. } => "vless_reality",
            };
            bind_ports.push((ep.bind.port(), ep.id.to_string(), proto));
            if first_adv.is_none() && !ep.advertise_host.trim().is_empty() {
                first_adv = Some((ep.advertise_host.clone(), ep.advertise_port));
            }
        }
        (bind_ports, first_adv, self.config.geo_location.clone())
    }

    pub fn telemetry_push_jobs(&self, now_ts: i64) -> Vec<TelemetryPushJob> {
        let outpost_instance_id = self.config.instance_id.to_string();
        let tombstone_secs = ftlnav_ops::telemetry::TOMBSTONE_WINDOW_SECS;
        let mut jobs = Vec::new();
        for (&local_id, pair) in &self.state.pairs {
            if pair.local_revoke || !pair.remote_approved {
                continue;
            }
            let Some(remote) = pair.remote.as_ref() else {
                continue;
            };
            if remote.status != PairState::Active {
                continue;
            }
            let Some(grant) = pair.grant.as_ref() else {
                continue;
            };
            if !grant.enabled || grant.expires_at <= now_ts {
                continue;
            }
            let allowed_endpoints: BTreeSet<String> = grant
                .allowed_endpoint_ids
                .iter()
                .map(ToString::to_string)
                .collect();
            if allowed_endpoints.is_empty() {
                continue;
            }
            let mut allowed_authz = BTreeSet::new();
            for entry in pair.entries.values() {
                if !grant
                    .allowed_endpoint_ids
                    .contains(&entry.desired.endpoint_id)
                {
                    continue;
                }
                let active = pair.usable(entry, now_ts);
                let in_tombstone = entry
                    .terminated_at
                    .is_some_and(|t| now_ts.saturating_sub(t) <= tombstone_secs);
                if active || in_tombstone {
                    allowed_authz.insert(entry.desired.authz_id.to_string());
                }
            }
            if allowed_authz.is_empty() {
                continue;
            }
            jobs.push(TelemetryPushJob {
                local_id,
                pair_id: remote.pair_id,
                grant_id: grant.grant_id,
                outpost_instance_id: outpost_instance_id.clone(),
                origin: pair.origin.clone(),
                ca: pair.ca_file.clone(),
                secret: pair.token.clone(),
                allowed_endpoints,
                allowed_authz,
            });
        }
        jobs
    }

    pub fn sync_secs(&self) -> u64 {
        self.config.sync_secs
    }

    pub async fn stop(&mut self) {
        self.engines.shutdown().await;
        if let Some(beacon) = &mut self.beacon {
            beacon.stop();
        }
    }

    fn save(&mut self) -> Result<()> {
        self.store.write(&self.state)
    }

    fn state_summary(id: Uuid, pair: &Pair) -> Value {
        json!({
            "local_id": id, "hub_id": pair.hub_id, "origin": pair.origin,
            "pair_id": pair.remote.as_ref().map(|value| value.pair_id),
            "status": if pair.local_revoke { PairState::Revoked } else {
                pair.remote.as_ref().map(|value| value.status).unwrap_or(PairState::Pending)
            },
            "comparison_code": pair.remote.as_ref().map(|value| value.comparison_code.as_str()),
            "grant": pair.grant, "local_revoke": pair.local_revoke, "remote_termination_confirmed": pair.proven_termination,
            "desired_revision": pair.acknowledged_revision, "last_contact": pair.last_contact, "error": pair.error,
        })
    }

    pub async fn admin(&mut self, request: Command) -> Result<Value> {
        match request {
            Command::ReloadHysteria => self.reload_hysteria().await,
            Command::ReloadBeacon => {
                let config = self
                    .config
                    .beacon
                    .as_ref()
                    .context("managed Beacon is not configured")?;
                if let Some(beacon) = self.beacon.as_ref().filter(|beacon| beacon.alive()) {
                    beacon.reload(config).await?;
                } else {
                    self.beacon = Some(Beacon::start(config).await?);
                    // Slot::apply starts a dormant process, then installs the
                    // currently effective credentials. Verify the result.
                    self.reconcile().await;
                    for endpoint in &self.config.endpoints {
                        if matches!(endpoint.core, EngineConfig::XrayReality { .. }) {
                            ensure!(
                                self.ready.get(&endpoint.id) == Some(&EndpointHealth::Ready),
                                "REALITY unavailable after Beacon recovery"
                            );
                        }
                    }
                }
                Ok(json!({"beacon":"reloaded","target_restarted":false,"neighbor_restarted":false}))
            }
            Command::Status => {
                let instant = now();
                let enabled = self
                    .state
                    .pairs
                    .values()
                    .map(|pair| {
                        pair.entries
                            .values()
                            .filter(|entry| pair.usable(entry, instant))
                            .count()
                    })
                    .sum::<usize>();
                Ok(
                    json!({ "instance_id": self.config.instance_id, "name": self.config.name,
                    "endpoint_count": self.config.endpoints.len(), "pair_count": self.state.pairs.len(),
                    "usable_authorizations": enabled, "endpoints": self.endpoints(),
                    "core_processes": self.engines.metrics(), "service": "running",
                    "beacon":self.config.beacon.as_ref().map(|config| json!({
                        "mode":"managed","hostname":config.hostname,"bind":config.bind,
                        "status": if self.beacon.as_ref().is_some_and(Beacon::alive) {"ready"} else {"unavailable"}
                    })).unwrap_or_else(|| json!({"mode":"external_or_off","status":"not_supported"})) }),
                )
            }
            Command::Endpoints => Ok(json!(self.endpoints())),
            Command::List => Ok(json!(
                self.state
                    .pairs
                    .iter()
                    .map(|(id, pair)| Self::state_summary(*id, pair))
                    .collect::<Vec<_>>()
            )),
            Command::Reconfigure {
                expected_digest,
                target,
                next,
            } => self.reconfigure(expected_digest, target, next).await,
            Command::Join {
                origin,
                hub_id,
                invitation,
                ca_file,
            } => {
                let origin = federation::canonical_origin(&origin)?;
                let ca_file = ca_file
                    .map(std::fs::canonicalize)
                    .transpose()
                    .context("resolve explicit CA file")?;
                if let Some((id, pair)) = self.state.pairs.iter().find(|(_, pair)| {
                    pair.hub_id == hub_id
                        && pair.origin == origin
                        && !pair.local_revoke
                        && pair.invitation.as_ref() == Some(&invitation)
                }) {
                    return Ok(Self::state_summary(*id, pair));
                }
                ensure!(self.state.pairs.len() < 64, "local pairing limit reached");
                let id = Uuid::new_v4();
                let pair = Pair::new(origin, hub_id, invitation, ca_file)?;
                let summary = Self::state_summary(id, &pair);
                self.state.pairs.insert(id, pair);
                if let Err(error) = self.save() {
                    self.state.pairs.remove(&id);
                    return Err(error);
                }
                Ok(summary)
            }
            Command::Grant {
                id,
                mut endpoints,
                quota,
                ttl_secs,
            } => {
                ensure!(
                    quota > 0 && quota <= 1024 && (1..=31_536_000).contains(&ttl_secs),
                    "invalid quota or grant lifetime"
                );
                endpoints.sort_unstable();
                endpoints.dedup();
                ensure!(
                    !endpoints.is_empty()
                        && endpoints.iter().all(|id| {
                            self.config
                                .endpoints
                                .iter()
                                .any(|endpoint| endpoint.id == *id)
                        }),
                    "grant must name configured endpoint IDs"
                );
                let pair = self
                    .state
                    .pairs
                    .get_mut(&id)
                    .context("unknown local pairing ID")?;
                ensure!(!pair.local_revoke, "pair was locally revoked");
                let remote = pair
                    .remote
                    .as_ref()
                    .context("wait for the Hub to recognize the invitation")?;
                ensure!(
                    !matches!(
                        remote.status,
                        PairState::Revoked | PairState::Expired | PairState::Cancelled
                    ),
                    "pair is terminal"
                );
                let grant_id = pair
                    .grant
                    .as_ref()
                    .map(|grant| grant.grant_id)
                    .unwrap_or_else(Uuid::new_v4);
                let revision = pair
                    .grant
                    .as_ref()
                    .map(|grant| grant.revision)
                    .unwrap_or(0)
                    .checked_add(1)
                    .context("grant revision exhausted")?;
                let old_grant = pair.grant.replace(Grant {
                    grant_id,
                    revision,
                    pair_id: remote.pair_id,
                    allowed_endpoint_ids: endpoints,
                    max_authorizations: quota,
                    expires_at: now().saturating_add(ttl_secs as i64),
                    enabled: true,
                });
                if let Err(error) = self.save() {
                    if let Some(pair) = self.state.pairs.get_mut(&id) {
                        pair.grant = old_grant;
                    }
                    return Err(error);
                }
                self.reconcile().await;
                let pair = self
                    .state
                    .pairs
                    .get(&id)
                    .context("pair state unavailable")?;
                Ok(Self::state_summary(id, pair))
            }
            Command::Revoke { id } => {
                ensure!(
                    self.state.pairs.contains_key(&id),
                    "unknown local pairing ID"
                );
                self.state.locally_revoked.insert(id);
                store::private_write(
                    self.store.root(),
                    "revoked-pairs.json",
                    &serde_json::to_vec(&self.state.locally_revoked)?,
                )?;
                if let Some(pair) = self.state.pairs.get_mut(&id) {
                    pair.local_revoke = true;
                    pair.invitation = None;
                    for entry in pair.entries.values_mut() {
                        entry.terminal = true;
                        entry.credential = None;
                        if entry.terminated_at.is_none() {
                            entry.terminated_at = Some(now());
                        }
                    }
                }
                self.reconcile().await;
                self.save()?;
                Ok(Self::state_summary(id, &self.state.pairs[&id]))
            }
        }
    }

    fn effective_credentials(&self, endpoint_id: Uuid) -> Vec<(Uuid, ProxyCredential)> {
        let instant = now();
        self.state
            .pairs
            .values()
            .flat_map(|pair| {
                pair.entries.values().filter_map(|entry| {
                    (entry.desired.endpoint_id == endpoint_id && pair.usable(entry, instant))
                        .then(|| {
                            entry
                                .credential
                                .clone()
                                .map(|c| (entry.desired.authz_id, c))
                        })
                        .flatten()
                })
            })
            .collect()
    }

    async fn reconfigure(&mut self, expected: String, target: Uuid, next: Config) -> Result<Value> {
        let _activation = crate::activation::lock(self.store.root())?;
        ensure!(
            !self
                .store
                .root()
                .join("certificate-activation.json")
                .try_exists()?,
            "an interrupted certificate operation requires recovery"
        );
        let current = self.config.clone();
        let digest = hex::encode(Sha256::digest(serde_json::to_vec(&current)?));
        ensure!(
            expected == digest,
            "stale endpoint plan; inspect the current instance"
        );
        ensure!(
            next.instance_id == current.instance_id
                && next.name == current.name
                && next.sync_secs == current.sync_secs
                && next.lease_max_secs == current.lease_max_secs
                && serde_json::to_value(&next.beacon)? == serde_json::to_value(&current.beacon)?
                && next.endpoints.len() == current.endpoints.len(),
            "endpoint update cannot change instance identity or global settings"
        );
        let original = current
            .endpoints
            .iter()
            .find(|endpoint| endpoint.id == target)
            .context("unknown target endpoint")?
            .clone();
        let replacement = next
            .endpoints
            .iter()
            .find(|endpoint| endpoint.id == target)
            .context("target endpoint is missing")?
            .clone();
        ensure!(
            next.endpoints
                .iter()
                .filter(|endpoint| endpoint.id == target)
                .count()
                == 1,
            "duplicate target endpoint"
        );
        ensure!(
            std::mem::discriminant(&original.core) == std::mem::discriminant(&replacement.core),
            "changing the endpoint protocol requires a separate migration"
        );
        for (prior, proposed) in current.endpoints.iter().zip(&next.endpoints) {
            ensure!(
                prior.id == proposed.id,
                "endpoint IDs and order must stay stable"
            );
            if prior.id != target {
                ensure!(
                    serde_json::to_value(prior)? == serde_json::to_value(proposed)?,
                    "update attempted to change an untargeted endpoint"
                );
            }
        }
        let core_changed =
            serde_json::to_value(&original.core)? != serde_json::to_value(&replacement.core)?;
        let restart = original.bind != replacement.bind || core_changed;
        if original.bind != replacement.bind {
            match &replacement.core {
                EngineConfig::Hysteria2 { .. } => {
                    std::net::UdpSocket::bind(replacement.bind)
                        .context("new UDP listener is unavailable")?;
                }
                EngineConfig::XrayReality { .. } => {
                    std::net::TcpListener::bind(replacement.bind)
                        .context("new TCP listener is unavailable")?;
                }
            }
        }
        if let (
            Some(config),
            EngineConfig::XrayReality {
                target,
                server_name,
                trust_ca,
                ..
            },
        ) = (&current.beacon, &replacement.core)
        {
            ensure!(
                target == &config.bind.to_string()
                    && server_name == &config.hostname
                    && trust_ca == &config.trust_ca,
                "a managed REALITY endpoint must use its own Beacon"
            );
            ensure!(
                !restart || self.beacon.as_ref().is_some_and(Beacon::alive),
                "managed Beacon unavailable"
            );
        }
        if restart {
            crate::engine::check_endpoint(&replacement).await?;
        }
        if serde_json::to_value(&current)? == serde_json::to_value(&next)? {
            return Ok(json!({"changed":false,"target":target,"target_restarted":false}));
        }
        let root = self.store.root().to_path_buf();
        ensure!(
            !root.join("endpoint-transaction.json").try_exists()?,
            "an interrupted endpoint operation requires service recovery"
        );
        // Read the rollback history before stopping the target process. A
        // filesystem failure here must leave the live endpoint untouched.
        let prior_core = crate::operations::executable(&original);
        let next_core = crate::operations::executable(&replacement);
        let history_name = (prior_core != next_core).then_some(match &original.core {
            EngineConfig::Hysteria2 { .. } => "previous-hysteria.json",
            EngineConfig::XrayReality { .. } => "previous-xray.json",
        });
        let prior_history = crate::operations::prior_history(&root, history_name)?;
        let record = crate::operations::Transaction {
            stage: crate::operations::Stage::Applying,
            original: current.clone(),
            next: next.clone(),
            history_name: history_name.map(str::to_owned),
            prior_history: prior_history.clone(),
        };
        crate::store::private_write(
            &root,
            "endpoint-transaction.json",
            &serde_json::to_vec(&record)?,
        )?;
        if restart {
            if let Err(error) = self.engines.replace(replacement).await {
                let fresh = self.effective_credentials(target);
                if self.engines.apply(target, &fresh).await.is_err() {
                    let _ = self.engines.stop_one(target).await;
                }
                let health = self.engines.health(target);
                self.ready.insert(target, health);
                if health == EndpointHealth::Ready {
                    let _ = std::fs::remove_file(root.join("endpoint-transaction.json"));
                } else {
                    self.quarantined.insert(target);
                }
                return Err(error);
            }
            let fresh = self.effective_credentials(target);
            if let Err(error) = self.engines.apply(target, &fresh).await {
                let _ = self.engines.stop_one(target).await;
                self.quarantined.insert(target);
                self.ready.insert(target, EndpointHealth::Unavailable);
                return Err(error.context("fresh authorization reconcile failed after target switch; recovery is required"));
            }
        }
        // Core history is transactional with the configuration. Preserve an
        // older rollback choice if persisting the new settings fails.
        let saved = (|| -> Result<()> {
            if let Some(name) = history_name {
                crate::store::private_write(&root, name, &serde_json::to_vec(prior_core)?)?;
            }
            crate::store::private_write(
                &root,
                "instance.json",
                &serde_json::to_vec_pretty(&next)?,
            )?;
            Ok(())
        })();
        if let Err(error) = saved {
            if restart {
                if self.engines.replace(original.clone()).await.is_err() {
                    let _ = self.engines.stop_one(target).await;
                    self.quarantined.insert(target);
                    self.ready.insert(target, EndpointHealth::Unavailable);
                    return Err(error.context("target compensation failed; recovery is required"));
                }
                let fresh = self.effective_credentials(target);
                if self.engines.apply(target, &fresh).await.is_err() {
                    let _ = self.engines.stop_one(target).await;
                    self.quarantined.insert(target);
                    self.ready.insert(target, EndpointHealth::Unavailable);
                    return Err(
                        error.context("authorization compensation failed; recovery is required")
                    );
                }
            }
            let restore = (|| -> Result<()> {
                crate::store::private_write(
                    &root,
                    "instance.json",
                    &serde_json::to_vec_pretty(&current)?,
                )?;
                if let Some(name) = history_name {
                    if let Some(bytes) = prior_history {
                        crate::store::private_write(&root, name, &bytes)?;
                    } else if root.join(name).try_exists()? {
                        std::fs::remove_file(root.join(name))?;
                    }
                }
                Ok(())
            })();
            if let Err(recovery) = restore {
                let _ = self.engines.stop_one(target).await;
                self.quarantined.insert(target);
                self.ready.insert(target, EndpointHealth::Unavailable);
                return Err(error.context(format!(
                    "persistence compensation failed ({recovery}); recovery is required"
                )));
            }
            let _ = std::fs::remove_file(root.join("endpoint-transaction.json"));
            return Err(error);
        }
        self.config = next.clone();
        let committed = crate::operations::Transaction {
            stage: crate::operations::Stage::Committed,
            original: current,
            next,
            history_name: history_name.map(str::to_owned),
            prior_history,
        };
        if let Err(error) = crate::store::private_write(
            &root,
            "endpoint-transaction.json",
            &serde_json::to_vec(&committed)?,
        ) {
            let _ = self.engines.stop_one(target).await;
            self.quarantined.insert(target);
            self.ready.insert(target, EndpointHealth::Unavailable);
            return Err(error.context("transaction commit failed; target stopped pending recovery"));
        }
        let _ = std::fs::remove_file(root.join("endpoint-transaction.json"));
        self.ready.insert(target, self.engines.health(target));
        Ok(
            json!({"changed":true,"target":target,"target_restarted":restart,
            "neighbor_restarted":false,"config_digest":hex::encode(Sha256::digest(serde_json::to_vec(&self.config)?))}),
        )
    }

    fn endpoints(&self) -> Vec<Endpoint> {
        self.config
            .endpoints
            .iter()
            .map(|endpoint| {
                endpoint.published(
                    self.ready
                        .get(&endpoint.id)
                        .copied()
                        .unwrap_or(EndpointHealth::Unknown),
                )
            })
            .collect()
    }

    pub async fn reconcile(&mut self) {
        for endpoint in &self.config.endpoints {
            let instant = now();
            if self.quarantined.contains(&endpoint.id)
                || self.config.beacon.is_some()
                    && matches!(endpoint.core, EngineConfig::XrayReality { .. })
                    && !self.beacon.as_ref().is_some_and(Beacon::alive)
            {
                let _ = self.engines.stop_one(endpoint.id).await;
                self.ready.insert(endpoint.id, EndpointHealth::Unavailable);
                continue;
            }
            let credentials = self
                .state
                .pairs
                .values()
                .flat_map(|pair| {
                    pair.entries.values().filter_map(|entry| {
                        if entry.desired.endpoint_id == endpoint.id && pair.usable(entry, instant) {
                            entry
                                .credential
                                .clone()
                                .map(|credential| (entry.desired.authz_id, credential))
                        } else {
                            None
                        }
                    })
                })
                .collect::<Vec<_>>();
            let applied = self.engines.apply(endpoint.id, &credentials).await.is_ok();
            let health = if applied {
                self.engines.health(endpoint.id)
            } else {
                EndpointHealth::Unavailable
            };
            self.ready.insert(endpoint.id, health);
        }
    }

    pub fn job(&mut self, id: Uuid) -> Result<Option<Job>> {
        let endpoints = self.endpoints();
        let Some(pair) = self.state.pairs.get_mut(&id) else {
            return Ok(None);
        };
        if pair.proven_termination || (pair.local_revoke && pair.remote.is_none()) {
            return Ok(None);
        }
        let exchange = if let Some(remote) = &pair.remote {
            let state = remote.status;
            if matches!(state, PairState::Expired | PairState::Cancelled) {
                return Ok(None);
            }
            if let Some(grant) = &pair.grant {
                let mut catalog: Vec<_> = endpoints
                    .into_iter()
                    .filter(|endpoint| grant.allowed_endpoint_ids.contains(&endpoint.endpoint_id))
                    .collect();
                if state == PairState::Pending && !pair.local_revoke {
                    Exchange::Confirm(
                        remote.pair_id,
                        PairConfirm {
                            version: VERSION,
                            hub_id: pair.hub_id,
                            outpost_id: self.config.instance_id,
                            grant: grant.clone(),
                            endpoints: catalog,
                        },
                    )
                } else {
                    let termination = pair.local_revoke || state == PairState::Revoked;
                    let safe_to_confirm = pair.entries.values().all(|entry| {
                        self.ready.get(&entry.desired.endpoint_id) == Some(&EndpointHealth::Ready)
                    });
                    if termination && !safe_to_confirm {
                        return Ok(None);
                    }
                    catalog.sort_by_key(|endpoint| endpoint.endpoint_id);
                    if catalog != pair.advertised || pair.endpoint_revision == 0 {
                        pair.endpoint_revision = pair
                            .endpoint_revision
                            .checked_add(1)
                            .context("endpoint revision exhausted")?;
                        pair.advertised = catalog;
                    }
                    let instant = now();
                    let applied = if termination {
                        Vec::new()
                    } else {
                        pair.entries
                            .values()
                            .map(|entry| {
                                let ready = self.ready.get(&entry.desired.endpoint_id)
                                    == Some(&EndpointHealth::Ready);
                                let status = if !ready {
                                    AppliedState::Error
                                } else if pair.usable(entry, instant) && entry.credential.is_some()
                                {
                                    AppliedState::Applied
                                } else if entry.expiry <= instant
                                    && entry.desired.state == DesiredState::Active
                                    && !entry.terminal
                                {
                                    AppliedState::Expired
                                } else {
                                    AppliedState::Revoked
                                };
                                AppliedAuthorization {
                                    authz_id: entry.desired.authz_id,
                                    endpoint_id: entry.desired.endpoint_id,
                                    generation: entry.desired.generation,
                                    observed_at: instant,
                                    status,
                                    credential: if status == AppliedState::Applied {
                                        entry.credential.clone()
                                    } else {
                                        None
                                    },
                                    error_code: if ready {
                                        None
                                    } else {
                                        Some(ErrorCode::EngineRejected)
                                    },
                                    existing_connections: if status == AppliedState::Applied {
                                        ConnectionDisposition::NotApplicable
                                    } else {
                                        ConnectionDisposition::Unsupported
                                    },
                                }
                            })
                            .collect()
                    };
                    Exchange::Sync(
                        remote.pair_id,
                        SyncRequest {
                            version: VERSION,
                            hub_id: pair.hub_id,
                            outpost_id: self.config.instance_id,
                            pair_id: remote.pair_id,
                            activate: state == PairState::Accepted && !termination,
                            terminated: termination,
                            acknowledged_revision: pair.acknowledged_revision,
                            grant: grant.clone(),
                            endpoint_revision: pair.endpoint_revision,
                            endpoints: pair.advertised.clone(),
                            applied,
                        },
                    )
                }
            } else {
                Exchange::Status(remote.pair_id)
            }
        } else {
            let invitation = pair.invitation.clone().context("lost pending invitation")?;
            let mut protocols = Vec::new();
            for endpoint in endpoints {
                let protocol = endpoint.parameters.protocol();
                if !protocols.contains(&protocol) {
                    protocols.push(protocol);
                }
            }
            Exchange::Begin(PairBegin {
                version: VERSION,
                hub_id: pair.hub_id,
                outpost_id: self.config.instance_id,
                attempt_id: pair.attempt_id,
                invitation,
                token_digest: federation::token_digest(&pair.token)?,
                protocols,
            })
        };
        let job = Job {
            id,
            origin: pair.origin.clone(),
            ca: pair.ca_file.clone(),
            secret: pair.token.clone(),
            exchange,
        };
        self.save()?;
        Ok(Some(job))
    }

    pub fn pair_ids(&self) -> Vec<Uuid> {
        self.state.pairs.keys().copied().collect()
    }

    pub async fn complete(
        &mut self,
        id: Uuid,
        reply: Result<Reply>,
        terminal_sent: bool,
    ) -> Result<()> {
        let Some(pair) = self.state.pairs.get_mut(&id) else {
            return Ok(());
        };
        let previous = pair.clone();
        let result = match reply {
            Ok(Reply::Status(status)) if !pair.local_revoke => {
                pair.accept_status(self.config.instance_id, status)
            }
            Ok(Reply::Status(_)) => Ok(()),
            Ok(Reply::Sync(response)) => {
                let catalog = self
                    .config
                    .endpoints
                    .iter()
                    .map(|endpoint| {
                        (
                            endpoint.id,
                            endpoint
                                .published(EndpointHealth::Unknown)
                                .parameters
                                .protocol(),
                        )
                    })
                    .collect();
                let terminal_ack = terminal_sent && response.relationship == PairState::Revoked;
                let result = pair.accept_sync(
                    self.config.instance_id,
                    response,
                    &catalog,
                    self.config.lease_max_secs,
                );
                if result.is_ok() && terminal_ack {
                    pair.proven_termination = true;
                }
                result
            }
            Err(error) => Err(error),
        };
        if let Err(error) = result {
            pair.error = Some(error.to_string());
        }
        if pair.terminal_ids != previous.terminal_ids {
            self.retired_authorizations
                .insert(id, pair.terminal_ids.clone());
            store::private_write(
                self.store.root(),
                "revoked-authorizations.json",
                &serde_json::to_vec(&self.retired_authorizations)?,
            )?;
        }
        if let Err(error) = self.save() {
            self.state.pairs.insert(id, previous);
            return Err(error);
        }
        self.reconcile().await;
        Ok(())
    }
}

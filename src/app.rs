use crate::{
    config::Config,
    engine::EngineFleet,
    federation::{self, Exchange, Pair, Reply, State, now},
    store::{self, Database},
};
use anyhow::{Context, Result, ensure};
use ftlnav_spec::*;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use uuid::Uuid;

#[derive(Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum Command {
    Status,
    Endpoints,
    List,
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
    ready: BTreeMap<Uuid, EndpointHealth>,
    retired_authorizations: BTreeMap<Uuid, BTreeSet<Uuid>>,
}

pub struct Job {
    pub id: Uuid,
    pub origin: String,
    pub ca: Option<PathBuf>,
    pub secret: Secret,
    pub exchange: Exchange,
}

impl App {
    pub async fn start(root: &Path, config: Config) -> Result<Self> {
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
        let engines = EngineFleet::start(root, &config.endpoints).await?;
        let mut app = Self {
            config,
            store,
            state,
            engines,
            ready: BTreeMap::new(),
            retired_authorizations,
        };
        app.reconcile().await;
        Ok(app)
    }

    pub fn sync_secs(&self) -> u64 {
        self.config.sync_secs
    }

    pub async fn stop(&mut self) {
        self.engines.shutdown().await;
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
                    "core_processes": self.engines.metrics(), "service": "running" }),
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
                    }
                }
                self.reconcile().await;
                self.save()?;
                Ok(Self::state_summary(id, &self.state.pairs[&id]))
            }
        }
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
        let instant = now();
        for endpoint in &self.config.endpoints {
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

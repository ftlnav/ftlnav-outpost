//! Local Admin API v2 adapter for Outpost. Reuses authoritative Outpost domain
//! services (`App`, `operations`, `EngineFleet`, `Beacon`, `activation`)
//! without duplicating configuration, process, or federation logic.
use super::{App, Command, EngineConfig, now};
use crate::{beacon::Beacon, federation, operations::Protocol};
use ftlnav_ops::{
    local_admin as v1,
    local_admin_v2::{
        self as v2, Action, CapabilitiesResult, ErrorBody, ErrorCode, IdParams, ListParams, Method,
        PlanImpact, Product,
    },
};
use ftlnav_spec::{EndpointHealth, PairState, Secret};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{net::SocketAddr, path::PathBuf};
use uuid::Uuid;

impl App {
    pub(crate) fn instance_id_string(&self) -> String {
        self.config.instance_id.to_string()
    }

    #[cfg(test)]
    pub(crate) fn open_for_v2_test(dir: &std::path::Path, config: crate::config::Config) -> Self {
        let (store, state, _): (_, crate::federation::State, _) =
            crate::store::Database::open(dir).unwrap();
        Self {
            config,
            store,
            state,
            engines: crate::engine::EngineFleet::empty(),
            beacon: None,
            ready: std::collections::BTreeMap::new(),
            quarantined: std::collections::BTreeSet::new(),
            retired_authorizations: std::collections::BTreeMap::new(),
        }
    }

    #[cfg(test)]
    pub(crate) fn mark_pair_approved_for_test(&mut self, local_id: Uuid) {
        let pair = self.state.pairs.get_mut(&local_id).expect("pair exists");
        pair.remote_approved = true;
        pair.remote = Some(ftlnav_spec::PairStatus {
            version: ftlnav_spec::VERSION,
            hub_id: pair.hub_id,
            outpost_id: self.config.instance_id,
            pair_id: Uuid::new_v4(),
            status: PairState::Active,
            comparison_code: "1234-5678".into(),
            pending_until: now() + 3600,
            hub_approved: true,
            grant_confirmed: false,
        });
    }

    pub(crate) fn config_digest(&self) -> String {
        let bytes = serde_json::to_vec(&self.config).unwrap_or_default();
        hex::encode(Sha256::digest(&bytes))
    }

    /// Deterministic revision digest over authoritative Outpost config and
    /// federation/pair domain state (excluding volatile background sync
    /// timestamps and rolling lease deadlines). Any CLI/v2 mutation or
    /// meaningful federation change immediately advances this revision.
    pub(crate) fn state_revision(&self) -> String {
        let cfg = serde_json::to_vec(&self.config).unwrap_or_default();
        let state = serde_json::to_vec(&self.state.revision_fingerprint()).unwrap_or_default();
        v2::revision_hash(&[b"outpost-v2", &cfg, &state])
    }

    pub(crate) fn managed_tls_host(&self) -> Option<String> {
        self.config.endpoints.iter().find_map(|ep| match &ep.core {
            EngineConfig::Hysteria2 { server_name, .. } => Some(server_name.clone()),
            _ => None,
        })
    }

    pub(crate) fn beacon_hostname(&self) -> Option<String> {
        self.config.beacon.as_ref().map(|b| b.hostname.clone())
    }

    pub(crate) fn certificate_leaves(&self) -> Vec<(&'static str, PathBuf)> {
        let mut leaves = Vec::new();
        for ep in &self.config.endpoints {
            if let EngineConfig::Hysteria2 { certificate, .. } = &ep.core {
                leaves.push(("hysteria2", certificate.clone()));
            }
        }
        if let Some(beacon) = &self.config.beacon {
            leaves.push(("beacon", beacon.certificate.clone()));
        }
        leaves
    }

    pub(crate) fn v2_capabilities(&self) -> CapabilitiesResult {
        CapabilitiesResult {
            api_versions: vec![1, 2],
            schema_version: v2::SCHEMA_VERSION,
            product: Product::Outpost,
            instance_id: self.instance_id_string(),
            name: self.config.name.clone(),
            product_version: env!("CARGO_PKG_VERSION").into(),
            read_methods: vec![
                Method::Capabilities,
                Method::Status,
                Method::Snapshot,
                Method::Health,
                Method::DiagnosticsSummary,
                Method::FederationPairs,
                Method::FederationGrants,
                Method::EndpointsList,
                Method::EndpointsGet,
                Method::CoresCatalog,
                Method::CertificatesStatus,
                Method::BeaconStatus,
                Method::LifecycleStatus,
                Method::OperationsGet,
                Method::OperationsList,
                Method::TelemetryCapabilities,
                Method::TelemetrySnapshot,
                Method::TelemetrySeries,
                Method::TelemetryEvents,
                Method::TelemetryLiveFlows,
                Method::TelemetryLiveFlowsTouchLease,
                Method::TelemetryLiveFlowsStopLease,
                Method::TelemetryLiveFlowsClear,
                Method::TelemetryLiveFlowsConfigure,
            ],
            write_actions: Action::outpost_supported().to_vec(),
            controlled_cli_only: vec![
                "init".into(),
                "cert.setup".into(),
                "cert.import".into(),
                "beacon.import".into(),
                "backup.restore".into(),
                "update".into(),
            ],
            permissions: vec!["read".into(), "write".into()],
            delivery: None,
            routing_trace: None,
            live_flows: Some(self.engines.live_flow_capabilities()),
            client_routing: None,
            geo_location: self.config.geo_location.clone(),
        }
    }

    pub(crate) fn v2_read_sync(&self, method: Method, params: &Value) -> Result<Value, ErrorBody> {
        let instant = now();
        match method {
            Method::Capabilities => serde_json::to_value(self.v2_capabilities())
                .map_err(|_| ErrorBody::new(ErrorCode::Unavailable, "encode capabilities failed")),
            Method::Status | Method::Health => {
                let published = self.endpoints();
                let mut ready = published.iter().all(|e| {
                    e.health == EndpointHealth::Ready && self.engines.pid(e.endpoint_id).is_some()
                });
                let beacon_view = self.beacon_summary();
                if self.config.beacon.is_some() {
                    ready &= self.beacon.as_ref().is_some_and(Beacon::alive);
                }
                let usable_authorizations: usize = self
                    .state
                    .pairs
                    .values()
                    .map(|pair| {
                        pair.entries
                            .values()
                            .filter(|entry| pair.usable(entry, instant))
                            .count()
                    })
                    .sum();
                Ok(json!({
                    "service": "running",
                    "product": "outpost",
                    "instance_id": self.config.instance_id,
                    "name": self.config.name,
                    "product_version": env!("CARGO_PKG_VERSION"),
                    "health": if ready { "ready" } else { "degraded" },
                    "config_digest": self.config_digest(),
                    "counts": {
                        "endpoints": self.config.endpoints.len(),
                        "pairs": self.state.pairs.len(),
                        "usable_authorizations": usable_authorizations,
                    },
                    "beacon": beacon_view,
                    "resources": v1::Resources::observe(),
                }))
            }
            Method::DiagnosticsSummary => {
                let published = self.endpoints();
                let ready_endpoints = published
                    .iter()
                    .filter(|e| {
                        e.health == EndpointHealth::Ready
                            && self.engines.pid(e.endpoint_id).is_some()
                    })
                    .count();
                let quarantined = self.quarantined.len();
                let pair_errors = self
                    .state
                    .pairs
                    .values()
                    .filter(|p| p.error.is_some())
                    .count();
                Ok(json!({
                    "product": "outpost",
                    "instance_id": self.config.instance_id,
                    "configuration": "valid",
                    "config_digest": self.config_digest(),
                    "endpoint_count": self.config.endpoints.len(),
                    "ready_endpoints": ready_endpoints,
                    "quarantined_endpoints": quarantined,
                    "pair_sync_errors": pair_errors,
                    "beacon": self.beacon_summary(),
                    "resources": v1::Resources::observe(),
                }))
            }
            Method::FederationPairs => {
                let query: ListParams = parse_params(params)?;
                let items: Vec<Value> = self
                    .state
                    .pairs
                    .iter()
                    .map(|(local_id, pair)| {
                        let remote = pair.remote.as_ref();
                        let status = if pair.local_revoke {
                            PairState::Revoked
                        } else {
                            remote.map_or(PairState::Pending, |p| p.status)
                        };
                        json!({
                            "local_id": local_id,
                            "pair_id": remote.map(|p| p.pair_id),
                            "hub_id": pair.hub_id,
                            "origin": pair.origin,
                            "role": "outpost",
                            "status": status,
                            "comparison_code": remote.map(|p| p.comparison_code.as_str()),
                            "acknowledged_revision": pair.acknowledged_revision,
                            "last_seen": pair.last_contact.and_then(v1::utc),
                            "local_revoke": pair.local_revoke,
                            "revocation_confirmed": pair.proven_termination,
                            "error": pair.error.as_deref().map(v2::sanitize_message),
                            "grant": pair.grant.as_ref().map(|g| json!({
                                "grant_id": g.grant_id,
                                "revision": g.revision,
                                "enabled": g.enabled,
                                "expires_at": v1::utc(g.expires_at),
                                "expired": g.expires_at <= instant,
                                "max_authorizations": g.max_authorizations,
                                "allowed_endpoint_ids": g.allowed_endpoint_ids,
                            })),
                        })
                    })
                    .collect();
                let (page, next_cursor, total) = query.page(items)?;
                Ok(json!({"items": page, "total": total, "next_cursor": next_cursor}))
            }
            Method::FederationGrants => {
                let query: ListParams = parse_params(params)?;
                let items: Vec<Value> = self
                    .state
                    .pairs
                    .iter()
                    .filter_map(|(local_id, pair)| {
                        let g = pair.grant.as_ref()?;
                        Some(json!({
                            "grant_id": g.grant_id,
                            "local_id": local_id,
                            "pair_id": pair.remote.as_ref().map(|p| p.pair_id),
                            "hub_id": pair.hub_id,
                            "revision": g.revision,
                            "enabled": g.enabled,
                            "expires_at": v1::utc(g.expires_at),
                            "expired": g.expires_at <= instant,
                            "max_authorizations": g.max_authorizations,
                            "allowed_endpoint_ids": g.allowed_endpoint_ids,
                            "authority": "local_outpost_authoritative",
                        }))
                    })
                    .collect();
                let (page, next_cursor, total) = query.page(items)?;
                Ok(json!({"items": page, "total": total, "next_cursor": next_cursor}))
            }
            Method::EndpointsList => {
                let query: ListParams = parse_params(params)?;
                let published = self.endpoints();
                let digest = self.config_digest();
                let items: Vec<Value> = self
                    .config
                    .endpoints
                    .iter()
                    .zip(published)
                    .map(|(cfg, ep)| self.endpoint_view(cfg, &ep, &digest))
                    .collect();
                let (page, next_cursor, total) = query.page(items)?;
                Ok(json!({
                    "items": page,
                    "total": total,
                    "next_cursor": next_cursor,
                    "config_digest": digest,
                }))
            }
            Method::EndpointsGet => {
                let p: IdParams = parse_params(params)?;
                let id = parse_uuid(&p.id)?;
                let published = self.endpoints();
                let digest = self.config_digest();
                let (cfg, ep) = self
                    .config
                    .endpoints
                    .iter()
                    .zip(published)
                    .find(|(c, _)| c.id == id)
                    .ok_or_else(|| ErrorBody::new(ErrorCode::NotFound, "unknown endpoint"))?;
                Ok(self.endpoint_view(cfg, &ep, &digest))
            }
            Method::BeaconStatus => Ok(self.beacon_summary()),
            Method::UsersList
            | Method::UsersGet
            | Method::DevicesList
            | Method::DevicesGet
            | Method::SubscriptionsList
            | Method::SubscriptionsGet
            | Method::RoutingPolicy
            | Method::RoutingList
            | Method::RulesCatalog
            | Method::RulesSearch
            | Method::RulesExplain => Err(ErrorBody::new(
                ErrorCode::NotSupported,
                "this method is only supported on Hub instances",
            )),
            _ => Err(ErrorBody::new(
                ErrorCode::NotSupported,
                "method is handled asynchronously or unsupported",
            )),
        }
    }

    fn endpoint_view(
        &self,
        cfg: &crate::config::EndpointConfig,
        ep: &ftlnav_spec::Endpoint,
        config_digest: &str,
    ) -> Value {
        let (engine, target_mode, server_name) = match &cfg.core {
            EngineConfig::Hysteria2 { server_name, .. } => {
                ("hysteria2", "tls", Some(server_name.as_str()))
            }
            EngineConfig::XrayReality { server_name, .. } => (
                "xray",
                if self.config.beacon.is_some() {
                    "managed_beacon"
                } else {
                    "external_target"
                },
                Some(server_name.as_str()),
            ),
        };
        let pid = self.engines.pid(cfg.id);
        json!({
            "id": cfg.id,
            "label": cfg.label,
            "protocol": v1::wire_name(ep.parameters.protocol()),
            "engine": engine,
            "bind": cfg.bind.to_string(),
            "host": cfg.advertise_host,
            "port": cfg.advertise_port,
            "server_name": server_name,
            "target_mode": target_mode,
            "pid": pid,
            "health": v1::wire_name(ep.health),
            "quarantined": self.quarantined.contains(&cfg.id),
            "config_digest": config_digest,
            "authority": "local_outpost_authoritative",
        })
    }

    pub(crate) fn beacon_summary(&self) -> Value {
        if let Some(cfg) = &self.config.beacon {
            let alive = self.beacon.as_ref().is_some_and(Beacon::alive);
            json!({
                "mode": "managed",
                "status": if alive { "ready" } else { "unavailable" },
                "server_name": cfg.hostname,
                "port": cfg.bind.port(),
                "bind": cfg.bind.to_string(),
            })
        } else if let Some((sni, port)) = self.config.endpoints.iter().find_map(|e| match &e.core {
            EngineConfig::XrayReality {
                server_name,
                target,
                ..
            } => Some((
                server_name.clone(),
                target
                    .rsplit_once(':')
                    .and_then(|(_, p)| p.parse::<u16>().ok()),
            )),
            _ => None,
        }) {
            json!({
                "mode": "external",
                "status": "unknown",
                "server_name": sni,
                "port": port,
            })
        } else {
            json!({
                "mode": "off",
                "status": "not_supported",
                "server_name": Value::Null,
                "port": Value::Null,
            })
        }
    }

    /// Side-effect-free validation and impact preview for Outpost v2 actions.
    pub(crate) fn v2_plan(
        &self,
        action: Action,
        resource_id: Option<&str>,
        payload: &Value,
    ) -> Result<PlanImpact, ErrorBody> {
        if !Action::outpost_supported().contains(&action) {
            return Err(ErrorBody::new(
                ErrorCode::NotSupported,
                "action is not supported on Outpost",
            ));
        }
        match action {
            Action::FederationJoin => {
                let p: JoinPayload = parse_params(payload)?;
                let origin = federation::canonical_origin(&p.origin).map_err(validation_err)?;
                let hub_id = parse_uuid(&p.hub_id)?;
                if p.invitation.trim().is_empty() {
                    return Err(ErrorBody::new(
                        ErrorCode::ValidationFailed,
                        "invitation token is required",
                    ));
                }
                if let Some(ca) = &p.ca_file
                    && (!PathBuf::from(ca).is_absolute() || ca.contains(".."))
                {
                    return Err(ErrorBody::new(
                        ErrorCode::ValidationFailed,
                        "ca_file must be an absolute path without '..'",
                    ));
                }
                // Never include the invitation token in the plan diff or audit trail!
                Ok(PlanImpact {
                    summary: format!("Join Hub {hub_id} at {origin}"),
                    affected_objects: vec![format!("hub:{hub_id}")],
                    affects_connections: false,
                    requires_restart: false,
                    diff: json!({"hub_id": hub_id, "origin": origin, "invitation": "[redacted]"}),
                    warnings: vec![
                        "Outpost will initiate pairing; Hub must still approve the comparison code and Outpost must explicitly issue a Grant.".into(),
                    ],
                })
            }
            Action::FederationGrantUpsert => {
                let local_id = require_resource_uuid(resource_id)?;
                let pair = self
                    .state
                    .pairs
                    .get(&local_id)
                    .ok_or_else(|| ErrorBody::new(ErrorCode::NotFound, "unknown local pairing ID"))?;
                if pair.local_revoke {
                    return Err(ErrorBody::new(
                        ErrorCode::ValidationFailed,
                        "pair was locally revoked",
                    ));
                }
                if pair.remote.is_none() {
                    return Err(ErrorBody::new(
                        ErrorCode::ValidationFailed,
                        "wait for Hub to recognize the invitation before issuing a Grant",
                    ));
                }
                let p: GrantPayload = parse_params(payload)?;
                if p.quota == 0 || p.quota > 1024 || !(1..=31_536_000).contains(&p.ttl_secs) {
                    return Err(ErrorBody::new(
                        ErrorCode::ValidationFailed,
                        "invalid quota (1-1024) or ttl_secs (1-31536000)",
                    ));
                }
                let endpoints: Vec<Uuid> = p
                    .endpoints
                    .iter()
                    .map(|raw| parse_uuid(raw))
                    .collect::<Result<_, _>>()?;
                if endpoints.is_empty()
                    || !endpoints
                        .iter()
                        .all(|eid| self.config.endpoints.iter().any(|ep| ep.id == *eid))
                {
                    return Err(ErrorBody::new(
                        ErrorCode::ValidationFailed,
                        "grant must select configured local endpoint IDs",
                    ));
                }
                Ok(PlanImpact {
                    summary: format!(
                        "Upsert Grant for pair {local_id} ({} endpoint(s), quota {})",
                        endpoints.len(),
                        p.quota
                    ),
                    affected_objects: vec![format!("pair:{local_id}")],
                    affects_connections: false,
                    requires_restart: false,
                    diff: json!({
                        "endpoints": endpoints,
                        "quota": p.quota,
                        "ttl_secs": p.ttl_secs,
                    }),
                    warnings: vec![],
                })
            }
            Action::FederationRevokePair => {
                let local_id = require_resource_uuid(resource_id)?;
                if !self.state.pairs.contains_key(&local_id) {
                    return Err(ErrorBody::new(
                        ErrorCode::NotFound,
                        "unknown local pairing ID",
                    ));
                }
                Ok(PlanImpact {
                    summary: format!("Locally revoke federation pair {local_id}"),
                    affected_objects: vec![format!("pair:{local_id}")],
                    affects_connections: true,
                    requires_restart: false,
                    diff: json!({"local_revoke": true}),
                    warnings: vec![
                        "All proxy authorizations for this Hub will be revoked locally immediately; other Hub relationships are unaffected.".into(),
                    ],
                })
            }
            Action::EndpointEdit => {
                let id = require_resource_uuid(resource_id)?;
                let ep = self
                    .config
                    .endpoints
                    .iter()
                    .find(|e| e.id == id)
                    .ok_or_else(|| ErrorBody::new(ErrorCode::NotFound, "unknown endpoint"))?;
                let p: EndpointEditPayload = parse_params(payload)?;
                if p.bind.is_none()
                    && p.label.is_none()
                    && p.advertise_host.is_none()
                    && p.advertise_port.is_none()
                {
                    return Err(ErrorBody::new(
                        ErrorCode::ValidationFailed,
                        "select at least one endpoint setting to change",
                    ));
                }
                let next_bind: Option<SocketAddr> = p
                    .bind
                    .as_deref()
                    .map(|s| {
                        s.parse::<SocketAddr>()
                            .map_err(|_| ErrorBody::new(ErrorCode::ValidationFailed, "invalid bind address"))
                    })
                    .transpose()?;
                let restarts_target = next_bind.is_some_and(|b| b != ep.bind);
                Ok(PlanImpact {
                    summary: format!("Edit endpoint '{}' ({id})", ep.label),
                    affected_objects: vec![format!("endpoint:{id}")],
                    affects_connections: restarts_target,
                    requires_restart: restarts_target,
                    diff: json!({
                        "config_digest": self.config_digest(),
                        "bind_from": ep.bind.to_string(),
                        "bind_to": next_bind.unwrap_or(ep.bind).to_string(),
                        "label_from": ep.label,
                        "label_to": p.label.as_deref().unwrap_or(&ep.label),
                        "advertise_host_from": ep.advertise_host,
                        "advertise_host_to": p.advertise_host.as_deref().unwrap_or(&ep.advertise_host),
                        "advertise_port_from": ep.advertise_port,
                        "advertise_port_to": p.advertise_port.unwrap_or(ep.advertise_port),
                        "target_restarted": restarts_target,
                        "neighbor_restarted": false,
                    }),
                    warnings: vec![
                        "Neighbor endpoints keep their running core processes and PIDs undisturbed.".into(),
                    ],
                })
            }
            Action::CoreUse => {
                let p: CoreActionPayload = parse_params(payload)?;
                let protocol = parse_protocol(&p.protocol)?;
                Ok(PlanImpact {
                    summary: format!("Switch {:?} core executable to verified release", protocol),
                    affected_objects: vec![format!("core:{}", p.protocol)],
                    affects_connections: true,
                    requires_restart: true,
                    diff: json!({
                        "protocol": p.protocol,
                        "config_digest": self.config_digest(),
                        "neighbor_restarted": false,
                    }),
                    warnings: vec![
                        "Only the targeted endpoint core restarts; neighbor protocol cores keep running.".into(),
                    ],
                })
            }
            Action::CoreRollback => {
                let p: CoreActionPayload = parse_params(payload)?;
                let protocol = parse_protocol(&p.protocol)?;
                Ok(PlanImpact {
                    summary: format!("Roll back {:?} core executable to previous recorded binary", protocol),
                    affected_objects: vec![format!("core:{}", p.protocol)],
                    affects_connections: true,
                    requires_restart: true,
                    diff: json!({
                        "protocol": p.protocol,
                        "config_digest": self.config_digest(),
                        "neighbor_restarted": false,
                    }),
                    warnings: vec![
                        "Only the targeted endpoint core restarts; neighbor protocol cores remain unaffected.".into(),
                    ],
                })
            }
            Action::CertificateRenew => Ok(PlanImpact {
                summary: "Run managed ACME certificate renewal for Outpost listener".into(),
                affected_objects: vec!["outpost:certificate".into()],
                affects_connections: false,
                requires_restart: false,
                diff: json!({"action": "renew"}),
                warnings: vec![
                    "External PEM certificates remain untouched; Hysteria2 reloads without disturbing Xray.".into(),
                ],
            }),
            Action::CertificateSchedule => Ok(PlanImpact {
                summary: "Install/enable user systemd certificate renewal timer".into(),
                affected_objects: vec!["outpost:certificate_timer".into()],
                affects_connections: false,
                requires_restart: false,
                diff: json!({"action": "schedule"}),
                warnings: vec![],
            }),
            Action::BeaconReload => {
                if self.config.beacon.is_none() {
                    return Err(ErrorBody::new(
                        ErrorCode::NotSupported,
                        "managed Beacon is not configured on this Outpost",
                    ));
                }
                Ok(PlanImpact {
                    summary: "Reload managed Beacon TLS listener".into(),
                    affected_objects: vec!["outpost:beacon".into()],
                    affects_connections: false,
                    requires_restart: false,
                    diff: json!({"beacon": "reload", "neighbor_restarted": false}),
                    warnings: vec![],
                })
            }
            Action::BeaconRenew => {
                if self.config.beacon.is_none() {
                    return Err(ErrorBody::new(
                        ErrorCode::NotSupported,
                        "managed Beacon is not configured on this Outpost",
                    ));
                }
                Ok(PlanImpact {
                    summary: "Renew managed Beacon ACME certificate and reload listener".into(),
                    affected_objects: vec!["outpost:beacon_certificate".into()],
                    affects_connections: false,
                    requires_restart: false,
                    diff: json!({"beacon": "renew"}),
                    warnings: vec![],
                })
            }
            Action::BeaconSchedule => {
                if self.config.beacon.is_none() {
                    return Err(ErrorBody::new(
                        ErrorCode::NotSupported,
                        "managed Beacon is not configured on this Outpost",
                    ));
                }
                Ok(PlanImpact {
                    summary: "Install/enable user systemd renewal timer for managed Beacon".into(),
                    affected_objects: vec!["outpost:beacon_timer".into()],
                    affects_connections: false,
                    requires_restart: false,
                    diff: json!({"beacon": "schedule"}),
                    warnings: vec![],
                })
            }
            Action::BackupCreate => Ok(PlanImpact {
                summary: "Create sanitized settings-only backup inside Outpost private backup directory".into(),
                affected_objects: vec!["outpost:backup".into()],
                affects_connections: false,
                requires_restart: false,
                diff: json!({"includes_private_keys": false}),
                warnings: vec![
                    "Backup excludes TLS private keys and federation secrets. Restore remains a controlled CLI workflow.".into(),
                ],
            }),
            _ => Err(ErrorBody::new(
                ErrorCode::NotSupported,
                "action is not supported on Outpost",
            )),
        }
    }

    pub(crate) async fn v2_execute_in_app(
        &mut self,
        action: Action,
        resource_id: Option<&str>,
        payload: &Value,
    ) -> Result<Value, ErrorBody> {
        match action {
            Action::FederationJoin => {
                let p: JoinPayload = parse_params(payload)?;
                let hub_id = parse_uuid(&p.hub_id)?;
                let ca_file = p.ca_file.map(PathBuf::from);
                self.admin(Command::Join {
                    origin: p.origin,
                    hub_id,
                    invitation: Secret(p.invitation),
                    ca_file,
                })
                .await
                .map_err(domain_err)
            }
            Action::FederationGrantUpsert => {
                let id = require_resource_uuid(resource_id)?;
                let p: GrantPayload = parse_params(payload)?;
                let endpoints: Vec<Uuid> = p
                    .endpoints
                    .iter()
                    .map(|raw| parse_uuid(raw))
                    .collect::<Result<_, _>>()?;
                self.admin(Command::Grant {
                    id,
                    endpoints,
                    quota: p.quota,
                    ttl_secs: p.ttl_secs,
                })
                .await
                .map_err(domain_err)
            }
            Action::FederationRevokePair => {
                let id = require_resource_uuid(resource_id)?;
                self.admin(Command::Revoke { id }).await.map_err(domain_err)
            }
            Action::BeaconReload => self.admin(Command::ReloadBeacon).await.map_err(domain_err),
            _ => Err(ErrorBody::new(
                ErrorCode::NotSupported,
                "action is handled outside app lock or unsupported",
            )),
        }
    }
}

pub(crate) fn parse_params<T: for<'de> Deserialize<'de>>(value: &Value) -> Result<T, ErrorBody> {
    serde_json::from_value(value.clone())
        .map_err(|e| ErrorBody::new(ErrorCode::ValidationFailed, e.to_string()))
}

pub(crate) fn parse_uuid(value: &str) -> Result<Uuid, ErrorBody> {
    Uuid::parse_str(value).map_err(|_| ErrorBody::new(ErrorCode::ValidationFailed, "invalid UUID"))
}

pub(crate) fn require_resource_uuid(resource_id: Option<&str>) -> Result<Uuid, ErrorBody> {
    let raw = resource_id
        .ok_or_else(|| ErrorBody::new(ErrorCode::ValidationFailed, "resource_id is required"))?;
    parse_uuid(raw)
}

pub(crate) fn parse_protocol(raw: &str) -> Result<Protocol, ErrorBody> {
    match raw {
        "hysteria2" => Ok(Protocol::Hysteria2),
        "reality" | "vless-reality" | "vless_reality" | "xray" => Ok(Protocol::Reality),
        _ => Err(ErrorBody::new(
            ErrorCode::ValidationFailed,
            "protocol must be hysteria2 or reality",
        )),
    }
}

fn validation_err(err: anyhow::Error) -> ErrorBody {
    ErrorBody::new(ErrorCode::ValidationFailed, err.to_string())
}

pub(crate) fn domain_err(err: anyhow::Error) -> ErrorBody {
    let text = err.to_string();
    let lower = text.to_ascii_lowercase();
    let code = if lower.contains("unknown ") {
        ErrorCode::NotFound
    } else if lower.contains("stale endpoint plan") || lower.contains("digest") {
        ErrorCode::RevisionConflict
    } else if lower.contains("not configured") || lower.contains("externally managed") {
        ErrorCode::NotSupported
    } else {
        ErrorCode::ValidationFailed
    };
    ErrorBody::new(code, text)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct JoinPayload {
    origin: String,
    hub_id: String,
    invitation: String,
    #[serde(default)]
    ca_file: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GrantPayload {
    endpoints: Vec<String>,
    quota: u32,
    ttl_secs: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EndpointEditPayload {
    #[serde(default)]
    pub bind: Option<String>,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub advertise_host: Option<String>,
    #[serde(default)]
    pub advertise_port: Option<u16>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CoreActionPayload {
    pub protocol: String,
    #[serde(default)]
    pub archive: Option<String>,
}

pub(crate) fn build_backup(layout: &ftlnav_ops::instance::Layout) -> Result<Value, ErrorBody> {
    use std::fs::{self, OpenOptions};
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    let dir = layout.state.join("backups");
    if !dir.exists() {
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .map_err(|_| {
                ErrorBody::new(ErrorCode::Unavailable, "create backup directory failed")
            })?;
    }
    let tmp = dir.join(format!("outpost-settings-{}.json", Uuid::new_v4()));
    let _ = ftlnav_ops::command::backup(layout, &tmp).map_err(domain_err)?;
    let bytes = fs::read(&tmp)
        .map_err(|_| ErrorBody::new(ErrorCode::Unavailable, "read backup metadata failed"))?;
    let sha256 = hex::encode(Sha256::digest(&bytes));
    let filename = format!("outpost-settings-{}.json", &sha256[..12]);
    let target = dir.join(&filename);
    if !target.exists() {
        fs::rename(&tmp, &target)
            .map_err(|_| ErrorBody::new(ErrorCode::Unavailable, "persist backup failed"))?;
    } else {
        let _ = fs::remove_file(&tmp);
    }
    let _ = OpenOptions::new().read(true).mode(0o600).open(&target);
    Ok(json!({
        "filename": filename,
        "bytes": bytes.len(),
        "sha256": sha256,
        "includes_private_keys": false,
        "restore_entry": "ftlnav-outpost backup restore <FILE>",
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, EndpointConfig};
    use crate::engine::EngineFleet;
    use crate::store::Database;
    use std::os::unix::fs::DirBuilderExt;

    #[test]
    fn outpost_v2_capabilities_role_boundaries_and_plan_redaction() {
        let dir = std::env::temp_dir().join(format!("ftlnav-outpost-v2-{}", Uuid::new_v4()));
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)
            .unwrap();
        let ep_id = Uuid::new_v4();
        let config = Config {
            instance_id: Uuid::new_v4(),
            name: "test-outpost".into(),
            endpoints: vec![EndpointConfig {
                id: ep_id,
                label: "hy2-test".into(),
                bind: "127.0.0.1:28443".parse().unwrap(),
                advertise_host: "outpost.example.test".into(),
                advertise_port: 28443,
                core: EngineConfig::Hysteria2 {
                    executable: PathBuf::from("/usr/bin/true"),
                    certificate: dir.join("cert.pem"),
                    key: dir.join("key.pem"),
                    trust_ca: None,
                    server_name: "outpost.example.test".into(),
                },
            }],
            sync_secs: 5,
            lease_max_secs: 600,
            beacon: None,
            live_flow_mode: ftlnav_ops::local_admin_v2::LiveFlowMode::OnDemand,
            live_flow_grace_secs: 300,
            live_flow_clear_on_idle: true,
            geo_location: None,
            geoip_mmdb_path: None,
        };
        let (store, state, _): (_, crate::federation::State, _) = Database::open(&dir).unwrap();
        let app = App {
            config,
            store,
            state,
            engines: EngineFleet::empty(),
            beacon: None,
            ready: std::collections::BTreeMap::new(),
            quarantined: std::collections::BTreeSet::new(),
            retired_authorizations: std::collections::BTreeMap::new(),
        };

        // Hub-only methods and actions rejected on Outpost.
        assert_eq!(
            app.v2_read_sync(Method::UsersList, &json!({}))
                .unwrap_err()
                .code,
            ErrorCode::NotSupported
        );
        assert_eq!(
            app.v2_plan(Action::UserCreate, None, &json!({"name": "alice"}))
                .unwrap_err()
                .code,
            ErrorCode::NotSupported
        );

        // Beacon actions return not_supported when managed Beacon is off.
        assert_eq!(
            app.v2_plan(Action::BeaconReload, None, &json!({}))
                .unwrap_err()
                .code,
            ErrorCode::NotSupported
        );

        // FederationJoin plan redacts invitation token.
        let join_impact = app
            .v2_plan(
                Action::FederationJoin,
                None,
                &json!({
                    "origin": "https://hub.example.test:8443",
                    "hub_id": Uuid::new_v4().to_string(),
                    "invitation": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                }),
            )
            .unwrap();
        let diff_str = join_impact.diff.to_string();
        assert!(!diff_str.contains("0123456789abcdef"));

        // EndpointEdit plan computes digest and reports neighbor_restarted=false.
        let ep_impact = app
            .v2_plan(
                Action::EndpointEdit,
                Some(&ep_id.to_string()),
                &json!({"label": "hy2-renamed"}),
            )
            .unwrap();
        assert_eq!(ep_impact.diff["neighbor_restarted"], false);
        assert_eq!(ep_impact.diff["target_restarted"], false);
        assert_eq!(ep_impact.diff["config_digest"], app.config_digest());

        // Volatile background sync timestamps (last_contact, rolling lease expiry) must NOT drift state_revision,
        // whereas real grant/credential/config changes MUST advance state_revision!
        let mut app = app;
        let hub_id = Uuid::new_v4();
        let pair_id = Uuid::new_v4();
        let grant_id = Uuid::new_v4();
        let authz_id = Uuid::new_v4();
        let mut pair = crate::federation::Pair::new(
            "https://hub.example.test:8443".into(),
            hub_id,
            ftlnav_spec::Secret("22".repeat(32)),
            None,
        )
        .unwrap();
        pair.remote = Some(ftlnav_spec::PairStatus {
            version: ftlnav_spec::VERSION,
            hub_id,
            outpost_id: app.config.instance_id,
            pair_id,
            status: PairState::Active,
            comparison_code: "123456".into(),
            pending_until: now() + 3600,
            hub_approved: true,
            grant_confirmed: true,
        });
        pair.grant = Some(ftlnav_spec::Grant {
            pair_id,
            grant_id,
            revision: 1,
            enabled: true,
            allowed_endpoint_ids: vec![ep_id],
            max_authorizations: 16,
            expires_at: now() + 86_400,
        });
        pair.remote_approved = true;
        pair.last_contact = Some(now());
        pair.acknowledged_revision = 1;
        pair.entries.insert(
            authz_id,
            crate::federation::Entry {
                desired: ftlnav_spec::DesiredAuthorization {
                    authz_id,
                    grant_id,
                    endpoint_id: ep_id,
                    state: ftlnav_spec::DesiredState::Active,
                    generation: 1,
                    expires_at: now() + 300,
                },
                credential: Some(ftlnav_spec::ProxyCredential::Hysteria2 {
                    password: ftlnav_spec::Secret("33".repeat(32)),
                }),
                terminal: false,
                expiry: now() + 60,
                terminated_at: None,
            },
        );
        app.state.pairs.insert(pair_id, pair);
        let rev_base = app.state_revision();

        // Simulate 15s background sync advancing last_contact, acknowledged_revision, and lease deadlines:
        {
            let p = app.state.pairs.get_mut(&pair_id).unwrap();
            p.last_contact = Some(now() + 15);
            p.acknowledged_revision = 2;
            let e = p.entries.get_mut(&authz_id).unwrap();
            e.desired.expires_at += 60;
            e.expiry += 15;
        }
        assert_eq!(app.state_revision(), rev_base);

        // Real domain change (generation bump) advances state_revision immediately:
        app.state
            .pairs
            .get_mut(&pair_id)
            .unwrap()
            .entries
            .get_mut(&authz_id)
            .unwrap()
            .desired
            .generation = 2;
        assert_ne!(app.state_revision(), rev_base);

        let _ = std::fs::remove_dir_all(&dir);
    }
}

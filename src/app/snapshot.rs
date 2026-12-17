//! Read-only projections from the service's own instance and live engine fleet.
use super::{App, EngineConfig, PairState, PathBuf, now};
use ftlnav_ops::local_admin as api;

pub(crate) struct Observation {
    view: api::Snapshot,
    leaves: Vec<(&'static str, PathBuf)>,
}

impl Observation {
    // The business lock has already been released. Only inspect public leaves.
    pub(crate) async fn encode(mut self) -> Result<serde_json::Value, &'static str> {
        for (role, path) in self.leaves {
            let leaf = api::certificate(role, &path).await;
            if leaf.status != "current" {
                self.view.health = "degraded".into();
            }
            self.view.certificates.push(leaf);
        }
        api::encode(self.view)
    }
}

impl App {
    pub(crate) fn snapshot(&self, request: &api::Request) -> Result<Observation, &'static str> {
        let id = self.config.instance_id.to_string();
        request.check("outpost", &id)?;
        let mut next = None;
        let pairs = request.page(
            self.state.pairs.iter().map(|(local, pair)| {
                let remote = pair.remote.as_ref();
                let state = if pair.local_revoke {
                    PairState::Revoked
                } else {
                    remote.map_or(PairState::Pending, |p| p.status)
                };
                api::Pair {
                    id: remote.map_or(*local, |p| p.pair_id).to_string(),
                    peer_id: pair.hub_id.to_string(),
                    status: api::wire_name(state),
                    // Only the last received revision is known locally.
                    desired_revision: None,
                    acknowledged_revision: Some(pair.acknowledged_revision),
                    last_seen: pair.last_contact.and_then(api::utc),
                    revocation_confirmed: pair.proven_termination,
                    grant: pair.grant.as_ref().map(|g| api::Grant {
                        id: g.grant_id.to_string(),
                        enabled: g.enabled,
                        expires_at: api::utc(g.expires_at),
                        max_authorizations: g.max_authorizations,
                        endpoint_count: g.allowed_endpoint_ids.len(),
                    }),
                }
            }),
            &mut next,
        );
        let published = self.endpoints();
        let mut ready = published.iter().all(|e| {
            e.health == ftlnav_spec::EndpointHealth::Ready
                && self.engines.pid(e.endpoint_id).is_some()
        });
        let endpoints = request.page(
            published.iter().map(|e| api::Endpoint {
                id: e.endpoint_id.to_string(),
                pair_id: None,
                label: e.display_name.clone(),
                protocol: api::wire_name(e.parameters.protocol()),
                host: e.advertise_host.clone(),
                port: e.advertise_port,
                health: api::wire_name(e.health),
            }),
            &mut next,
        );
        let mut leaves = Vec::new();
        let mut beacon = api::Beacon {
            mode: "off".into(),
            status: "not_supported".into(),
            port: None,
            server_name: None,
        };
        let mut cores = Vec::new();
        for (config, endpoint) in self.config.endpoints.iter().zip(published) {
            let engine = match &config.core {
                EngineConfig::Hysteria2 { certificate, .. } => {
                    leaves.push(("hysteria2", certificate.clone()));
                    "hysteria2"
                }
                EngineConfig::XrayReality {
                    server_name,
                    target,
                    ..
                } => {
                    beacon.mode = "external".into();
                    beacon.status = "unknown".into();
                    beacon.server_name = Some(server_name.clone());
                    beacon.port = target.rsplit_once(':').and_then(|(_, p)| p.parse().ok());
                    "xray"
                }
            };
            let pid = self.engines.pid(config.id);
            cores.push(api::Core {
                endpoint_id: config.id.to_string(),
                engine: engine.into(),
                pid,
                status: if pid.is_some() {
                    api::wire_name(endpoint.health)
                } else {
                    "unavailable".into()
                },
            });
        }
        if let Some(config) = &self.config.beacon {
            let live = self.beacon.as_ref().is_some_and(super::Beacon::alive);
            ready &= live;
            beacon = api::Beacon {
                mode: "managed".into(),
                status: if live { "ready" } else { "unavailable" }.into(),
                port: Some(config.bind.port()),
                server_name: Some(config.hostname.clone()),
            };
            leaves.push(("beacon", config.certificate.clone()));
        }
        let cores = request.page(cores.into_iter(), &mut next);
        let leaves = request.page(leaves.into_iter(), &mut next);
        Ok(Observation {
            view: api::Snapshot {
                version: api::VERSION,
                product: "outpost".into(),
                instance_id: id,
                name: self.config.name.clone(),
                product_version: env!("CARGO_PKG_VERSION").into(),
                observed_at: api::utc(now()).ok_or("unavailable")?,
                health: if ready { "ready" } else { "degraded" }.into(),
                capabilities: [
                    "resources",
                    "pairs",
                    "endpoints",
                    "cores",
                    "certificates",
                    "beacon",
                ]
                .map(String::from)
                .to_vec(),
                next_offset: next,
                resources: api::Resources::observe(),
                users: vec![],
                devices: vec![],
                subscriptions: vec![],
                policy: None,
                endpoints,
                cores,
                beacon: Some(beacon),
                certificates: vec![],
                pairs,
            },
            leaves,
        })
    }
}

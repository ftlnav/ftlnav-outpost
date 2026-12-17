use super::{App, EngineConfig};
use crate::engine;
use anyhow::{Context, Result, ensure};
use ftlnav_spec::EndpointHealth;
use serde_json::{Value, json};

impl App {
    pub(super) async fn reload_hysteria(&mut self) -> Result<Value> {
        let active = self.store.root().join("certificates/active");
        let mut targets = self.config.endpoints.iter().filter(|endpoint| {
            matches!(
                &endpoint.core,
                EngineConfig::Hysteria2 { certificate, key, .. }
                    if *certificate == active.join("fullchain.pem")
                        && *key == active.join("privkey.pem")
            )
        });
        let endpoint = targets
            .next()
            .context("no managed Hysteria2 listener")?
            .clone();
        ensure!(
            targets.next().is_none(),
            "ambiguous managed Hysteria2 listener"
        );
        let id = endpoint.id;
        ensure!(
            !self.quarantined.contains(&id),
            "target requires transaction recovery"
        );
        engine::check_endpoint(&endpoint).await?;
        let before = self.engines.pid(id);
        // Start without credentials. Re-evaluate leases after process startup,
        // including on rollback. Do not apply previously cached credentials.
        let activation: Result<()> = async {
            self.engines.replace(endpoint).await?;
            let credentials = self.effective_credentials(id);
            self.engines.apply(id, &credentials).await?;
            ensure!(
                self.engines.health(id) == EndpointHealth::Ready,
                "Hysteria2 did not become ready"
            );
            Ok(())
        }
        .await;
        if let Err(error) = activation {
            self.ready.insert(id, EndpointHealth::Unavailable);
            self.engines.stop_one(id).await?;
            return Err(error);
        }
        self.ready.insert(id, EndpointHealth::Ready);
        Ok(json!({
            "target":id,
            "previous_pid":before,
            "pid":self.engines.pid(id),
            "target_restarted":true,
            "neighbor_restarted":false
        }))
    }
}

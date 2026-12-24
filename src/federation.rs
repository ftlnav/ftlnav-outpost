use anyhow::{Context, Result, ensure};
use ftlnav_spec::*;
use reqwest::{Client, Url};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use uuid::Uuid;

#[cfg(test)]
mod tests;

pub fn now() -> Timestamp {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock is before Unix epoch")
        .as_secs() as Timestamp
}

pub fn token() -> Result<Secret> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).map_err(|_| anyhow::anyhow!("system randomness unavailable"))?;
    Ok(Secret(hex::encode(bytes)))
}

pub fn token_digest(value: &Secret) -> Result<String> {
    ensure!(
        value.0.len() == 64
            && value
                .0
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
        "expected a 256-bit lowercase hexadecimal token"
    );
    Ok(hex::encode(Sha256::digest(hex::decode(&value.0)?)))
}

pub fn canonical_origin(input: &str) -> Result<String> {
    let url = Url::parse(input).context("invalid Hub origin")?;
    ensure!(
        url.scheme() == "https" && url.host().is_some(),
        "Hub origin must use HTTPS"
    );
    ensure!(
        url.username().is_empty()
            && url.password().is_none()
            && url.path() == "/"
            && url.query().is_none()
            && url.fragment().is_none(),
        "use a plain HTTPS origin without credentials, path, query or fragment"
    );
    Ok(url.origin().ascii_serialization())
}

pub async fn client(ca_file: Option<&PathBuf>) -> Result<Client> {
    let mut builder = Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(4))
        .timeout(Duration::from_secs(6));
    if let Some(path) = ca_file {
        let pem = tokio::fs::read(path)
            .await
            .context("read explicit Hub CA")?;
        let certificates =
            reqwest::Certificate::from_pem_bundle(&pem).context("decode explicit Hub CA")?;
        ensure!(!certificates.is_empty(), "explicit Hub CA file is empty");
        for certificate in certificates {
            builder = builder.add_root_certificate(certificate);
        }
    }
    builder.build().context("build HTTPS client")
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct State {
    pub pairs: BTreeMap<Uuid, Pair>,
    pub locally_revoked: BTreeSet<Uuid>,
}

impl State {
    pub fn revision_fingerprint(&self) -> serde_json::Value {
        let pairs: Vec<_> = self
            .pairs
            .iter()
            .map(|(id, pair)| {
                let entries: Vec<_> = pair
                    .entries
                    .iter()
                    .map(|(authz_id, entry)| {
                        (
                            authz_id,
                            entry.desired.grant_id,
                            entry.desired.endpoint_id,
                            entry.desired.state,
                            entry.desired.generation,
                            &entry.credential,
                            entry.terminal,
                        )
                    })
                    .collect();
                serde_json::json!({
                    "id": id,
                    "origin": pair.origin,
                    "hub_id": pair.hub_id,
                    "attempt_id": pair.attempt_id,
                    "token": pair.token.0,
                    "ca_file": pair.ca_file,
                    "invitation": pair.invitation.as_ref().map(|s| &s.0),
                    "remote": pair.remote,
                    "grant": pair.grant,
                    "local_revoke": pair.local_revoke,
                    "proven_termination": pair.proven_termination,
                    "error": pair.error,
                    "remote_approved": pair.remote_approved,
                    "endpoint_revision": pair.endpoint_revision,
                    "advertised": pair.advertised,
                    "terminal_ids": pair.terminal_ids,
                    "entries": entries,
                })
            })
            .collect();
        serde_json::json!({
            "locally_revoked": self.locally_revoked,
            "pairs": pairs,
        })
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Pair {
    pub origin: String,
    pub hub_id: Uuid,
    pub attempt_id: Uuid,
    pub token: Secret,
    pub ca_file: Option<PathBuf>,
    pub invitation: Option<Secret>,
    pub remote: Option<PairStatus>,
    pub grant: Option<Grant>,
    pub local_revoke: bool,
    pub proven_termination: bool,
    pub acknowledged_revision: Revision,
    pub last_desired: Vec<DesiredAuthorization>,
    pub entries: BTreeMap<Uuid, Entry>,
    #[serde(default)]
    pub terminal_ids: BTreeSet<Uuid>,
    pub last_contact: Option<Timestamp>,
    pub error: Option<String>,
    pub remote_approved: bool,
    pub endpoint_revision: Revision,
    pub advertised: Vec<Endpoint>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Entry {
    pub desired: DesiredAuthorization,
    pub credential: Option<ProxyCredential>,
    pub terminal: bool,
    pub expiry: Timestamp,
    #[serde(default)]
    pub terminated_at: Option<Timestamp>,
}

impl Pair {
    pub fn new(
        origin: String,
        hub_id: Uuid,
        invitation: Secret,
        ca_file: Option<PathBuf>,
    ) -> Result<Self> {
        token_digest(&invitation)?;
        Ok(Self {
            origin,
            hub_id,
            attempt_id: Uuid::new_v4(),
            token: token()?,
            ca_file,
            invitation: Some(invitation),
            remote: None,
            grant: None,
            local_revoke: false,
            proven_termination: false,
            acknowledged_revision: 0,
            last_desired: Vec::new(),
            entries: BTreeMap::new(),
            terminal_ids: BTreeSet::new(),
            last_contact: None,
            error: None,
            remote_approved: false,
            endpoint_revision: 0,
            advertised: Vec::new(),
        })
    }

    pub fn usable(&self, entry: &Entry, instant: Timestamp) -> bool {
        !self.local_revoke
            && self.remote_approved
            && !entry.terminal
            && entry.desired.state == DesiredState::Active
            && self.grant.as_ref().is_some_and(|grant| {
                grant.enabled
                    && grant.expires_at > instant
                    && grant
                        .allowed_endpoint_ids
                        .contains(&entry.desired.endpoint_id)
            })
            && entry.expiry > instant
    }

    pub fn clear_unverified_state(&mut self) {
        self.entries.clear();
        self.last_desired.clear();
        self.acknowledged_revision = 0;
        self.remote_approved = false;
        self.error =
            Some("state restored without a current watermark; synchronization required".into());
    }

    pub fn accept_status(&mut self, outpost: Uuid, status: PairStatus) -> Result<()> {
        ensure!(
            status.outpost_id == outpost && status.hub_id == self.hub_id,
            "pair status identity mismatch"
        );
        if let Some(previous) = &self.remote {
            ensure!(status.pair_id == previous.pair_id, "pair status ID changed");
        }
        self.invitation = None;
        self.last_contact = Some(now());
        self.error = None;
        self.remote = Some(status);
        Ok(())
    }

    pub fn accept_sync(
        &mut self,
        outpost: Uuid,
        response: SyncResponse,
        catalog: &BTreeMap<Uuid, Protocol>,
        lease_max: u64,
    ) -> Result<()> {
        let remote = self
            .remote
            .as_ref()
            .context("sync before pair identification")?;
        let instant = now();
        ensure!(
            response.outpost_id == outpost
                && response.hub_id == self.hub_id
                && response.pair_id == remote.pair_id,
            "sync identity mismatch"
        );
        ensure!(
            response.valid_until > instant && response.server_time.abs_diff(instant) <= 60,
            "response expired or peer clock differs"
        );

        if response.relationship != PairState::Active {
            ensure!(
                response.desired.is_empty(),
                "inactive pair received an active snapshot"
            );
            self.remote_approved = false;
            self.last_contact = Some(instant);
            self.error = None;
            if let Some(status) = &mut self.remote {
                status.status = response.relationship;
            }
            if matches!(
                response.relationship,
                PairState::Revoked | PairState::Cancelled | PairState::Expired
            ) {
                for (id, entry) in &mut self.entries {
                    entry.terminal = true;
                    entry.credential = None;
                    if entry.terminated_at.is_none() {
                        entry.terminated_at = Some(instant);
                    }
                    self.terminal_ids.insert(*id);
                }
            }
            return Ok(());
        }

        ensure!(!self.local_revoke, "pair is locally revoked");
        let grant = self.grant.as_ref().context("sync before local grant")?;
        ensure!(
            response.desired_revision >= self.acknowledged_revision,
            "stale desired revision"
        );
        if response.desired_revision == self.acknowledged_revision
            && self.acknowledged_revision != 0
        {
            ensure!(
                response.desired == self.last_desired,
                "desired revision payload changed"
            );
        }
        ensure!(response.desired_revision != 0, "invalid desired revision");
        let mut entries = self.entries.clone();
        let mut seen = BTreeSet::new();
        let mut active_count = 0_u32;
        for desired in &response.desired {
            ensure!(seen.insert(desired.authz_id), "duplicate authorization ID");
            ensure!(
                desired.grant_id == grant.grant_id && desired.generation > 0,
                "authorization scope or generation mismatch"
            );
            ensure!(
                !self.terminal_ids.contains(&desired.authz_id)
                    || desired.state == DesiredState::Revoked,
                "recorded terminal authorization cannot resume"
            );
            let previous = entries.get(&desired.authz_id);
            if let Some(previous) = previous {
                ensure!(
                    desired.endpoint_id == previous.desired.endpoint_id
                        && desired.generation >= previous.desired.generation,
                    "authorization identity or generation mismatch"
                );
                ensure!(
                    !previous.terminal || desired.state == DesiredState::Revoked,
                    "terminal authorization cannot resume"
                );
                if previous.desired.state == DesiredState::Suspended
                    && desired.state == DesiredState::Active
                {
                    ensure!(
                        desired.generation > previous.desired.generation,
                        "resumption requires a new generation"
                    );
                }
            }
            let (credential, expiry) = if desired.state == DesiredState::Active {
                active_count = active_count
                    .checked_add(1)
                    .context("too many authorizations")?;
                ensure!(
                    grant.enabled
                        && grant.allowed_endpoint_ids.contains(&desired.endpoint_id)
                        && active_count <= grant.max_authorizations,
                    "authorization exceeds local grant"
                );
                let mut expiry = desired
                    .expires_at
                    .min(grant.expires_at)
                    .min(response.server_time.saturating_add(lease_max as i64));
                if let Some(previous) = previous.filter(|entry| {
                    entry.desired.generation == desired.generation
                        && entry.desired.expires_at == desired.expires_at
                }) {
                    // A new transport deadline cannot extend a previously applied lease.
                    expiry = expiry.min(previous.expiry);
                }
                let credential = if let Some(credential) = previous
                    .filter(|entry| entry.desired.generation == desired.generation)
                    .and_then(|entry| entry.credential.clone())
                {
                    Some(credential)
                } else if expiry > instant {
                    match catalog
                        .get(&desired.endpoint_id)
                        .context("unknown endpoint")?
                    {
                        Protocol::Hysteria2 => {
                            Some(ProxyCredential::Hysteria2 { password: token()? })
                        }
                        Protocol::VlessReality => Some(ProxyCredential::VlessReality {
                            uuid: Uuid::new_v4(),
                        }),
                    }
                } else {
                    None
                };
                (credential, expiry)
            } else {
                ensure!(
                    previous.is_some() || grant.allowed_endpoint_ids.contains(&desired.endpoint_id),
                    "unknown inactive authorization outside local grant"
                );
                (None, desired.expires_at)
            };
            let is_terminal = desired.state == DesiredState::Revoked;
            let terminated_at = if is_terminal || desired.state != DesiredState::Active {
                previous.and_then(|p| p.terminated_at).or(Some(instant))
            } else {
                None
            };
            entries.insert(
                desired.authz_id,
                Entry {
                    desired: desired.clone(),
                    credential,
                    terminal: is_terminal,
                    expiry,
                    terminated_at,
                },
            );
        }
        for (id, entry) in &mut entries {
            if !seen.contains(id) {
                entry.terminal = true;
                entry.credential = None;
                if entry.terminated_at.is_none() {
                    entry.terminated_at = Some(instant);
                }
            }
        }
        self.terminal_ids.extend(
            entries
                .iter()
                .filter_map(|(id, entry)| entry.terminal.then_some(*id)),
        );
        self.entries = entries;
        self.last_desired = response.desired;
        self.acknowledged_revision = response.desired_revision;
        self.remote_approved = true;
        self.last_contact = Some(instant);
        self.error = None;
        if let Some(status) = &mut self.remote {
            status.status = PairState::Active;
        }
        Ok(())
    }
}

pub enum Exchange {
    Begin(PairBegin),
    Status(Uuid),
    Confirm(Uuid, PairConfirm),
    Sync(Uuid, SyncRequest),
}

pub enum Reply {
    Status(PairStatus),
    Sync(SyncResponse),
}

pub async fn send(
    origin: String,
    ca: Option<PathBuf>,
    secret: Secret,
    exchange: Exchange,
) -> Result<Reply> {
    let client = client(ca.as_ref()).await?;
    let response = match exchange {
        Exchange::Begin(body) => {
            let response = client
                .post(format!("{origin}{BEGIN_PATH}"))
                .json(&body)
                .send()
                .await;
            return Ok(Reply::Status(decode(response).await?));
        }
        Exchange::Confirm(id, body) => {
            let response = client
                .post(format!("{origin}/v1/pair/{id}/confirm"))
                .bearer_auth(&secret.0)
                .json(&body)
                .send()
                .await;
            return Ok(Reply::Status(decode(response).await?));
        }
        Exchange::Status(id) => {
            let response = client
                .get(format!("{origin}/v1/pair/{id}"))
                .bearer_auth(&secret.0)
                .send()
                .await;
            return Ok(Reply::Status(decode(response).await?));
        }
        Exchange::Sync(id, body) => {
            client
                .post(format!("{origin}/v1/pair/{id}/sync"))
                .bearer_auth(&secret.0)
                .json(&body)
                .send()
                .await
        }
    };
    Ok(Reply::Sync(decode(response).await?))
}

pub enum TelemetryPushOutcome {
    Ack(ftlnav_ops::telemetry::FederationTelemetryAck),
    NotSupported,
    Rejected(u16),
}

pub async fn push_telemetry(
    origin: String,
    ca: Option<PathBuf>,
    secret: Secret,
    pair_id: Uuid,
    batch: &ftlnav_ops::telemetry::FederationTelemetryBatch,
) -> Result<TelemetryPushOutcome> {
    let client = client(ca.as_ref()).await?;
    let mut response = client
        .post(format!("{origin}/v1/pair/{pair_id}/telemetry"))
        .bearer_auth(&secret.0)
        .json(batch)
        .send()
        .await
        .map_err(|error| {
            if error.is_timeout() {
                anyhow::anyhow!("Hub telemetry push timeout")
            } else if error.is_connect() {
                anyhow::anyhow!("Hub telemetry connection or TLS validation failed")
            } else {
                anyhow::anyhow!("Hub telemetry transport failed")
            }
        })?;
    let code = response.status().as_u16();
    if matches!(code, 404 | 405 | 501) {
        return Ok(TelemetryPushOutcome::NotSupported);
    }
    if matches!(code, 401 | 403) {
        return Ok(TelemetryPushOutcome::Rejected(code));
    }
    ensure!(
        response.status().is_success(),
        "Hub telemetry returned HTTP {code}"
    );
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| anyhow::anyhow!("read Hub telemetry response failed"))?
    {
        ensure!(
            body.len() + chunk.len() <= MAX_BODY_BYTES,
            "Hub telemetry response exceeds limit"
        );
        body.extend_from_slice(&chunk);
    }
    let ack: ftlnav_ops::telemetry::FederationTelemetryAck =
        serde_json::from_slice(&body).context("invalid Hub telemetry acknowledgment")?;
    Ok(TelemetryPushOutcome::Ack(ack))
}

async fn decode<T: DeserializeOwned>(response: reqwest::Result<reqwest::Response>) -> Result<T> {
    let mut response = response.map_err(|error| {
        if error.is_timeout() {
            anyhow::anyhow!("Hub request timeout")
        } else if error.is_connect() {
            anyhow::anyhow!("Hub connection or TLS validation failed")
        } else {
            anyhow::anyhow!("Hub transport failed")
        }
    })?;
    ensure!(
        response.status().is_success(),
        "Hub returned HTTP {}",
        response.status().as_u16()
    );
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| anyhow::anyhow!("read Hub response failed"))?
    {
        ensure!(
            body.len() + chunk.len() <= MAX_BODY_BYTES,
            "Hub response exceeds limit"
        );
        body.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&body)
        .map_err(|_| anyhow::anyhow!("Hub response violates federation v1"))
}

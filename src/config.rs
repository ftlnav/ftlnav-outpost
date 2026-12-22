//! Local instance configuration and initialization inputs.
use std::{
    env, fs,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use clap::{Args, ValueEnum};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use x25519_dalek::{PublicKey, StaticSecret};

use crate::operations::Protocol;
use ftlnav_ops::local_admin_v2::{DEFAULT_LIVE_FLOW_GRACE_SECS, GeoPoint, LiveFlowMode};
use ftlnav_spec::{ClientParameters, Endpoint, EndpointHealth, Secret};

pub(crate) const DEFAULT_BIND: &str = "127.0.0.1:18443";
use ftlnav_spec::{DEFAULT_LEASE_SECS, DEFAULT_SYNC_SECS};

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RealityMode {
    External,
    Managed,
}

#[derive(Args, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct InitArgs {
    #[arg(
        long,
        value_enum,
        value_delimiter = ',',
        help = "Protocols to enable; omit executable paths to use verified releases"
    )]
    pub protocols: Option<Vec<Protocol>>,
    #[arg(long)]
    pub name: Option<String>,
    #[arg(long)]
    pub advertise_host: Option<String>,
    #[arg(long, value_name = "PATH")]
    pub hysteria: Option<PathBuf>,
    #[arg(long)]
    pub tls_cert: Option<PathBuf>,
    #[arg(long)]
    pub tls_key: Option<PathBuf>,
    #[arg(long, help = "Trust certificates issued by this CA as well")]
    pub tls_ca: Option<PathBuf>,
    #[arg(long)]
    pub tls_server_name: Option<String>,
    #[arg(long)]
    pub hysteria_bind: Option<SocketAddr>,
    #[arg(long, value_name = "PORT")]
    pub hysteria_port: Option<u16>,
    #[arg(long, value_name = "PATH")]
    pub xray: Option<PathBuf>,
    #[arg(long)]
    pub reality_target: Option<String>,
    #[arg(
        long,
        help = "Trust certificates issued by this CA for the REALITY target as well"
    )]
    pub reality_ca: Option<PathBuf>,
    #[arg(long)]
    pub reality_server_name: Option<String>,
    #[arg(
        long,
        value_enum,
        help = "External TLS target or this Outpost's managed loopback target"
    )]
    pub reality_mode: Option<RealityMode>,
    #[arg(long, help = "Managed TLS target hostname and REALITY SNI")]
    pub beacon_host: Option<String>,
    #[arg(long, help = "Managed TLS loopback port")]
    pub beacon_port: Option<u16>,
    #[arg(long, value_name = "PATH")]
    pub beacon_cert: Option<PathBuf>,
    #[arg(long, value_name = "PATH")]
    pub beacon_key: Option<PathBuf>,
    #[arg(long, value_name = "PATH")]
    pub beacon_ca: Option<PathBuf>,
    #[arg(long)]
    pub xray_bind: Option<SocketAddr>,
    #[arg(long, value_name = "PORT")]
    pub xray_port: Option<u16>,
    #[arg(long)]
    pub sync_secs: Option<u64>,
    #[arg(long)]
    pub lease_max_secs: Option<u64>,
}

fn default_live_flow_grace_secs() -> u64 {
    DEFAULT_LIVE_FLOW_GRACE_SECS
}

fn default_live_flow_clear_on_idle() -> bool {
    true
}

#[derive(Clone, Deserialize, Serialize)]
pub struct Config {
    pub instance_id: Uuid,
    pub name: String,
    pub endpoints: Vec<EndpointConfig>,
    pub sync_secs: u64,
    pub lease_max_secs: u64,
    #[serde(default)]
    pub beacon: Option<BeaconConfig>,
    #[serde(default)]
    pub live_flow_mode: LiveFlowMode,
    #[serde(default = "default_live_flow_grace_secs")]
    pub live_flow_grace_secs: u64,
    #[serde(default = "default_live_flow_clear_on_idle")]
    pub live_flow_clear_on_idle: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub geo_location: Option<GeoPoint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub geoip_mmdb_path: Option<PathBuf>,
}

#[derive(Clone, Deserialize, Serialize)]
pub struct BeaconConfig {
    pub hostname: String,
    pub bind: SocketAddr,
    pub certificate: PathBuf,
    pub key: PathBuf,
    pub trust_ca: Option<PathBuf>,
}

#[derive(Clone, Deserialize, Serialize)]
pub struct EndpointConfig {
    pub id: Uuid,
    pub label: String,
    pub bind: SocketAddr,
    pub advertise_host: String,
    pub advertise_port: u16,
    pub core: EngineConfig,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(tag = "engine", rename_all = "snake_case")]
pub enum EngineConfig {
    Hysteria2 {
        executable: PathBuf,
        certificate: PathBuf,
        key: PathBuf,
        trust_ca: Option<PathBuf>,
        server_name: String,
    },
    XrayReality {
        executable: PathBuf,
        target: String,
        trust_ca: Option<PathBuf>,
        server_name: String,
        private_key: Secret,
        public_key: String,
        short_id: String,
    },
}

pub fn validate_init(input: &InitArgs) -> Result<()> {
    let name = input.name.as_deref().context("missing --name")?;
    ensure!(
        name.chars().count() <= 48 && !name.chars().any(char::is_control),
        "instance name must be at most 48 characters without control characters"
    );
    ensure!(!name.trim().is_empty(), "instance name is required");
    host(
        input
            .advertise_host
            .as_deref()
            .context("missing --advertise-host")?,
    )?;
    let sync_secs = input.sync_secs.unwrap_or(DEFAULT_SYNC_SECS);
    let lease_max_secs = input.lease_max_secs.unwrap_or(DEFAULT_LEASE_SECS);
    ensure!(
        (1..=60).contains(&sync_secs),
        "sync interval must be between 1 and 60 seconds"
    );
    ensure!(
        (sync_secs + 1..=DEFAULT_LEASE_SECS).contains(&lease_max_secs),
        "maximum lease must exceed the sync interval and cannot exceed 72 hours"
    );
    if input.reality_mode == Some(RealityMode::Managed) {
        ensure!(
            input.xray.is_some()
                || input
                    .protocols
                    .as_ref()
                    .is_some_and(|p| p.contains(&Protocol::Reality)),
            "managed Beacon requires REALITY"
        );
        ensure!(
            input.reality_target.is_none(),
            "managed Beacon selects its own loopback target"
        );
        let hostname = required(input.beacon_host.clone(), "--beacon-host")?;
        ensure!(
            host(&hostname)?.parse::<IpAddr>().is_err(),
            "Beacon hostname must be DNS"
        );
        ensure!(
            input
                .reality_server_name
                .as_deref()
                .is_none_or(|sni| sni == hostname),
            "REALITY SNI must match managed Beacon hostname"
        );
        ensure!(
            input.beacon_cert.is_some() == input.beacon_key.is_some(),
            "provide both Beacon certificate and key"
        );
        let port = input.beacon_port.unwrap_or(28445);
        ensure!(port != 0, "Beacon port must be nonzero");
    } else {
        ensure!(
            input.beacon_host.is_none()
                && input.beacon_port.is_none()
                && input.beacon_cert.is_none()
                && input.beacon_key.is_none()
                && input.beacon_ca.is_none(),
            "Beacon settings require managed REALITY mode"
        );
    }
    Ok(())
}

pub fn build(input: InitArgs) -> Result<Config> {
    validate_init(&input)?;
    let managed = input.reality_mode == Some(RealityMode::Managed);
    let beacon = if managed {
        let hostname = host(&required(input.beacon_host.clone(), "--beacon-host")?)?;
        let bind = SocketAddr::from(([127, 0, 0, 1], input.beacon_port.unwrap_or(28445)));
        Some(BeaconConfig {
            hostname,
            bind,
            certificate: absolute_file(
                &input
                    .beacon_cert
                    .context("managed Beacon certificate required")?,
                "Beacon certificate",
            )?,
            key: absolute_file(
                &input.beacon_key.context("managed Beacon key required")?,
                "Beacon key",
            )?,
            trust_ca: input
                .beacon_ca
                .as_deref()
                .map(|path| absolute_file(path, "Beacon CA"))
                .transpose()?,
        })
    } else {
        None
    };
    let name = required(input.name, "--name")?;
    let advertise_host = host(&required(input.advertise_host, "--advertise-host")?)?;
    let sync_secs = input.sync_secs.unwrap_or(DEFAULT_SYNC_SECS);
    let lease_max_secs = input.lease_max_secs.unwrap_or(DEFAULT_LEASE_SECS);

    let mut endpoints = Vec::with_capacity(2);
    if let Some(binary) = input.hysteria {
        let executable = core_executable(&binary, "Hysteria2")?;
        let certificate = absolute_file(
            &input.tls_cert.context("Hysteria2 requires --tls-cert")?,
            "TLS certificate",
        )?;
        let key = absolute_file(
            &input.tls_key.context("Hysteria2 requires --tls-key")?,
            "TLS private key",
        )?;
        let trust_ca = input
            .tls_ca
            .as_deref()
            .map(|path| absolute_file(path, "TLS CA"))
            .transpose()?;
        let server_name = host(input.tls_server_name.as_deref().unwrap_or(&advertise_host))?;
        let (bind, advertise_port) = ports(input.hysteria_bind, input.hysteria_port)?;
        endpoints.push(EndpointConfig {
            id: Uuid::new_v4(),
            label: format!("{name} Hysteria2"),
            bind,
            advertise_host: advertise_host.clone(),
            advertise_port,
            core: EngineConfig::Hysteria2 {
                executable,
                certificate,
                key,
                trust_ca,
                server_name,
            },
        });
    } else {
        ensure!(
            input.tls_cert.is_none()
                && input.tls_key.is_none()
                && input.tls_ca.is_none()
                && input.tls_server_name.is_none()
                && input.hysteria_bind.is_none()
                && input.hysteria_port.is_none(),
            "Hysteria2 options require --hysteria"
        );
    }

    if let Some(binary) = input.xray {
        let executable = core_executable(&binary, "Xray")?;
        let target = if let Some(beacon) = &beacon {
            beacon.bind.to_string()
        } else {
            validate_target(&required(input.reality_target, "--reality-target")?)?
        };
        let trust_ca = if let Some(beacon) = &beacon {
            beacon.trust_ca.clone()
        } else {
            input
                .reality_ca
                .as_deref()
                .map(|path| absolute_file(path, "REALITY target CA"))
                .transpose()?
        };
        let server_name = if let Some(beacon) = &beacon {
            beacon.hostname.clone()
        } else {
            host(&required(
                input.reality_server_name,
                "--reality-server-name",
            )?)?
        };
        ensure!(
            server_name.parse::<IpAddr>().is_err(),
            "REALITY server name must be a DNS name"
        );
        let (bind, advertise_port) = ports(input.xray_bind, input.xray_port)?;
        let (private_key, public_key, short_id) = reality_identity()?;
        endpoints.push(EndpointConfig {
            id: Uuid::new_v4(),
            label: format!("{name} VLESS+REALITY"),
            bind,
            advertise_host,
            advertise_port,
            core: EngineConfig::XrayReality {
                executable,
                target,
                trust_ca,
                server_name,
                private_key,
                public_key,
                short_id,
            },
        });
    } else {
        ensure!(
            input.reality_target.is_none()
                && input.reality_ca.is_none()
                && input.reality_server_name.is_none()
                && input.reality_mode.is_none()
                && input.xray_bind.is_none()
                && input.xray_port.is_none(),
            "REALITY options require --xray"
        );
    }

    ensure!(
        !endpoints.is_empty(),
        "choose at least one proxy engine with --hysteria or --xray"
    );
    Ok(Config {
        instance_id: Uuid::new_v4(),
        name,
        endpoints,
        sync_secs,
        lease_max_secs,
        beacon,
        live_flow_mode: LiveFlowMode::default(),
        live_flow_grace_secs: DEFAULT_LIVE_FLOW_GRACE_SECS,
        live_flow_clear_on_idle: true,
        geo_location: None,
        geoip_mmdb_path: None,
    })
}

fn required(option: Option<String>, flag: &str) -> Result<String> {
    option
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
        .with_context(|| format!("{flag} is required"))
}

fn absolute_file(path: &Path, kind: &str) -> Result<PathBuf> {
    let metadata = fs::metadata(path).with_context(|| format!("cannot read {kind}"))?;
    ensure!(metadata.is_file(), "{kind} must be a regular file");
    std::path::absolute(path).with_context(|| format!("cannot resolve {kind}"))
}

fn core_executable(path: &Path, core_name: &str) -> Result<PathBuf> {
    let name = if path.components().count() == 1 && path.file_name().is_some() {
        env::var_os("PATH").and_then(|value| {
            env::split_paths(&value)
                .map(|directory| directory.join(path))
                .find(|candidate| candidate.is_file())
        })
    } else {
        Some(path.to_owned())
    };
    let executable =
        name.with_context(|| format!("{core_name} executable was not found in PATH"))?;
    let executable = absolute_file(&executable, core_name)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let permissions = fs::metadata(&executable)?.permissions();
        ensure!(
            permissions.mode() & 0o111 != 0,
            "{core_name} does not have executable permissions"
        );
    }
    Ok(executable)
}

pub(crate) fn ports(
    bind: Option<SocketAddr>,
    advertised: Option<u16>,
) -> Result<(SocketAddr, u16)> {
    let bind = bind.unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 18443)));
    let advertised = advertised.unwrap_or(bind.port());
    ensure!(
        bind.port() != 0 && advertised != 0,
        "listen and advertise ports must be between 1 and 65535"
    );
    Ok((bind, advertised))
}

pub fn host(value: &str) -> Result<String> {
    let value = value
        .strip_prefix('[')
        .and_then(|v| v.strip_suffix(']'))
        .unwrap_or(value);
    if let Ok(ip) = value.parse::<IpAddr>() {
        return Ok(ip.to_string());
    }
    let value = value.strip_suffix('.').unwrap_or(value);
    let valid = value.len() <= 253
        && value.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label.starts_with(|c: char| c.is_ascii_alphanumeric())
                && label.ends_with(|c: char| c.is_ascii_alphanumeric())
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
    ensure!(valid, "invalid host name");
    Ok(value.to_ascii_lowercase())
}

pub(crate) fn validate_target(value: &str) -> Result<String> {
    if let Ok(socket) = value.parse::<SocketAddr>() {
        ensure!(socket.port() != 0, "REALITY target port must be nonzero");
        return Ok(socket.to_string());
    }
    let (hostname, port) = value
        .rsplit_once(':')
        .context("REALITY target must be host:port")?;
    let hostname = host(hostname)?;
    if hostname.parse::<std::net::Ipv6Addr>().is_ok() {
        bail!("IPv6 REALITY targets must use [address]:port");
    }
    let port = port.parse::<u16>().context("invalid REALITY target port")?;
    ensure!(port != 0, "REALITY target port must be nonzero");
    Ok(format!("{hostname}:{port}"))
}

pub fn renew_identity(config: &mut Config) -> Result<()> {
    config.instance_id = Uuid::new_v4();
    for endpoint in &mut config.endpoints {
        endpoint.id = Uuid::new_v4();
        if let EngineConfig::XrayReality {
            private_key,
            public_key,
            short_id,
            ..
        } = &mut endpoint.core
        {
            (*private_key, *public_key, *short_id) = reality_identity()?;
        }
    }
    Ok(())
}

fn reality_identity() -> Result<(Secret, String, String)> {
    let mut material = [0_u8; 40];
    getrandom::fill(&mut material).map_err(|_| anyhow!("cannot generate REALITY key material"))?;
    let private_key = StaticSecret::from(<[u8; 32]>::try_from(&material[..32])?);
    let public_key = PublicKey::from(&private_key);
    Ok((
        Secret(URL_SAFE_NO_PAD.encode(private_key.as_bytes())),
        URL_SAFE_NO_PAD.encode(public_key.as_bytes()),
        hex::encode(&material[32..]),
    ))
}

impl EndpointConfig {
    /// Publish only client connection parameters and observed engine health.
    pub fn published(&self, health: EndpointHealth) -> Endpoint {
        let parameters = match &self.core {
            EngineConfig::Hysteria2 { server_name, .. } => ClientParameters::Hysteria2 {
                server_name: server_name.clone(),
            },
            EngineConfig::XrayReality {
                server_name,
                public_key,
                short_id,
                ..
            } => ClientParameters::VlessReality {
                server_name: server_name.clone(),
                public_key: public_key.clone(),
                short_id: short_id.clone(),
            },
        };
        Endpoint {
            endpoint_id: self.id,
            display_name: self.label.clone(),
            advertise_host: self.advertise_host.clone(),
            advertise_port: self.advertise_port,
            enabled: true,
            health,
            parameters,
        }
    }
}

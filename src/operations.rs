use crate::{
    config::{self, Config, EndpointConfig, EngineConfig, InitArgs},
    engine, service, store,
};
use anyhow::{Context, Result, ensure};
use clap::{Subcommand, ValueEnum};
use ftlnav_ops::{
    artifact::{HYSTERIA, Release, XRAY},
    command,
    instance::Layout,
    lifecycle::Services,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    net::{TcpListener, UdpSocket},
    path::{Path, PathBuf},
};
use uuid::Uuid;

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Protocol {
    Hysteria2,
    Reality,
}

impl Protocol {
    fn release(self) -> Release {
        match self {
            Self::Hysteria2 => HYSTERIA,
            Self::Reality => XRAY,
        }
    }

    fn endpoint(self, config: &mut Config) -> Result<&mut EndpointConfig> {
        config
            .endpoints
            .iter_mut()
            .find(|endpoint| {
                matches!(
                    (self, &endpoint.core),
                    (Self::Hysteria2, EngineConfig::Hysteria2 { .. })
                        | (Self::Reality, EngineConfig::XrayReality { .. })
                )
            })
            .context("this protocol is not configured for the selected Outpost")
    }

    fn history(self) -> &'static str {
        match self {
            Self::Hysteria2 => "previous-hysteria.json",
            Self::Reality => "previous-xray.json",
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Stage {
    Applying,
    Committed,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Transaction {
    pub stage: Stage,
    pub original: Config,
    pub next: Config,
    #[serde(default)]
    pub history_name: Option<String>,
    #[serde(default)]
    pub prior_history: Option<Vec<u8>>,
}

pub(crate) fn recover_transaction(root: &Path) -> Result<()> {
    let marker = root.join("endpoint-transaction.json");
    if !marker.try_exists()? {
        return Ok(());
    }
    let record: Transaction = store::load_private(root, "endpoint-transaction.json")?;
    let chosen = match record.stage {
        Stage::Applying => {
            if let Some(name) = record.history_name.as_deref() {
                ensure!(
                    matches!(name, "previous-hysteria.json" | "previous-xray.json"),
                    "invalid endpoint history in transaction"
                );
                if let Some(bytes) = record.prior_history {
                    store::private_write(root, name, &bytes)?;
                } else if root.join(name).try_exists()? {
                    std::fs::remove_file(root.join(name))?;
                }
            }
            record.original
        }
        Stage::Committed => record.next,
    };
    store::private_write(root, "instance.json", &serde_json::to_vec_pretty(&chosen)?)?;
    std::fs::remove_file(marker)?;
    Ok(())
}

pub(crate) fn executable(endpoint: &EndpointConfig) -> &Path {
    match &endpoint.core {
        EngineConfig::Hysteria2 { executable, .. }
        | EngineConfig::XrayReality { executable, .. } => executable,
    }
}

#[derive(Subcommand)]
pub enum CoreAction {
    List,
    Install {
        protocol: Protocol,
        #[arg(long)]
        archive: Option<PathBuf>,
    },
    Use {
        protocol: Protocol,
        #[arg(long)]
        archive: Option<PathBuf>,
        /// Check and cache the verified core, showing impact without switching.
        #[arg(long)]
        plan: bool,
        /// Refuse a switch if the inspected configuration has changed.
        #[arg(long, conflicts_with = "plan")]
        if_digest: Option<String>,
    },
    Rollback {
        protocol: Protocol,
        /// Check the recorded executable without switching.
        #[arg(long)]
        plan: bool,
        /// Refuse a switch if the inspected configuration has changed.
        #[arg(long, conflicts_with = "plan")]
        if_digest: Option<String>,
    },
}

pub struct Apply {
    plan: bool,
    interactive: bool,
    expected: Option<String>,
}

impl Apply {
    pub fn preview() -> Self {
        Self {
            plan: true,
            interactive: false,
            expected: None,
        }
    }
    pub fn edit(interactive: bool, expected: Option<String>) -> Self {
        Self {
            plan: false,
            interactive,
            expected,
        }
    }
}

pub async fn core(layout: &Layout, action: CoreAction, interactive: bool) -> Result<Value> {
    let cache = layout.cache.join("cores");
    match action {
        CoreAction::List => {
            let releases = [HYSTERIA, XRAY].map(|release| {
                Ok::<_, anyhow::Error>(json!({
                    "engine": release.command, "version": release.version, "installed": release.installed(&cache)?,
                }))
            });
            let [hysteria, xray] = releases;
            Ok(json!({"releases":[hysteria?, xray?]}))
        }
        CoreAction::Install { protocol, archive } => {
            let release = protocol.release();
            let path = release.install(&cache, archive.as_deref()).await?;
            Ok(json!({"engine": release.command, "version": release.version, "executable": path}))
        }
        CoreAction::Use {
            protocol,
            archive,
            plan,
            if_digest,
        } => {
            let path = protocol
                .release()
                .install(&cache, archive.as_deref())
                .await?;
            switch_core(
                layout,
                protocol,
                Some(path),
                Apply {
                    plan,
                    interactive,
                    expected: if_digest,
                },
            )
            .await
        }
        CoreAction::Rollback {
            protocol,
            plan,
            if_digest,
        } => {
            switch_core(
                layout,
                protocol,
                None,
                Apply {
                    plan,
                    interactive,
                    expected: if_digest,
                },
            )
            .await
        }
    }
}

pub async fn prepare(
    layout: &Layout,
    profile: Option<&Path>,
    mut input: InitArgs,
    guided_cert: Option<ftlnav_ops::setup::Setup>,
    guided_beacon: Option<ftlnav_ops::setup::Setup>,
) -> Result<InitArgs> {
    if let Some(protocols) = &input.protocols {
        ensure!(!protocols.is_empty(), "choose at least one protocol");
        ensure!(
            protocols.contains(&Protocol::Hysteria2) || input.hysteria.is_none(),
            "--hysteria requires selecting Hysteria2"
        );
        ensure!(
            protocols.contains(&Protocol::Reality) || input.xray.is_none(),
            "--xray requires selecting REALITY"
        );
        let cache = layout.cache.join("cores");
        if protocols.contains(&Protocol::Hysteria2) && input.hysteria.is_none() {
            input.hysteria = Some(HYSTERIA.install(&cache, None).await?);
        }
        if protocols.contains(&Protocol::Reality) && input.xray.is_none() {
            input.xray = Some(XRAY.install(&cache, None).await?);
        }
    }
    if input.hysteria.is_some() && input.tls_cert.is_none() && input.tls_key.is_none() {
        let domain = input
            .tls_server_name
            .as_deref()
            .or(input.advertise_host.as_deref())
            .context("choose the Hysteria2 TLS hostname")?;
        if let Some(paths) =
            command::prepare_certificate(layout, profile, domain, guided_cert).await?
        {
            input.tls_cert = Some(paths.certificate);
            input.tls_key = Some(paths.key);
            input.tls_ca = input.tls_ca.or(paths.trust_ca);
        }
    }
    if input.reality_mode == Some(config::RealityMode::Managed) {
        let host = input
            .beacon_host
            .as_deref()
            .context("managed Beacon hostname is required")?;
        let beacon_layout = beacon_layout(layout);
        let certificates = ftlnav_ops::certificate::Certificates::new(&beacon_layout);
        let paths = if let (Some(cert), Some(key)) = (&input.beacon_cert, &input.beacon_key) {
            ensure!(
                input.tls_key.as_ref() != Some(key),
                "Beacon and Hysteria2 require independent private keys"
            );
            certificates
                .import(cert, key, input.beacon_ca.as_deref(), host, false)
                .await?
        } else if let Some(plan) = guided_beacon {
            plan.apply(&beacon_layout, host, false).await?
        } else {
            let existing = certificates.managed_paths();
            if existing.certificate.is_file() && existing.key.is_file() {
                existing
            } else {
                let mut options: ftlnav_ops::certificate::Options =
                    layout.profiles(profile)?.section("beacon")?;
                ensure!(
                    !options.staging,
                    "staging Beacon certificates cannot activate a service"
                );
                ensure!(
                    options.method.is_some(),
                    "set [outpost.beacon] ACME options or provide a Beacon certificate and key"
                );
                if options.domain.is_none() {
                    options.domain = Some(host.to_owned());
                }
                ensure!(
                    options.domain.as_deref() == Some(host),
                    "Beacon certificate profile domain differs from target hostname"
                );
                certificates.obtain(&options, false).await?
            }
        };
        input.beacon_cert = Some(paths.certificate);
        input.beacon_key = Some(paths.key);
        input.beacon_ca = paths.trust_ca;
    }
    if let (Some(tls), Some(beacon)) = (&input.tls_cert, &input.beacon_cert) {
        independent_material(tls, beacon).await?;
    }
    Ok(input)
}

pub(crate) async fn independent_material(tls: &Path, beacon: &Path) -> Result<()> {
    async fn public_key(cert: &Path) -> Result<Vec<u8>> {
        let mut command = tokio::process::Command::new("openssl");
        command
            .args(["x509", "-noout", "-pubkey", "-in"])
            .arg(cert)
            .kill_on_drop(true);
        let result =
            tokio::time::timeout(std::time::Duration::from_secs(10), command.output()).await??;
        ensure!(
            result.status.success() && !result.stdout.is_empty(),
            "cannot compare endpoint certificates"
        );
        Ok(result.stdout)
    }
    ensure!(
        public_key(tls).await? != public_key(beacon).await?,
        "Beacon and Hysteria2 require independent keys"
    );
    Ok(())
}

pub(crate) fn beacon_layout(layout: &Layout) -> Layout {
    let mut nested = layout.clone();
    nested.state = layout.state.join("beacon");
    nested
}

pub async fn preflight(input: &InitArgs) -> Result<()> {
    use crate::config::{ports, validate_target};

    let progress = ftlnav_ops::progress::Progress::stage(
        "Checking listeners and TLS targets",
        "检查监听地址与 TLS 目标",
    );
    crate::config::validate_init(input)?;
    let enabled = |protocol| {
        input
            .protocols
            .as_ref()
            .is_some_and(|values| values.contains(&protocol))
    };
    if input.hysteria.is_some() || enabled(Protocol::Hysteria2) {
        let (bind, _) = ports(input.hysteria_bind, input.hysteria_port)?;
        UdpSocket::bind(bind).context("Hysteria2 UDP listener unavailable")?;
        match (&input.tls_cert, &input.tls_key) {
            (Some(certificate), Some(key)) => {
                let host = input
                    .tls_server_name
                    .as_deref()
                    .or(input.advertise_host.as_deref())
                    .context("missing Hysteria2 TLS hostname")?;
                ftlnav_ops::certificate::verify(certificate, key, input.tls_ca.as_deref(), host)
                    .await?;
            }
            (None, None) => {}
            _ => anyhow::bail!("supply both Hysteria2 TLS certificate and private key"),
        }
    }
    if input.xray.is_some() || enabled(Protocol::Reality) {
        let (bind, _) = ports(input.xray_bind, input.xray_port)?;
        let listener = TcpListener::bind(bind).context("Xray TCP listener unavailable")?;
        if input.reality_mode == Some(config::RealityMode::Managed) {
            let port = input.beacon_port.unwrap_or(28445);
            TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port))
                .context("managed Beacon loopback port unavailable")?;
            if let (Some(cert), Some(key), Some(host)) =
                (&input.beacon_cert, &input.beacon_key, &input.beacon_host)
            {
                ftlnav_ops::certificate::verify(cert, key, input.beacon_ca.as_deref(), host)
                    .await?;
            }
        } else {
            let target = validate_target(
                input
                    .reality_target
                    .as_deref()
                    .context("missing REALITY target")?,
            )?;
            let server_name = input
                .reality_server_name
                .as_deref()
                .context("missing REALITY SNI")?;
            engine::check_reality_target(&target, server_name, input.reality_ca.as_deref()).await?;
        }
        drop(listener);
    }
    progress.finish();
    Ok(())
}

pub async fn check(config: &Config, listeners: bool) -> Result<()> {
    if let Some(beacon) = &config.beacon {
        if listeners {
            TcpListener::bind(beacon.bind).context("managed Beacon loopback port unavailable")?;
        }
        ftlnav_ops::certificate::verify(
            &beacon.certificate,
            &beacon.key,
            beacon.trust_ca.as_deref(),
            &beacon.hostname,
        )
        .await?;
    }
    for endpoint in &config.endpoints {
        if listeners {
            match endpoint.core {
                EngineConfig::Hysteria2 { .. } => {
                    UdpSocket::bind(endpoint.bind).context("Hysteria2 UDP listener unavailable")?;
                }
                EngineConfig::XrayReality { .. } => {
                    TcpListener::bind(endpoint.bind).context("Xray TCP listener unavailable")?;
                }
            }
        }
        if config.beacon.is_some() {
            engine::check_endpoint_without_target(endpoint).await?;
        } else {
            engine::check_endpoint(endpoint).await?;
        }
    }
    Ok(())
}

pub async fn restore(layout: &Layout, input: &Path) -> Result<Value> {
    let mut config: Config = command::restore(layout, input)?;
    config::renew_identity(&mut config)?;
    check(&config, true).await?;
    store::create_directory(&layout.state)?;
    let _lock = store::service_lock(&layout.state)?;
    ensure!(
        !layout.state.join("instance.json").try_exists()?
            && !layout.state.join("state.sqlite").try_exists()?,
        "this instance was initialized during restore"
    );
    store::private_write(
        &layout.state,
        "instance.json",
        &serde_json::to_vec_pretty(&config)?,
    )?;
    Ok(
        json!({"restored": true, "instance_id": config.instance_id, "requires_fresh_federation": true}),
    )
}

async fn check_change(root: &Path, config: &Config, endpoint: &EndpointConfig) -> Result<()> {
    if let (Some(beacon), EngineConfig::XrayReality { .. }) = (&config.beacon, &endpoint.core)
        && !root.join("admin.sock").try_exists()?
    {
        // The managed listener shares the daemon's lifetime. Offline changes
        // validate its files without mistaking another listener for our own.
        ftlnav_ops::certificate::verify(
            &beacon.certificate,
            &beacon.key,
            beacon.trust_ca.as_deref(),
            &beacon.hostname,
        )
        .await?;
        return engine::check_endpoint_without_target(endpoint).await;
    }
    engine::check_endpoint(endpoint).await
}

async fn switch_core(
    layout: &Layout,
    protocol: Protocol,
    path: Option<PathBuf>,
    apply: Apply,
) -> Result<Value> {
    let root = &layout.state;
    store::check_directory(root)?;
    let services = Services::new(layout)?;
    let _maintenance = services.lock()?;
    let config: Config = store::load_private(root, "instance.json")?;
    let path = match path {
        Some(path) => path,
        None => store::load_private(root, protocol.history())?,
    };
    let mut changed = config.clone();
    let endpoint = protocol.endpoint(&mut changed)?;
    let old_path = match &mut endpoint.core {
        EngineConfig::Hysteria2 { executable, .. }
        | EngineConfig::XrayReality { executable, .. } => {
            std::mem::replace(executable, path.clone())
        }
    };
    check_change(root, &config, endpoint).await?;
    if !apply.plan && apply.expected.is_none() && old_path == path {
        return Ok(json!({"changed": false, "executable": path}));
    }
    let target = endpoint.id;
    let plan_only = apply.plan;
    let running = apply_settings(layout, &config, &changed, target, apply).await?;
    if plan_only || running["applied"] == false {
        return Ok(running);
    }
    Ok(
        json!({"changed": old_path != path, "executable": path, "managed_service_restarted":false, "operation":running}),
    )
}

pub async fn edit_endpoint(
    layout: &Layout,
    id: Uuid,
    bind: Option<std::net::SocketAddr>,
    label: Option<String>,
    public_host: Option<String>,
    public_port: Option<u16>,
    apply: Apply,
) -> Result<Value> {
    ensure!(
        bind.is_some() || label.is_some() || public_host.is_some() || public_port.is_some(),
        "select at least one endpoint setting"
    );
    let root = &layout.state;
    store::check_directory(root)?;
    let services = Services::new(layout)?;
    let _maintenance = services.lock()?;
    let config: Config = store::load_private(root, "instance.json")?;
    let mut changed = config.clone();
    let endpoint = changed
        .endpoints
        .iter_mut()
        .find(|endpoint| endpoint.id == id)
        .context("unknown endpoint")?;
    if let Some(bind) = bind {
        ensure!(bind.port() != 0, "listener port cannot be zero");
        if bind != endpoint.bind {
            match endpoint.core {
                EngineConfig::Hysteria2 { .. } => {
                    UdpSocket::bind(bind).context("new UDP listener is unavailable")?;
                }
                EngineConfig::XrayReality { .. } => {
                    TcpListener::bind(bind).context("new TCP listener is unavailable")?;
                }
            }
        }
        endpoint.bind = bind;
    }
    if let Some(label) = label {
        ensure!(
            !label.trim().is_empty()
                && label.chars().count() <= 48
                && !label.chars().any(char::is_control),
            "endpoint label must be 1 to 48 printable characters"
        );
        endpoint.label = label;
    }
    if let Some(host) = public_host {
        endpoint.advertise_host = config::host(&host)?;
    }
    if let Some(port) = public_port {
        ensure!(port != 0, "advertised port cannot be zero");
        endpoint.advertise_port = port;
    }
    let target_id = endpoint.id;
    let target_changed = endpoint.bind
        != config
            .endpoints
            .iter()
            .find(|item| item.id == id)
            .unwrap()
            .bind
        || serde_json::to_value(&endpoint.core)?
            != serde_json::to_value(
                &config
                    .endpoints
                    .iter()
                    .find(|item| item.id == id)
                    .unwrap()
                    .core,
            )?;
    if target_changed {
        check_change(root, &config, endpoint).await?;
    }
    let endpoint = endpoint.published(ftlnav_spec::EndpointHealth::Unknown);
    let result = apply_settings(layout, &config, &changed, target_id, apply).await?;
    Ok(json!({"endpoint": endpoint, "managed_service_restarted":false, "operation": result}))
}

async fn apply_settings(
    layout: &Layout,
    original: &Config,
    changed: &Config,
    target: Uuid,
    apply: Apply,
) -> Result<Value> {
    let root = &layout.state;
    let before = original
        .endpoints
        .iter()
        .find(|e| e.id == target)
        .context("unknown endpoint")?;
    let after = changed
        .endpoints
        .iter()
        .find(|e| e.id == target)
        .context("unknown endpoint")?;
    let restart = before.bind != after.bind
        || serde_json::to_value(&before.core)? != serde_json::to_value(&after.core)?;
    let preview = json!({
        "target":target,
        "config_digest":hex::encode(Sha256::digest(serde_json::to_vec(original)?)),
        "target_restarted":restart,
        "neighbor_restarted":false,
        "old_bind":before.bind,
        "new_bind":after.bind,
        "old_advertise_host":before.advertise_host,
        "new_advertise_host":after.advertise_host,
        "old_advertise_port":before.advertise_port,
        "new_advertise_port":after.advertise_port,
        "old_label":before.label,
        "new_label":after.label,
        "old_executable":executable(before),
        "new_executable":executable(after),
        "restart_reason": if before.bind != after.bind { "listener" } else if restart { "core" } else { "none" },
        "subscription_refresh_required": before.advertise_port != after.advertise_port || before.advertise_host != after.advertise_host || before.label != after.label,
        "public_reachability":"unknown",
        "core_changed":serde_json::to_value(&before.core)? != serde_json::to_value(&after.core)?,
    });
    ensure!(
        !root.join("endpoint-transaction.json").try_exists()?
            && !root.join("certificate-activation.json").try_exists()?,
        "pending maintenance recovery required"
    );
    if let Some(expected) = apply.expected {
        ensure!(
            preview["config_digest"] == expected,
            "stale endpoint plan; inspect the current instance"
        );
    }
    if apply.plan {
        return Ok(json!({"plan":preview,"applied":false}));
    }
    if apply.interactive {
        crate::terminal::summary(&preview);
        if crate::terminal::confirm("Apply this endpoint change? / 确认应用本次端点变更？")?
            != Some(true)
        {
            return Ok(json!({"plan":preview,"applied":false,"cancelled":true}));
        }
    }
    if root.join("admin.sock").try_exists()? {
        let result = service::call(
            root,
            crate::app::Command::Reconfigure {
                expected_digest: preview["config_digest"].as_str().unwrap().to_owned(),
                target,
                next: changed.clone(),
            },
        )
        .await?;
        return Ok(json!({"plan":preview,"result":result,"applied":true}));
    }
    let _lock = store::service_lock(root)?;
    let _activation = crate::activation::lock(root)?;
    ensure!(
        !root.join("endpoint-transaction.json").try_exists()?
            && !root.join("certificate-activation.json").try_exists()?,
        "pending maintenance recovery required"
    );
    let current: Config = store::load_private(root, "instance.json")?;
    ensure!(
        serde_json::to_value(&current)? == serde_json::to_value(original)?,
        "stale endpoint plan; inspect the current instance"
    );
    let history_name = (executable(before) != executable(after)).then_some(match &before.core {
        EngineConfig::Hysteria2 { .. } => Protocol::Hysteria2.history(),
        EngineConfig::XrayReality { .. } => Protocol::Reality.history(),
    });
    let mut record = Transaction {
        stage: Stage::Applying,
        original: original.clone(),
        next: changed.clone(),
        history_name: history_name.map(str::to_owned),
        prior_history: prior_history(root, history_name)?,
    };
    store::private_write(
        root,
        "endpoint-transaction.json",
        &serde_json::to_vec(&record)?,
    )?;
    let saved = (|| -> Result<()> {
        if let Some(name) = history_name {
            store::private_write(root, name, &serde_json::to_vec(executable(before))?)?;
        }
        store::private_write(root, "instance.json", &serde_json::to_vec_pretty(changed)?)?;
        record.stage = Stage::Committed;
        store::private_write(
            root,
            "endpoint-transaction.json",
            &serde_json::to_vec(&record)?,
        )
    })();
    if let Err(error) = saved {
        recover_transaction(root).context("offline update interrupted; recovery required")?;
        return Err(error);
    }
    std::fs::remove_file(root.join("endpoint-transaction.json"))?;
    Ok(json!({"plan":preview,"applied":true,"runtime":"stopped"}))
}

pub(crate) fn prior_history(root: &Path, name: Option<&str>) -> Result<Option<Vec<u8>>> {
    let Some(name) = name else {
        return Ok(None);
    };
    if !root.join(name).try_exists()? {
        return Ok(None);
    }
    let path: PathBuf = store::load_private(root, name)?;
    Ok(Some(serde_json::to_vec(&path)?))
}

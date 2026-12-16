use crate::{
    config::{self, Config, EndpointConfig, EngineConfig, InitArgs},
    engine, store,
};
use anyhow::{Context, Result, bail, ensure};
use clap::{Subcommand, ValueEnum};
use ftlnav_ops::{
    artifact::{HYSTERIA, Release, XRAY},
    command,
    instance::Layout,
    lifecycle::Services,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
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
    },
    Rollback {
        protocol: Protocol,
    },
}

pub async fn core(layout: &Layout, action: CoreAction) -> Result<Value> {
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
        CoreAction::Use { protocol, archive } => {
            let release = protocol.release();
            let path = release.install(&cache, archive.as_deref()).await?;
            switch_core(layout, protocol, path).await
        }
        CoreAction::Rollback { protocol } => {
            let path = store::load_private(&layout.state, protocol.history())?;
            switch_core(layout, protocol, path).await
        }
    }
}

pub async fn prepare(
    layout: &Layout,
    profile: Option<&Path>,
    mut input: InitArgs,
    guided_cert: Option<ftlnav_ops::setup::Setup>,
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
    Ok(input)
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
        drop(listener);
    }
    progress.finish();
    Ok(())
}

pub async fn check(config: &Config, listeners: bool) -> Result<()> {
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
        engine::check_endpoint(endpoint).await?;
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

async fn switch_core(layout: &Layout, protocol: Protocol, path: PathBuf) -> Result<Value> {
    let root = &layout.state;
    store::check_directory(root)?;
    let services = Services::new(layout)?;
    let _maintenance = services.lock()?;
    let config: Config = store::load_private(root, "instance.json")?;
    let mut changed = config.clone();
    let endpoint = protocol.endpoint(&mut changed)?;
    let old_path = match &mut endpoint.core {
        EngineConfig::Hysteria2 { executable, .. }
        | EngineConfig::XrayReality { executable, .. } => {
            std::mem::replace(executable, path.clone())
        }
    };
    engine::check_endpoint(endpoint).await?;
    if old_path == path {
        return Ok(json!({"changed": false, "executable": path}));
    }
    let history = serde_json::to_vec(&old_path)?;
    let running = apply_settings(
        layout,
        &services,
        &config,
        &changed,
        Some((protocol.history(), &history)),
    )
    .await?;
    Ok(json!({"changed": true, "executable": path, "managed_service_restarted": running}))
}

pub async fn edit_endpoint(
    layout: &Layout,
    id: Uuid,
    bind: Option<std::net::SocketAddr>,
    public_host: Option<String>,
    public_port: Option<u16>,
) -> Result<Value> {
    ensure!(
        bind.is_some() || public_host.is_some() || public_port.is_some(),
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
    if let Some(host) = public_host {
        endpoint.advertise_host = config::host(&host)?;
    }
    if let Some(port) = public_port {
        ensure!(port != 0, "advertised port cannot be zero");
        endpoint.advertise_port = port;
    }
    engine::check_endpoint(endpoint).await?;
    let endpoint = endpoint.published(ftlnav_spec::EndpointHealth::Unknown);
    let running = apply_settings(layout, &services, &config, &changed, None).await?;
    Ok(json!({"endpoint": endpoint, "managed_service_restarted": running}))
}

async fn apply_settings(
    layout: &Layout,
    services: &Services<'_>,
    original: &Config,
    changed: &Config,
    history: Option<(&str, &[u8])>,
) -> Result<bool> {
    let root = &layout.state;
    let running = services.status().await?.active == Some(true);
    if running {
        services.stop().await?;
    }
    let result = (|| {
        let _lock = store::service_lock(root)?;
        if let Some((name, data)) = history {
            store::private_write(root, name, data)?;
        }
        store::private_write(root, "instance.json", &serde_json::to_vec_pretty(changed)?)?;
        Ok::<_, anyhow::Error>(())
    })();
    if let Err(error) = result {
        if running {
            services
                .start()
                .await
                .context("could not restart after a rejected settings change")?;
        }
        return Err(error);
    }
    if running && let Err(failure) = services.start().await {
        services.stop().await?;
        {
            let _lock = store::service_lock(root)?;
            store::private_write(root, "instance.json", &serde_json::to_vec_pretty(original)?)?;
        }
        services
            .start()
            .await
            .context("could not restore the prior instance settings")?;
        bail!("settings change was reverted: {failure}");
    }
    Ok(running)
}

#[cfg(target_os = "linux")]
mod activation;
#[cfg(target_os = "linux")]
mod app;
#[cfg(target_os = "linux")]
mod beacon;
#[cfg(target_os = "linux")]
mod config;
#[cfg(target_os = "linux")]
mod engine;
#[cfg(target_os = "linux")]
mod federation;
#[cfg(target_os = "linux")]
mod geoip;
#[cfg(target_os = "linux")]
mod live_flows;
#[cfg(target_os = "linux")]
mod operations;
#[cfg(target_os = "linux")]
mod service;
#[cfg(target_os = "linux")]
mod store;
#[cfg(target_os = "linux")]
mod telemetry_collector;
#[cfg(target_os = "linux")]
mod terminal;

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("FTL Nav Outpost runs on Linux.");
    std::process::exit(1);
}

#[cfg(target_os = "linux")]
mod cli {
    use super::{app::Command, config, operations, service, store, terminal};
    use anyhow::{Context, Result, bail, ensure};
    use clap::{Parser, Subcommand};
    use ftlnav_ops::invitation::Invitation;
    use ftlnav_ops::{
        command::{self, BackupAction, CertificateAction, ServiceAction, Update},
        instance::{Layout, Product},
    };
    use ftlnav_spec::{EndpointHealth, Secret};
    use serde_json::{Value, json};
    use std::path::{Path, PathBuf};
    use uuid::Uuid;

    #[derive(Parser)]
    #[command(
        name = "ftlnav-outpost",
        version,
        about = "Manage an autonomous FTL Nav Outpost"
    )]
    struct Options {
        #[arg(long, global = true)]
        data_dir: Option<PathBuf>,
        #[arg(long, global = true)]
        instance: Option<String>,
        #[arg(long, global = true)]
        profile: Option<PathBuf>,
        #[arg(long, global = true)]
        json: bool,
        #[arg(
            long,
            global = true,
            help = "Select en-US or zh-CN for this invocation"
        )]
        lang: Option<String>,
        #[arg(long, global = true, help = "Disable terminal animation")]
        no_animation: bool,
        #[command(subcommand)]
        action: Option<Action>,
    }

    #[derive(Subcommand)]
    enum Action {
        /// Configure a new instance after previewing its own listeners.
        Init {
            #[command(flatten)]
            inputs: Box<config::InitArgs>,
            #[arg(long)]
            yes: bool,
            #[arg(long)]
            install_service: bool,
        },
        /// Show local runtime and endpoints.
        Status,
        /// Inspect locally owned proxy endpoints.
        Endpoint {
            #[command(subcommand)]
            action: Option<EndpointAction>,
        },
        /// Manage one isolated Hub relationship at a time.
        Hub {
            #[command(subcommand)]
            action: Option<HubAction>,
        },
        /// Verify endpoint configuration and upstream binary readiness.
        Doctor,
        /// Run this Outpost in the foreground.
        Serve,
        /// Discover installed named and legacy instances.
        Instances,
        /// Inspect profile values and sources without applying them.
        Config {
            #[command(subcommand)]
            action: ConfigAction,
        },
        /// View or set the terminal language.
        Language { lang: Option<String> },
        /// View or set the terminal side rail mode (on, off, outer-only, inner-only).
        Rail { mode: Option<String> },
        /// Manage and verify upstream core versions.
        Core {
            #[command(subcommand)]
            action: operations::CoreAction,
        },
        /// Manage TLS certificates for this instance.
        Cert {
            #[command(subcommand)]
            action: CertificateAction,
        },
        /// Renew or schedule the independent managed Beacon certificate.
        Beacon {
            #[command(subcommand)]
            action: BeaconAction,
        },
        /// Manage the instance's own systemd user unit.
        Service {
            #[command(subcommand)]
            action: ServiceAction,
        },
        /// Back up instance settings or restore with fresh identities.
        Backup {
            #[command(subcommand)]
            action: BackupAction,
        },
        /// Verify and install a candidate for this instance or roll back.
        Update(Update),
        /// Remove the selected instance's managed unit while retaining its state.
        Uninstall {
            #[arg(long)]
            yes: bool,
        },
    }

    #[derive(Subcommand)]
    enum BeaconAction {
        Status,
        /// Verify and activate an independently issued Beacon certificate.
        Import {
            #[arg(long)]
            certificate: PathBuf,
            #[arg(long)]
            key: PathBuf,
            #[arg(long)]
            trust_ca: Option<PathBuf>,
        },
        Renew,
        Schedule,
    }

    #[derive(Subcommand)]
    enum ConfigAction {
        /// Inspect profile values and sources without applying them.
        Inspect {
            #[command(flatten)]
            inputs: Box<config::InitArgs>,
        },
    }

    #[derive(Subcommand)]
    enum EndpointAction {
        List,
        Plan {
            id: Uuid,
            #[arg(long)]
            bind: Option<std::net::SocketAddr>,
            #[arg(long)]
            label: Option<String>,
            #[arg(long)]
            advertise_host: Option<String>,
            #[arg(long)]
            advertise_port: Option<u16>,
        },
        Edit {
            id: Uuid,
            /// Refuse an edit if the inspected configuration has changed.
            #[arg(long)]
            if_digest: Option<String>,
            #[arg(long)]
            bind: Option<std::net::SocketAddr>,
            #[arg(long)]
            label: Option<String>,
            #[arg(long)]
            advertise_host: Option<String>,
            #[arg(long)]
            advertise_port: Option<u16>,
        },
    }

    #[derive(Subcommand)]
    enum HubAction {
        List,
        Join {
            #[arg(long)]
            origin: Option<String>,
            #[arg(long)]
            hub_id: Option<Uuid>,
            #[arg(long)]
            invite_file: Option<PathBuf>,
            #[arg(long)]
            ca_file: Option<PathBuf>,
        },
        Grant {
            id: Uuid,
            #[arg(long, value_delimiter = ',', required = true)]
            endpoints: Vec<Uuid>,
            #[arg(long, default_value_t = 32)]
            quota: u32,
            #[arg(long, default_value_t = 604_800)]
            ttl_secs: u64,
        },
        Revoke {
            id: Uuid,
        },
    }

    pub async fn run() -> Result<()> {
        use ftlnav_ops::terminal as ui;
        let options: Options = ui::parse_cli();
        let structured = options.json;
        let interactive = !structured && terminal::interactive();
        let ask = interactive
            && !matches!(
                &options.action,
                Some(
                    Action::Config { .. }
                        | Action::Language { .. }
                        | Action::Rail { .. }
                        | Action::Init { yes: true, .. }
                        | Action::Serve
                )
            );
        let cancellable = interactive && !matches!(&options.action, Some(Action::Serve));
        ftlnav_ops::progress::configure(structured, interactive, options.no_animation);
        let result = async {
            if !ui::initialize(options.lang.as_deref(), ask)? {
                return Ok(None);
            }
            if interactive {
                ui::intro(ui::text("FTL Nav Outpost"))?;
            }
            if cancellable {
                ui::interruptible(execute(options)).await
            } else {
                execute(options).await
            }
        }
        .await;
        if structured {
            match result {
                Ok(Some(value)) => println!("{}", serde_json::to_string(&value)?),
                Ok(None) => {}
                Err(error) => {
                    println!("{}", json!({ "ok": false, "error": error.to_string() }));
                    std::process::exit(1);
                }
            }
        } else if interactive {
            ui::human_result(result)?;
        } else if let Some(value) = result? {
            println!("{}", serde_json::to_string_pretty(&value)?);
        }
        Ok(())
    }

    fn init_defaults() -> Value {
        json!({"protocols":["hysteria2"],"hysteria_bind":config::DEFAULT_BIND,"hysteria_port":18443,
            "xray_bind":config::DEFAULT_BIND,"xray_port":18443})
    }

    fn managed_tls_name(layout: &Layout) -> Result<Option<String>> {
        let config: config::Config = store::load_private(&layout.state, "instance.json")?;
        let managed = ftlnav_ops::certificate::Certificates::new(layout).managed_paths();
        Ok(config
            .endpoints
            .into_iter()
            .find_map(|endpoint| match endpoint.core {
                config::EngineConfig::Hysteria2 {
                    certificate,
                    key,
                    server_name,
                    ..
                } if certificate == managed.certificate && key == managed.key => Some(server_name),
                _ => None,
            }))
    }

    async fn execute(options: Options) -> Result<Option<Value>> {
        let profile = options.profile.as_deref();
        let can_prompt = !options.json && terminal::interactive();
        let action = match options.action {
            Some(action) => action,
            None if can_prompt => match terminal::main_menu()? {
                None | Some(terminal::MenuAction::Quit) => return Ok(None),
                Some(terminal::MenuAction::Init) => Action::Init {
                    inputs: Box::default(),
                    yes: false,
                    install_service: false,
                },
                Some(terminal::MenuAction::Status) => Action::Status,
                Some(terminal::MenuAction::Endpoint) => Action::Endpoint { action: None },
                Some(terminal::MenuAction::Hub) => Action::Hub { action: None },
                Some(terminal::MenuAction::Service) => {
                    let Some(action) = terminal::service_action()? else {
                        return Ok(None);
                    };
                    Action::Service { action }
                }
                Some(terminal::MenuAction::Doctor) => Action::Doctor,
            },
            None => Action::Status,
        };
        if let Action::Language { lang } = &action {
            return ftlnav_ops::terminal::change_language(lang.as_deref(), can_prompt);
        }
        if let Action::Rail { mode } = &action {
            return ftlnav_ops::terminal::change_rail(mode.as_deref(), can_prompt);
        }
        let instance = if matches!(&action, Action::Init { yes: false, .. })
            && can_prompt
            && options.instance.is_none()
            && options.data_dir.is_none()
        {
            let Some(instance) = terminal::input("Instance name", "default", true)? else {
                return Ok(None);
            };
            Some(instance)
        } else {
            options.instance
        };
        let layout = Layout::resolve(Product::Outpost, instance.as_deref(), options.data_dir)?;
        let root = &layout.state;
        let result = match action {
            Action::Config {
                action: ConfigAction::Inspect { inputs },
            } => layout
                .profiles(profile)?
                .inspect(&inputs, &init_defaults())?,
            Action::Language { .. } | Action::Rail { .. } => {
                unreachable!("handled before resolving the instance")
            }
            Action::Init {
                inputs,
                yes,
                install_service,
            } => {
                if can_prompt && !yes && root.join("instance.json").try_exists()? {
                    let domain = managed_tls_name(&layout)?;
                    return ftlnav_ops::setup::manage_with_certificate(
                        &layout,
                        domain.as_deref(),
                        &terminal::SETUP,
                        |action| {
                            crate::activation::certificate(
                                &layout,
                                profile,
                                action,
                                Some(&terminal::SETUP),
                                domain.as_deref(),
                            )
                        },
                    )
                    .await;
                }
                ensure!(
                    !root.join("instance.json").exists(),
                    "this Outpost is already initialized"
                );
                ensure!(
                    yes || can_prompt,
                    "noninteractive initialization requires --yes"
                );
                let defaults = layout.profiles(profile)?;
                let sources = if can_prompt && !yes {
                    Some(defaults.inspect(&inputs, &init_defaults())?)
                } else {
                    None
                };
                let mut inputs = defaults.init(*inputs)?;
                if let Some(sources) = sources.as_ref() {
                    let Some(answers) = terminal::wizard(inputs, sources)? else {
                        return Ok(None);
                    };
                    inputs = answers;
                }
                let install_service = if can_prompt && !yes && !install_service {
                    let Some(answer) = terminal::confirm(
                        "Install and start this instance as a systemd user service?",
                    )?
                    else {
                        return Ok(None);
                    };
                    answer
                } else {
                    install_service
                };
                operations::preflight(&inputs).await?;
                let needs_hysteria = inputs.hysteria.is_some()
                    || inputs.protocols.as_ref().is_some_and(|protocols| {
                        protocols.contains(&operations::Protocol::Hysteria2)
                    });
                let guided_cert = if can_prompt
                    && !yes
                    && needs_hysteria
                    && inputs.tls_cert.is_none()
                    && inputs.tls_key.is_none()
                    && !ftlnav_ops::certificate::Certificates::new(&layout)
                        .managed_paths()
                        .certificate
                        .is_file()
                {
                    let host = inputs
                        .tls_server_name
                        .as_deref()
                        .or(inputs.advertise_host.as_deref())
                        .context("Hysteria2 TLS hostname is required")?;
                    let Some(options) =
                        ftlnav_ops::setup::ask(&layout, profile, host, &terminal::SETUP).await?
                    else {
                        return Ok(None);
                    };
                    Some(options)
                } else {
                    None
                };
                let guided_beacon = if can_prompt
                    && !yes
                    && inputs.reality_mode == Some(config::RealityMode::Managed)
                    && inputs.beacon_cert.is_none()
                    && inputs.beacon_key.is_none()
                    && !ftlnav_ops::certificate::Certificates::new(&operations::beacon_layout(
                        &layout,
                    ))
                    .managed_paths()
                    .certificate
                    .is_file()
                {
                    let host = inputs
                        .beacon_host
                        .as_deref()
                        .context("managed Beacon hostname is required")?;
                    let Some(plan) = ftlnav_ops::setup::ask_for_section(
                        &layout,
                        profile,
                        host,
                        &terminal::SETUP,
                        "beacon",
                    )
                    .await?
                    else {
                        return Ok(None);
                    };
                    Some(plan)
                } else {
                    None
                };
                if can_prompt && !yes {
                    let reality = inputs.xray.is_some()
                        || inputs
                            .protocols
                            .as_ref()
                            .is_some_and(|items| items.contains(&operations::Protocol::Reality));
                    let hysteria_ports = needs_hysteria
                        .then(|| config::ports(inputs.hysteria_bind, inputs.hysteria_port))
                        .transpose()?;
                    let reality_ports = reality
                        .then(|| config::ports(inputs.xray_bind, inputs.xray_port))
                        .transpose()?;
                    if let Some(sources) = sources {
                        terminal::summary(&defaults.review(sources, &inputs)?);
                    }
                    terminal::summary(&json!({
                        "instance": layout.name, "state": root,
                        "public_host": inputs.advertise_host,
                        "hysteria_udp": hysteria_ports.map(|ports| ports.0),
                        "hysteria_public_port": hysteria_ports.map(|ports| ports.1),
                        "reality_tcp": reality_ports.map(|ports| ports.0),
                        "reality_public_port": reality_ports.map(|ports| ports.1),
                        "reality_target": inputs.reality_target, "reality_sni": inputs.reality_server_name,
                        "reality_mode": inputs.reality_mode,
                        "beacon_host": inputs.beacon_host, "beacon_loopback_port": inputs.beacon_port,
                        "beacon_certificate": guided_beacon.as_ref().map(|plan| plan.method()),
                        "beacon_credential": guided_beacon.as_ref().and_then(|plan| plan.credential()),
                        "certificate": guided_cert.as_ref().map(|plan| plan.method()),
                        "certificate_credential": guided_cert.as_ref().and_then(|plan| plan.credential()),
                        "install_service": install_service,
                    }));
                    if terminal::confirm(
                        "Apply this configuration and provision the selected components?",
                    )? != Some(true)
                    {
                        return Ok(None);
                    }
                }
                store::create_directory(root)?;
                let lock = store::service_lock(root)?;
                ensure!(
                    !root.join("instance.json").try_exists()?,
                    "this Outpost was initialized while setup was open"
                );
                let inputs =
                    operations::prepare(&layout, profile, inputs, guided_cert, guided_beacon)
                        .await?;
                let config = config::build(inputs)?;
                operations::check(&config, true).await?;
                let preview = json!({
                    "instance_id": config.instance_id, "name": config.name,
                    "endpoints": config.endpoints.iter().map(|endpoint| {
                        json!({"bind": endpoint.bind, "client": endpoint.published(EndpointHealth::Unknown)})
                    }).collect::<Vec<_>>()
                });
                store::private_write(root, "instance.json", &serde_json::to_vec_pretty(&config)?)?;
                let _ = ftlnav_ops::local_admin_v2::OperationCoordinator::open(root);
                drop(lock);
                let managed = command::finish_setup(&layout, install_service).await;
                if yes && install_service {
                    ensure!(
                        managed.pointer("/service/active").and_then(Value::as_bool) == Some(true),
                        "configuration saved, but the user service failed: {}",
                        managed["service"]
                    );
                }
                json!({"initialized": true, "configuration": preview,
                       "managed_service": install_service.then(|| &managed["service"]),
                       "renewal": managed["renewal"],
                       "service_state": if managed.pointer("/service/active").and_then(Value::as_bool) == Some(true) {
                           "running"
                       } else {
                           "configured"
                       },
                       "next": "Accept a Hub invitation with ftlnav-outpost hub join"})
            }
            Action::Serve => {
                service::run(&layout).await?;
                return Ok(None);
            }
            Action::Status if !root.join("admin.sock").exists() => {
                if root.join("instance.json").exists() {
                    let config: config::Config = store::load_private(root, "instance.json")?;
                    json!({"service": "stopped", "instance_id": config.instance_id, "name": config.name})
                } else {
                    json!({"service": "uninitialized", "next": "init"})
                }
            }
            Action::Status => service::call(root, Command::Status).await?,
            Action::Endpoint { action } => match action {
                Some(EndpointAction::Plan {
                    id,
                    bind,
                    label,
                    advertise_host,
                    advertise_port,
                }) => {
                    operations::edit_endpoint(
                        &layout,
                        id,
                        bind,
                        label,
                        advertise_host,
                        advertise_port,
                        operations::Apply::preview(),
                    )
                    .await?
                }
                Some(EndpointAction::Edit {
                    id,
                    if_digest,
                    bind,
                    label,
                    advertise_host,
                    advertise_port,
                }) => {
                    operations::edit_endpoint(
                        &layout,
                        id,
                        bind,
                        label,
                        advertise_host,
                        advertise_port,
                        operations::Apply::edit(can_prompt, if_digest),
                    )
                    .await?
                }
                _ if root.join("admin.sock").exists() => {
                    service::call(root, Command::Endpoints).await?
                }
                _ => {
                    let config: config::Config = store::load_private(root, "instance.json")?;
                    json!(
                        config
                            .endpoints
                            .iter()
                            .map(|endpoint| endpoint.published(EndpointHealth::Unknown))
                            .collect::<Vec<_>>()
                    )
                }
            },
            Action::Hub { action } => {
                let command = match action {
                    None if can_prompt => {
                        let Some(command) = guided_hub(root).await? else {
                            return Ok(None);
                        };
                        command
                    }
                    None | Some(HubAction::List) => Command::List,
                    Some(HubAction::Join {
                        origin,
                        hub_id,
                        invite_file,
                        ca_file,
                    }) => match invite_file {
                        Some(path) => join_invitation(origin, hub_id, &path, ca_file)?,
                        None if can_prompt => {
                            let origin =
                                origin.context("provide --origin with manual token entry")?;
                            let hub_id =
                                hub_id.context("provide --hub-id with manual token entry")?;
                            let Some(token) = terminal::read_secret("Invitation token")? else {
                                return Ok(None);
                            };
                            Command::Join {
                                origin,
                                hub_id,
                                invitation: Secret(token),
                                ca_file,
                            }
                        }
                        None => bail!("use --invite-file with a private invitation file"),
                    },
                    Some(HubAction::Grant {
                        id,
                        endpoints,
                        quota,
                        ttl_secs,
                    }) => Command::Grant {
                        id,
                        endpoints,
                        quota,
                        ttl_secs,
                    },
                    Some(HubAction::Revoke { id }) => Command::Revoke { id },
                };
                service::call(root, command).await?
            }
            Action::Doctor => {
                let config: config::Config = store::load_private(root, "instance.json")?;
                operations::check(&config, false).await?;
                json!({"configuration": "valid", "instance_id": config.instance_id,
                    "endpoint_count": config.endpoints.len(), "runtime": root.join("admin.sock").exists()})
            }
            Action::Instances => json!({"instances": layout.list()?}),
            Action::Core { action } => operations::core(&layout, action, can_prompt).await?,
            Action::Cert { action } => {
                if let CertificateAction::Setup { host } = &action
                    && root.join("instance.json").try_exists()?
                {
                    ensure!(
                        managed_tls_name(&layout)?.as_deref() == Some(host),
                        "use the configured hostname of a managed TLS listener"
                    );
                }
                let host = if root.join("instance.json").try_exists()? {
                    managed_tls_name(&layout)?
                } else {
                    None
                };
                crate::activation::certificate(
                    &layout,
                    profile,
                    action,
                    can_prompt.then_some(&terminal::SETUP),
                    host.as_deref(),
                )
                .await?
            }
            Action::Beacon { action } => {
                let config: config::Config = store::load_private(root, "instance.json")?;
                let beacon = config
                    .beacon
                    .as_ref()
                    .context("managed Beacon is not configured")?;
                let beacon_layout = operations::beacon_layout(&layout);
                let certificates = ftlnav_ops::certificate::Certificates::new(&beacon_layout);
                match action {
                    BeaconAction::Status => json!({"beacon": "managed", "host": beacon.hostname,
                        "renewable": certificates.renewable()?, "certificate": beacon.certificate}),
                    BeaconAction::Import {
                        certificate,
                        key,
                        trust_ca,
                    } => {
                        crate::activation::change(
                            &layout,
                            None,
                            CertificateAction::Import {
                                certificate,
                                key,
                                trust_ca,
                                host: beacon.hostname.clone(),
                            },
                            None,
                            &beacon.hostname,
                            true,
                        )
                        .await?
                    }
                    BeaconAction::Renew => {
                        crate::activation::change(
                            &layout,
                            None,
                            CertificateAction::Renew,
                            None,
                            &beacon.hostname,
                            true,
                        )
                        .await?
                    }
                    BeaconAction::Schedule => {
                        ensure!(
                            certificates.renewable()?,
                            "Beacon certificate is externally managed"
                        );
                        json!({"timer": ftlnav_ops::lifecycle::Services::new(&layout)?.install_beacon_renewal().await?})
                    }
                }
            }
            Action::Service { action } => command::service(&layout, action).await?,
            Action::Backup { action } => match action {
                BackupAction::Create { output } => command::backup(&layout, &output)?,
                BackupAction::Restore { input } => operations::restore(&layout, &input).await?,
            },
            Action::Update(update) => update.execute(&layout).await?,
            Action::Uninstall { yes } => command::uninstall(&layout, yes).await?,
        };
        Ok(Some(result))
    }

    fn join_invitation(
        origin: Option<String>,
        hub_id: Option<Uuid>,
        path: &Path,
        ca_file: Option<PathBuf>,
    ) -> Result<Command> {
        let (bundle, raw) = Invitation::read(path)?;
        if let Some(bundle) = bundle {
            let parsed_id =
                Uuid::parse_str(&bundle.hub_id).context("invalid Hub ID in invitation bundle")?;
            let authoritative = super::federation::canonical_origin(&bundle.origin)?;
            if let Some(origin) = origin {
                ensure!(
                    super::federation::canonical_origin(&origin)? == authoritative,
                    "invitation origin mismatch"
                );
            }
            ensure!(
                hub_id.is_none_or(|id| id == parsed_id),
                "invitation Hub ID mismatch"
            );
            let invitation = Secret(bundle.token);
            super::federation::token_digest(&invitation)?;
            return Ok(Command::Join {
                origin: authoritative,
                hub_id: parsed_id,
                invitation,
                ca_file,
            });
        }
        let invitation = Secret(raw.trim().to_owned());
        super::federation::token_digest(&invitation)?;
        Ok(Command::Join {
            origin: origin.context("legacy token files require --origin")?,
            hub_id: hub_id.context("legacy token files require --hub-id")?,
            invitation,
            ca_file,
        })
    }

    async fn guided_hub(root: &Path) -> Result<Option<Command>> {
        let Some(task) = terminal::hub_task()? else {
            return Ok(None);
        };
        match task {
            terminal::HubTask::List => Ok(Some(Command::List)),
            terminal::HubTask::Join => {
                let Some(path) = terminal::input("Private invitation file", "", true)? else {
                    return Ok(None);
                };
                let Some(ca) = terminal::input("Private Hub CA bundle (optional)", "", false)?
                else {
                    return Ok(None);
                };
                Ok(Some(join_invitation(
                    None,
                    None,
                    Path::new(&path),
                    (!ca.is_empty()).then(|| PathBuf::from(ca)),
                )?))
            }
            terminal::HubTask::Grant | terminal::HubTask::Revoke => {
                let pairs = service::call(root, Command::List).await?;
                terminal::summary(&pairs);
                let Some(text) = terminal::input("Relationship ID", "", true)? else {
                    return Ok(None);
                };
                let id = Uuid::parse_str(&text).context("invalid relationship ID")?;
                if task == terminal::HubTask::Revoke {
                    return Ok(
                        (terminal::confirm("Revoke this relationship?")? == Some(true))
                            .then_some(Command::Revoke { id }),
                    );
                }
                let endpoints = service::call(root, Command::Endpoints).await?;
                terminal::summary(&endpoints);
                let Some(text) = terminal::input("Endpoint IDs, separated by commas", "", true)?
                else {
                    return Ok(None);
                };
                let endpoints = text
                    .split(',')
                    .map(|id| Uuid::parse_str(id.trim()))
                    .collect::<Result<Vec<_>, _>>()?;
                let Some(quota) = terminal::input("Device quota", "32", true)? else {
                    return Ok(None);
                };
                Ok(Some(Command::Grant {
                    id,
                    endpoints,
                    quota: quota.parse()?,
                    ttl_secs: 604_800,
                }))
            }
        }
    }
}

#[cfg(target_os = "linux")]
#[tokio::main(worker_threads = 2)]
async fn main() {
    if let Err(error) = cli::run().await {
        eprintln!("Outpost: {error}");
        std::process::exit(1);
    }
}

#[cfg(target_os = "linux")]
mod app;
#[cfg(target_os = "linux")]
mod config;
#[cfg(target_os = "linux")]
mod engine;
#[cfg(target_os = "linux")]
mod federation;
#[cfg(target_os = "linux")]
mod service;
#[cfg(target_os = "linux")]
mod store;
#[cfg(target_os = "linux")]
mod terminal;

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("FTL Nav Outpost runs on Linux.");
    std::process::exit(1);
}

#[cfg(target_os = "linux")]
mod cli {
    use super::{app::Command, config, engine, service, store, terminal};
    use anyhow::{Context, Result, bail, ensure};
    use clap::{Parser, Subcommand};
    use ftlnav_spec::{EndpointHealth, Secret};
    use serde_json::{Value, json};
    use std::{
        fs::OpenOptions,
        io::Read,
        net::{TcpListener, UdpSocket},
        os::unix::fs::{OpenOptionsExt, PermissionsExt},
        path::{Path, PathBuf},
    };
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
        json: bool,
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
        /// Show native update guidance.
        Update,
        /// Show how to remove only this instance.
        Uninstall,
    }

    #[derive(Subcommand)]
    enum EndpointAction {
        List,
    }

    #[derive(Subcommand)]
    enum HubAction {
        List,
        Join {
            #[arg(long)]
            origin: String,
            #[arg(long)]
            hub_id: Uuid,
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
        let options = Options::parse();
        let structured = options.json;
        let result = execute(options).await;
        if structured {
            match result {
                Ok(Some(value)) => println!("{}", serde_json::to_string(&value)?),
                Ok(None) => {}
                Err(error) => {
                    println!("{}", json!({ "ok": false, "error": error.to_string() }));
                    std::process::exit(1);
                }
            }
        } else if let Some(value) = result? {
            println!("{}", serde_json::to_string_pretty(&value)?);
        }
        Ok(())
    }

    async fn execute(options: Options) -> Result<Option<Value>> {
        let root = options.data_dir.unwrap_or_else(default_data_dir);
        let can_prompt = !options.json && terminal::interactive();
        let action = match options.action {
            Some(action) => action,
            None if can_prompt => match terminal::main_menu()? {
                None | Some(terminal::MenuAction::Quit) => return Ok(None),
                Some(terminal::MenuAction::Init) => Action::Init {
                    inputs: Box::default(),
                    yes: false,
                },
                Some(terminal::MenuAction::Status) => Action::Status,
                Some(terminal::MenuAction::Endpoint) => Action::Endpoint { action: None },
                Some(terminal::MenuAction::Hub) => Action::Hub { action: None },
                Some(terminal::MenuAction::Doctor) => Action::Doctor,
            },
            None => Action::Status,
        };
        let result = match action {
            Action::Init { inputs, yes } => {
                ensure!(
                    !root.join("instance.json").exists(),
                    "this Outpost is already initialized"
                );
                let inputs = if inputs.name.is_none() && can_prompt && !yes {
                    let Some(answers) = terminal::wizard()? else {
                        return Ok(None);
                    };
                    answers
                } else {
                    *inputs
                };
                let config = config::build(inputs)?;
                for endpoint in &config.endpoints {
                    match &endpoint.core {
                        config::EngineConfig::Hysteria2 { .. } => {
                            UdpSocket::bind(endpoint.bind)
                                .context("Hysteria2 UDP listener unavailable")?;
                        }
                        config::EngineConfig::XrayReality { .. } => {
                            TcpListener::bind(endpoint.bind)
                                .context("Xray TCP listener unavailable")?;
                        }
                    }
                    engine::check_endpoint(endpoint).await?;
                }
                let preview = json!({
                    "instance_id": config.instance_id, "name": config.name,
                    "endpoints": config.endpoints.iter().map(|endpoint| {
                        json!({"bind": endpoint.bind, "client": endpoint.published(EndpointHealth::Unknown)})
                    }).collect::<Vec<_>>()
                });
                if !yes {
                    ensure!(can_prompt, "noninteractive initialization requires --yes");
                    println!("{}", serde_json::to_string_pretty(&preview)?);
                    if terminal::confirm("Write this instance configuration?")? != Some(true) {
                        return Ok(None);
                    }
                }
                store::create_directory(&root)?;
                let _lock = store::service_lock(&root)?;
                ensure!(
                    !root.join("instance.json").exists(),
                    "this Outpost is already initialized"
                );
                store::private_write(&root, "instance.json", &serde_json::to_vec_pretty(&config)?)?;
                json!({"initialized": true, "configuration": preview, "next": "serve"})
            }
            Action::Serve => {
                service::run(&root).await?;
                return Ok(None);
            }
            Action::Status if !root.join("admin.sock").exists() => {
                if root.join("instance.json").exists() {
                    let config: config::Config = store::load_private(&root, "instance.json")?;
                    json!({"service": "stopped", "instance_id": config.instance_id, "name": config.name})
                } else {
                    json!({"service": "uninitialized", "next": "init"})
                }
            }
            Action::Status => service::call(&root, Command::Status).await?,
            Action::Endpoint { action: _ } => service::call(&root, Command::Endpoints).await?,
            Action::Hub { action } => {
                let command = match action.unwrap_or(HubAction::List) {
                    HubAction::List => Command::List,
                    HubAction::Join {
                        origin,
                        hub_id,
                        invite_file,
                        ca_file,
                    } => {
                        let invitation = match invite_file {
                            Some(path) => read_invitation(&path)?,
                            None if can_prompt => {
                                let Some(value) = terminal::read_secret("Invitation token")? else {
                                    return Ok(None);
                                };
                                Secret(value)
                            }
                            None => bail!(
                                "use --invite-file with a private token file in noninteractive mode"
                            ),
                        };
                        Command::Join {
                            origin,
                            hub_id,
                            invitation,
                            ca_file,
                        }
                    }
                    HubAction::Grant {
                        id,
                        endpoints,
                        quota,
                        ttl_secs,
                    } => Command::Grant {
                        id,
                        endpoints,
                        quota,
                        ttl_secs,
                    },
                    HubAction::Revoke { id } => Command::Revoke { id },
                };
                service::call(&root, command).await?
            }
            Action::Doctor => {
                let config: config::Config = store::load_private(&root, "instance.json")?;
                for endpoint in &config.endpoints {
                    engine::check_endpoint(endpoint).await?;
                }
                json!({"configuration": "valid", "instance_id": config.instance_id,
                    "endpoint_count": config.endpoints.len(), "runtime": root.join("admin.sock").exists()})
            }
            Action::Update => {
                json!({"available": false, "guidance": "Use the documented archive replacement procedure."})
            }
            Action::Uninstall => {
                json!({"available": false, "guidance": "Stop only this instance, then follow the documented uninstall procedure."})
            }
        };
        Ok(Some(result))
    }

    fn default_data_dir() -> PathBuf {
        if let Some(path) = std::env::var_os("XDG_STATE_HOME") {
            return PathBuf::from(path).join("ftlnav-outpost");
        }
        std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."))
            .join(".local")
            .join("state")
            .join("ftlnav-outpost")
    }

    fn read_invitation(path: &Path) -> Result<Secret> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)?;
        let metadata = file.metadata()?;
        ensure!(
            metadata.is_file() && metadata.permissions().mode() & 0o077 == 0,
            "invitation must be a regular file with no group or other permissions"
        );
        let mut text = String::new();
        file.take(256).read_to_string(&mut text)?;
        let token = Secret(text.trim().to_owned());
        super::federation::token_digest(&token)?;
        Ok(token)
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

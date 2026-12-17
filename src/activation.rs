//! Serialize certificate publication and listener activation. The journal
//! never contains private material or any authorization/database state.
use crate::{app::Command, operations, service, store};
use anyhow::{Context, Result, ensure};
use fs2::FileExt;
use ftlnav_ops::{
    certificate::Certificates,
    command::{self, CertificateAction},
    instance::Layout,
    setup::Prompts,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    fs::{self, File, OpenOptions},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

const JOURNAL: &str = "certificate-activation.json";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Previous {
    generation: PathBuf,
    host: String,
    beacon: bool,
}

pub(crate) fn lock(root: &Path) -> Result<File> {
    store::check_directory(root)?;
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(root.join("certificate-activation.lock"))?;
    file.try_lock_exclusive()
        .context("a certificate or endpoint change is in progress")?;
    Ok(file)
}

fn finish(root: &Path) -> Result<()> {
    fs::remove_file(root.join(JOURNAL))?;
    File::open(root)?.sync_all()?;
    Ok(())
}

async fn reload(root: &Path, beacon: bool) -> Result<Value> {
    if !root.join("admin.sock").try_exists()? {
        // A stopped service reads the verified generation on startup.
        let _owner = store::service_lock(root)?;
        return Ok(json!({"activation":"on_start"}));
    }
    let command = if beacon {
        Command::ReloadBeacon
    } else {
        Command::ReloadHysteria
    };
    service::call(root, command).await
}

async fn compensate(layout: &Layout, online: bool) -> Result<()> {
    let root = &layout.state;
    if !root.join(JOURNAL).try_exists()? {
        return Ok(());
    }
    let prior: Previous = store::load_private(root, JOURNAL)?;
    let target = if prior.beacon {
        operations::beacon_layout(layout)
    } else {
        layout.clone()
    };
    let manager = Certificates::new(&target);
    if manager.active_generation()? != prior.generation {
        manager
            .restore_generation(&prior.generation, &prior.host)
            .await?;
    }
    if online {
        reload(root, prior.beacon).await?;
    }
    finish(root)
}

/// Called before binding the socket, while holding the daemon ownership lock.
pub(crate) async fn recover_before_start(layout: &Layout) -> Result<()> {
    let _lock = lock(&layout.state)?;
    compensate(layout, false).await
}

pub(crate) async fn certificate(
    layout: &Layout,
    profile: Option<&Path>,
    action: CertificateAction,
    prompts: Option<&Prompts>,
    host: Option<&str>,
) -> Result<Value> {
    if matches!(
        action,
        CertificateAction::Status { .. }
            | CertificateAction::Schedule
            | CertificateAction::RotateCredential
    ) {
        return command::certificate(layout, profile, action, prompts).await;
    }
    if let Some(host) = host {
        change(layout, profile, action, prompts, host, false).await
    } else {
        // Pre-provisioning or a listener using explicitly supplied files.
        // No running endpoint consumes this managed certificate generation.
        command::certificate_for_endpoint(layout, profile, action, prompts, None).await
    }
}

pub(crate) async fn change(
    layout: &Layout,
    profile: Option<&Path>,
    action: CertificateAction,
    prompts: Option<&Prompts>,
    host: &str,
    beacon: bool,
) -> Result<Value> {
    let root = &layout.state;
    let _lock = lock(root)?;
    ensure!(
        !root.join("endpoint-transaction.json").try_exists()?,
        "pending endpoint recovery required"
    );
    compensate(layout, true).await?;
    let target = if beacon {
        operations::beacon_layout(layout)
    } else {
        layout.clone()
    };
    let manager = Certificates::new(&target);
    let prior = Previous {
        generation: manager.active_generation()?,
        host: host.to_owned(),
        beacon,
    };
    store::private_write(root, JOURNAL, &serde_json::to_vec(&prior)?)?;
    let publication =
        command::certificate_for_endpoint(&target, profile, action, prompts, Some(host)).await;
    // Cancellation, rejected input, staging and unchanged material do not
    // justify restarting a healthy endpoint.
    if manager.active_generation()? == prior.generation {
        finish(root)?;
        return publication;
    }
    let activation: Result<Value> = async {
        let result = publication?;
        let paths = manager.managed_paths();
        ensure!(
            paths.certificate.is_file() && paths.key.is_file(),
            "incomplete TLS generation"
        );
        let config: crate::config::Config = store::load_private(root, "instance.json")?;
        if let Some(managed) = &config.beacon {
            for endpoint in &config.endpoints {
                if let crate::config::EngineConfig::Hysteria2 { certificate, .. } = &endpoint.core {
                    operations::independent_material(certificate, &managed.certificate).await?;
                }
            }
        }
        let outcome = reload(root, beacon).await?;
        if beacon {
            Ok(json!({"renewed":true,"activation":outcome}))
        } else {
            Ok(result)
        }
    }
    .await;
    match activation {
        Ok(value) => {
            finish(root)?;
            Ok(value)
        }
        Err(error) => {
            compensate(layout, true).await.with_context(|| {
                format!("certificate activation failed ({error}); recovery required")
            })?;
            Err(error.context("certificate activation failed; previous generation restored"))
        }
    }
}

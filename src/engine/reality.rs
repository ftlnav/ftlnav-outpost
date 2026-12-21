use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use ftlnav_spec::ProxyCredential;
use serde_json::{Value, json};
use uuid::Uuid;

use super::process::{checked_output, command};

const INBOUND: &str = "ftlnav-vless";
const SOCKET: &str = "api.sock";
// Both the core and its API client are launched in the protected endpoint directory. Using
// procfs keeps the Unix address short even when the instance state path has a long name.
const LISTEN: &str = "/proc/self/cwd/api.sock";
const API_ADDRESS: &str = "--server=unix:///proc/self/cwd/api.sock";
const INBOUND_FLAG: &str = "-tag=ftlnav-vless";

pub fn config(
    bind: SocketAddr,
    target: &str,
    server_name: &str,
    private_key: &str,
    short_id: &str,
) -> Value {
    json!({
        "log": {"access": "stdout", "loglevel": "warning"},
        "stats": {},
        "api": {"tag": "local-api", "listen": LISTEN, "services": ["HandlerService", "StatsService"]},
        "policy": {
            "levels": {
                "0": {
                    "statsUserUplink": true,
                    "statsUserDownlink": true
                }
            },
            "system": {
                "statsInboundUplink": true,
                "statsInboundDownlink": true
            }
        },
        "inbounds": [{
            "tag": INBOUND,
            "listen": bind.ip().to_string(),
            "port": bind.port(),
            "protocol": "vless",
            "settings": {"clients": [], "decryption": "none"},
            "streamSettings": {
                "network": "raw",
                "security": "reality",
                "realitySettings": {
                    "target": target,
                    "serverNames": [server_name],
                    "privateKey": private_key,
                    "shortIds": [short_id],
                }
            }
        }],
        "outbounds": [{"protocol": "freedom"}]
    })
}

pub fn clear_socket(dir: &Path) -> Result<()> {
    let path = dir.join(SOCKET);
    match fs::symlink_metadata(&path) {
        Ok(meta) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::FileTypeExt;
                ensure!(
                    meta.file_type().is_socket(),
                    "engine API path is not a socket"
                );
                fs::remove_file(&path).context("remove stale private API socket")
            }
            #[cfg(not(unix))]
            {
                let _ = meta;
                bail!("private core socket requires Unix")
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err).context("inspect private core socket"),
    }
}

pub async fn assert_count(executable: &Path, dir: &Path, expected: usize) -> Result<()> {
    let mut client = command(executable, Some(dir));
    client.args(["api", "inboundusercount", API_ADDRESS, INBOUND_FLAG]);
    let output = checked_output(client, None, "read Xray authorization count").await?;
    let body: Value =
        serde_json::from_slice(&output.stdout).context("invalid Xray authorization count")?;
    let count = match body.get("count") {
        None if body.as_object().is_some_and(serde_json::Map::is_empty) => Some(0),
        Some(Value::Number(count)) => count.as_u64(),
        Some(Value::String(count)) => count.parse().ok(),
        _ => None,
    };
    ensure!(
        count == Some(expected as u64),
        "Xray authorization readback did not match"
    );
    Ok(())
}

pub async fn update(
    executable: &Path,
    dir: &Path,
    bind: SocketAddr,
    installed: &mut BTreeMap<Uuid, Uuid>,
    credentials: &[(Uuid, ProxyCredential)],
) -> Result<()> {
    let mut desired = BTreeMap::new();
    let mut used = BTreeSet::new();
    for (id, credential) in credentials {
        let ProxyCredential::VlessReality { uuid } = credential else {
            bail!("wrong credential protocol for Xray endpoint");
        };
        ensure!(!uuid.is_nil(), "invalid Xray credential");
        ensure!(
            used.insert(*uuid) && desired.insert(*id, *uuid).is_none(),
            "duplicate Xray credential"
        );
    }
    if *installed == desired {
        return Ok(());
    }
    let removals = installed
        .iter()
        .filter_map(|(id, uuid)| (desired.get(id) != Some(uuid)).then_some(id.to_string()))
        .collect::<Vec<_>>();
    // A rotation removes the preceding generation before admitting the replacement.
    for batch in removals.chunks(100) {
        let mut client = command(executable, Some(dir));
        client
            .args(["api", "rmu", API_ADDRESS, INBOUND_FLAG])
            .args(batch);
        let output = checked_output(client, None, "remove Xray authorization").await?;
        confirm_change(&output.stdout, "Removed", batch.len())?;
    }
    let additions = desired
        .iter()
        .filter(|(id, uuid)| installed.get(id) != Some(*uuid))
        .map(|(id, uuid)| json!({"email": id.to_string(), "id": uuid, "flow": "xtls-rprx-vision"}))
        .collect::<Vec<_>>();
    for batch in additions.chunks(100) {
        let payload = json!({"inbounds":[{
            "protocol":"vless", "tag":INBOUND, "listen":bind.ip().to_string(), "port":bind.port(),
            "settings":{"clients":batch,"decryption":"none"}
        }]});
        let mut client = command(executable, Some(dir));
        client.args(["api", "adu", API_ADDRESS, "stdin:"]);
        let body = serde_json::to_vec(&payload)?;
        let output = checked_output(client, Some(&body), "install Xray authorization").await?;
        confirm_change(&output.stdout, "Added", batch.len())?;
    }
    assert_count(executable, dir, desired.len()).await?;
    *installed = desired;
    Ok(())
}

fn confirm_change(output: &[u8], verb: &str, expected: usize) -> Result<()> {
    let expected = format!("{verb} {expected} user(s) in total.");
    let received = std::str::from_utf8(output)
        .context("invalid Xray API response")?
        .lines()
        .rev()
        .map(str::trim)
        .find(|line| !line.is_empty());
    ensure!(
        received == Some(expected.as_str()),
        "Xray partially applied an authorization change"
    );
    Ok(())
}

use std::path::Path;

use anyhow::{Context, Result, ensure};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use tokio::process::Command;
use x25519_dalek::{PublicKey, StaticSecret};

use crate::config::{EndpointConfig, EngineConfig};

use super::process::{checked_output, command};

pub async fn validate_material(endpoint: &EndpointConfig, probe_reality: bool) -> Result<()> {
    match &endpoint.core {
        EngineConfig::Hysteria2 {
            certificate,
            key,
            server_name,
            trust_ca,
            ..
        } => {
            valid_server_name(server_name)?;
            let mut certificate_check = openssl();
            certificate_check
                .args([
                    "verify",
                    "-purpose",
                    "sslserver",
                    "-verify_hostname",
                    server_name,
                    "-untrusted",
                ])
                .arg(certificate);
            ca(&mut certificate_check, trust_ca.as_deref());
            certificate_check.arg(certificate);
            checked_output(
                certificate_check,
                None,
                "validate Hysteria TLS chain and hostname",
            )
            .await?;

            let mut extract_public = openssl();
            extract_public
                .args(["x509", "-pubkey", "-noout", "-in"])
                .arg(certificate);
            let public =
                checked_output(extract_public, None, "read certificate public key").await?;
            let mut extract_key = openssl();
            extract_key
                .args(["pkey", "-pubout", "-passin", "pass:", "-in"])
                .arg(key);
            let key = checked_output(extract_key, None, "read TLS key public component").await?;
            ensure!(
                public.stdout == key.stdout,
                "Hysteria TLS key does not match its certificate"
            );
        }
        EngineConfig::XrayReality {
            target,
            server_name,
            private_key,
            public_key,
            short_id,
            trust_ca,
            ..
        } => {
            valid_server_name(server_name)?;
            let private: [u8; 32] = URL_SAFE_NO_PAD
                .decode(&private_key.0)
                .context("invalid REALITY private key encoding")?
                .try_into()
                .ok()
                .context("invalid REALITY private key length")?;
            ensure!(
                URL_SAFE_NO_PAD.encode(PublicKey::from(&StaticSecret::from(private)).as_bytes())
                    == *public_key,
                "REALITY private and public keys do not match"
            );
            ensure!(
                !short_id.is_empty()
                    && short_id.len() <= 16
                    && short_id.len().is_multiple_of(2)
                    && short_id.bytes().all(|byte| byte.is_ascii_hexdigit()),
                "invalid REALITY short ID"
            );
            ensure!(
                target
                    .rsplit_once(':')
                    .is_some_and(|(address, port)| !address.is_empty()
                        && port.parse::<u16>().is_ok_and(|port| port != 0)),
                "REALITY target must be host:port"
            );

            if !probe_reality {
                return Ok(());
            }
            let mut probe = openssl();
            probe.args([
                "s_client",
                "-tls1_3",
                "-alpn",
                "h2",
                "-connect",
                target,
                "-servername",
                server_name,
                "-verify_hostname",
                server_name,
                "-verify_return_error",
                "-no_ign_eof",
            ]);
            ca(&mut probe, trust_ca.as_deref());
            let outcome = checked_output(probe, None, "validate REALITY target TLS").await?;
            let handshake = String::from_utf8_lossy(&outcome.stdout);
            ensure!(
                handshake.lines().any(|line| line == "ALPN protocol: h2"),
                "REALITY target did not negotiate h2 over trusted TLS 1.3"
            );
        }
    }
    Ok(())
}

fn openssl() -> Command {
    command(Path::new("openssl"), None)
}

fn ca(command: &mut Command, configured: Option<&Path>) {
    if let Some(path) = configured {
        command.arg("-CAfile").arg(path);
    }
}

fn valid_server_name(value: &str) -> Result<()> {
    ensure!(
        !value.is_empty()
            && value.len() <= 253
            && value.split('.').all(|segment| {
                !segment.is_empty()
                    && segment.len() <= 63
                    && segment
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                    && !segment.starts_with('-')
                    && !segment.ends_with('-')
            }),
        "TLS server name must be a DNS hostname"
    );
    Ok(())
}

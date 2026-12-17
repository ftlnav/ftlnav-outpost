use crate::config::BeaconConfig;
use anyhow::{Context, Result, ensure};
use bytes::Bytes;
use http::Response;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use std::{
    net::IpAddr,
    path::Path,
    sync::{Arc, RwLock},
    time::Duration,
};
use tokio::{
    net::TcpListener,
    task::{JoinHandle, JoinSet},
    time::timeout,
};
use tokio_rustls::TlsAcceptor;

pub struct Beacon {
    task: JoinHandle<()>,
    tls: Arc<RwLock<Arc<rustls::ServerConfig>>>,
}

impl Beacon {
    pub async fn start(config: &BeaconConfig) -> Result<Self> {
        ensure!(
            config.bind.ip() == IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
                || config.bind.ip() == IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
            "managed Beacon must bind to loopback"
        );
        ftlnav_ops::certificate::verify(
            &config.certificate,
            &config.key,
            config.trust_ca.as_deref(),
            &config.hostname,
        )
        .await
        .context("validate independent Beacon certificate")?;
        let tls = Arc::new(RwLock::new(Arc::new(tls_config(
            &config.certificate,
            &config.key,
        )?)));
        let listener = TcpListener::bind(config.bind)
            .await
            .context("Beacon loopback listener unavailable")?;
        let active_tls = tls.clone();
        let task = tokio::spawn(async move {
            let mut clients = JoinSet::new();
            loop {
                tokio::select! {
                    incoming = listener.accept() => match incoming {
                        Ok((stream, _)) => {
                            let current = match active_tls.read() { Ok(value) => value.clone(), Err(_) => break };
                            let acceptor = TlsAcceptor::from(current);
                            clients.spawn(async move {
                                let _ = timeout(Duration::from_secs(10), async {
                                    let tls = acceptor.accept(stream).await?;
                                    let mut connection = h2::server::handshake(tls).await?;
                                    while let Some(request) = connection.accept().await {
                                        let (_, mut response) = request?;
                                        let reply = Response::builder().status(200)
                                            .header("content-type", "text/plain; charset=utf-8")
                                            .body(())?;
                                        let mut body = response.send_response(reply, false)?;
                                        body.send_data(Bytes::from_static(b"FTL Nav Beacon\n"), true)?;
                                    }
                                    Ok::<(), anyhow::Error>(())
                                }).await;
                            });
                        }
                        Err(_) => break,
                    },
                    Some(_) = clients.join_next(), if !clients.is_empty() => {},
                }
            }
        });
        let mut beacon = Self { task, tls };
        if let Err(error) = crate::engine::check_reality_target(
            &config.bind.to_string(),
            &config.hostname,
            config.trust_ca.as_deref(),
        )
        .await
        {
            beacon.stop();
            return Err(error.context("managed Beacon failed TLS 1.3 and h2 startup probe"));
        }
        Ok(beacon)
    }

    pub fn stop(&mut self) {
        self.task.abort();
    }

    pub fn alive(&self) -> bool {
        !self.task.is_finished()
    }

    pub async fn reload(&self, config: &BeaconConfig) -> Result<()> {
        let next = Arc::new(tls_config(&config.certificate, &config.key)?);
        ftlnav_ops::certificate::verify(
            &config.certificate,
            &config.key,
            config.trust_ca.as_deref(),
            &config.hostname,
        )
        .await
        .context("validate renewed Beacon certificate")?;
        ensure!(self.alive(), "Beacon listener is unavailable");
        let previous = {
            let mut active = self
                .tls
                .write()
                .map_err(|_| anyhow::anyhow!("Beacon TLS state unavailable"))?;
            std::mem::replace(&mut *active, next)
        };
        if let Err(error) = crate::engine::check_reality_target(
            &config.bind.to_string(),
            &config.hostname,
            config.trust_ca.as_deref(),
        )
        .await
        {
            if let Ok(mut active) = self.tls.write() {
                *active = previous;
            }
            return Err(
                error.context("renewed Beacon TLS probe failed; previous material restored")
            );
        }
        Ok(())
    }
}

impl Drop for Beacon {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn tls_config(certificate: &Path, key: &Path) -> Result<rustls::ServerConfig> {
    let certificates = CertificateDer::pem_file_iter(certificate)
        .context("read Beacon certificate chain")?
        .collect::<Result<Vec<_>, _>>()
        .context("decode Beacon certificate chain")?;
    let private = PrivateKeyDer::from_pem_file(key).context("decode Beacon private key")?;
    #[allow(deprecated)]
    let mut provider = rustls::crypto::ring::default_provider();
    // REALITY requires the target ServerHello to select X25519 or
    // X25519MLKEM768. Current ring defaults may prefer P-384, so make the
    // managed target's compatible group explicit.
    provider.kx_groups = vec![rustls::crypto::ring::kx_group::X25519];
    let mut server = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(certificates, private)
        .context("Beacon TLS certificate and key do not match")?;
    server.alpn_protocols = vec![b"h2".to_vec()];
    Ok(server)
}

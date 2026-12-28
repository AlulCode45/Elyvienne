use anyhow::{Context, Result};
use axum::Router;
use axum::extract::Request;
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as ServerBuilder;
use rustls::RootCertStore;
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::future::Future;
use std::io::BufReader;
use std::path::Path;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tower::Service;

#[derive(Debug, Clone)]
pub struct PeerCertFingerprint(pub Option<String>);

pub fn build_mtls_server_config(
    ca_cert_path: &Path,
    server_cert_path: &Path,
    server_key_path: &Path,
) -> Result<Arc<ServerConfig>> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let _ = provider.as_ref().clone().install_default();

    let ca_certs = load_certs(ca_cert_path)?;
    let mut root_store = RootCertStore::empty();
    for cert in ca_certs {
        root_store
            .add(cert)
            .context("failed to add CA cert to root store")?;
    }

    let client_verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(root_store), provider.clone())
            .allow_unauthenticated()
            .build()
            .context("failed to build mTLS client verifier")?;

    let server_certs = load_certs(server_cert_path)?;
    let server_key = load_private_key(server_key_path)?;

    let config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .context("failed to set TLS 1.3 protocol version")?
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(server_certs, server_key)
        .context("failed to build rustls TLS 1.3 ServerConfig")?;

    Ok(Arc::new(config))
}

pub async fn serve_mtls(
    listener: TcpListener,
    tls_config: Arc<ServerConfig>,
    app: Router,
) -> Result<()> {
    serve_mtls_with_shutdown(listener, tls_config, app, std::future::pending()).await
}

pub async fn serve_mtls_with_shutdown<F>(
    listener: TcpListener,
    tls_config: Arc<ServerConfig>,
    app: Router,
    shutdown: F,
) -> Result<()>
where
    F: Future<Output = ()> + Send,
{
    let acceptor = TlsAcceptor::from(tls_config);
    tokio::pin!(shutdown);

    loop {
        let (tcp_stream, remote_addr) = tokio::select! {
            _ = &mut shutdown => {
                tracing::info!("mTLS server shutdown signal received");
                break;
            }
            accepted = listener.accept() => accepted?,
        };
        let acceptor = acceptor.clone();
        let app = app.clone();

        tokio::spawn(async move {
            let tls_stream = match acceptor.accept(tcp_stream).await {
                Ok(s) => s,
                Err(err) => {
                    tracing::warn!(remote = %remote_addr, error = %err, "mTLS handshake failed");
                    return;
                }
            };

            let fingerprint = tls_stream
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|certs| certs.first())
                .map(|leaf| {
                    let mut hasher = Sha256::new();
                    hasher.update(leaf.as_ref());
                    hex::encode(hasher.finalize())
                });

            let io = TokioIo::new(tls_stream);
            let service = hyper::service::service_fn(move |mut req: Request<Incoming>| {
                let mut app = app.clone();
                req.extensions_mut()
                    .insert(PeerCertFingerprint(fingerprint.clone()));
                async move { app.call(req).await }
            });

            if let Err(err) = ServerBuilder::new(TokioExecutor::new())
                .serve_connection(io, service)
                .await
            {
                tracing::debug!(remote = %remote_addr, error = %err, "HTTP connection ended");
            }
        });
    }

    Ok(())
}

fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let file =
        File::open(path).with_context(|| format!("failed to open cert file {}", path.display()))?;
    let mut reader = BufReader::new(file);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut reader)
        .collect::<std::result::Result<Vec<_>, _>>()
        .with_context(|| format!("failed to parse PEM certs from {}", path.display()))?;
    Ok(certs)
}

fn load_private_key(path: &Path) -> Result<PrivateKeyDer<'static>> {
    let file =
        File::open(path).with_context(|| format!("failed to open key file {}", path.display()))?;
    let mut reader = BufReader::new(file);
    rustls_pemfile::private_key(&mut reader)
        .with_context(|| format!("failed to parse private key from {}", path.display()))?
        .with_context(|| format!("no private key found in {}", path.display()))
}

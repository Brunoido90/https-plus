use crate::config::{Config, Profile};
use anyhow::{ensure, Context, Result};
use rustls::{pki_types::{CertificateDer, PrivateKeyDer}, server::WebPkiClientVerifier,
    ClientConfig, RootCertStore, ServerConfig};
use std::{fs::File, io::BufReader, path::Path, sync::Arc};

fn reader(path: &Path) -> Result<BufReader<File>> {
    Ok(BufReader::new(File::open(path)
        .with_context(|| format!("open PEM {}", path.display()))?))
}

fn certs(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let values = rustls_pemfile::certs(&mut reader(path)?)
        .collect::<std::io::Result<Vec<_>>>().context("read certificate PEM")?;
    ensure!(!values.is_empty(), "no certificates in {}", path.display());
    Ok(values)
}

fn key(path: &Path) -> Result<PrivateKeyDer<'static>> {
    rustls_pemfile::private_key(&mut reader(path)?)
        .context("read private key PEM")?
        .context("no supported private key found")
}

fn roots(path: &Path) -> Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    for cert in certs(path)? {
        roots.add(cert).context("invalid CA certificate")?;
    }
    Ok(roots)
}

pub fn server(cfg: &Config) -> Result<Arc<ServerConfig>> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])?;
    let builder = match cfg.profile {
        Profile::Public => builder.with_no_client_auth(),
        Profile::Mutual => {
            let ca = cfg.client_ca.as_deref().context("missing client CA")?;
            let verifier = WebPkiClientVerifier::builder_with_provider(
                Arc::new(roots(ca)?), provider,
            ).build().context("build client certificate verifier")?;
            builder.with_client_cert_verifier(verifier)
        }
    };
    let mut tls = builder.with_single_cert(certs(&cfg.certificate)?, key(&cfg.private_key)?)
        .context("invalid certificate or key")?;
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    tls.max_early_data_size = 0;
    tls.send_tls13_tickets = 0;
    tls.send_half_rtt_data = false;
    Ok(Arc::new(tls))
}

pub fn client(ca: &Path, identity: Option<(&Path, &Path)>) -> Result<Arc<ClientConfig>> {
    let builder = ClientConfig::builder_with_provider(
        Arc::new(rustls::crypto::ring::default_provider()),
    ).with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots(ca)?);
    let mut tls = match identity {
        Some((cert, private_key)) => builder.with_client_auth_cert(certs(cert)?, key(private_key)?)?,
        None => builder.with_no_client_auth(),
    };
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    tls.enable_early_data = false;
    Ok(Arc::new(tls))
}

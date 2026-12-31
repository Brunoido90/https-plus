use crate::config::{Config, Profile};
use anyhow::{ensure, Context, Result};
use rustls::{server::WebPkiClientVerifier, ClientConfig, RootCertStore, ServerConfig};
use rustls_pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
use std::{path::Path, sync::Arc};

fn certs(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let values = CertificateDer::pem_file_iter(path)
        .with_context(|| format!("open certificate PEM {}", path.display()))?
        .collect::<std::result::Result<Vec<_>, _>>()
        .with_context(|| format!("read certificate PEM {}", path.display()))?;
    ensure!(!values.is_empty(), "no certificates in {}", path.display());
    Ok(values)
}

fn key(path: &Path) -> Result<PrivateKeyDer<'static>> {
    PrivateKeyDer::from_pem_file(path)
        .with_context(|| format!("read private key PEM {}", path.display()))
}

fn roots(path: &Path) -> Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    for cert in certs(path)? {
        roots.add(cert).context("invalid CA certificate")?;
    }
    Ok(roots)
}

pub fn server(cfg: &Config) -> Result<Arc<ServerConfig>> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])?;
    let builder = match cfg.profile {
        Profile::Public => builder.with_no_client_auth(),
        Profile::Mutual => {
            let ca = cfg.client_ca.as_deref().context("missing client CA")?;
            let verifier =
                WebPkiClientVerifier::builder_with_provider(Arc::new(roots(ca)?), provider)
                    .build()
                    .context("build client certificate verifier")?;
            builder.with_client_cert_verifier(verifier)
        }
    };
    let mut tls = builder
        .with_single_cert(certs(&cfg.certificate)?, key(&cfg.private_key)?)
        .context("invalid certificate or key")?;
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    tls.max_early_data_size = 0;
    tls.send_tls13_tickets = 0;
    tls.send_half_rtt_data = false;
    Ok(Arc::new(tls))
}

pub fn client(ca: &Path, identity: Option<(&Path, &Path)>) -> Result<Arc<ClientConfig>> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots(ca)?);
    let mut tls = match identity {
        Some((cert, private_key)) => {
            builder.with_client_auth_cert(certs(cert)?, key(private_key)?)?
        }
        None => builder.with_no_client_auth(),
    };
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    tls.enable_early_data = false;
    Ok(Arc::new(tls))
}

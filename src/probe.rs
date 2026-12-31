use crate::{config, policy, tls};
use anyhow::{ensure, Context, Result};
use bytes::Bytes;
use http::{header, Request, StatusCode, Version};
use http_body_util::{BodyExt, Full, Limited};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use std::{net::SocketAddr, path::Path, time::Duration};
use tokio::{net::TcpStream, time::timeout};
use tokio_rustls::TlsConnector;

pub async fn run(
    connect: SocketAddr,
    server_name: String,
    authority: &str,
    ca: &Path,
    identity: Option<(&Path, &Path)>,
) -> Result<()> {
    config::validate_authority(authority)?;
    let report = timeout(
        Duration::from_secs(15),
        probe(connect, server_name, authority, ca, identity),
    )
    .await
    .context("probe timed out")??;
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

async fn probe(
    connect: SocketAddr,
    server_name: String,
    authority: &str,
    ca: &Path,
    identity: Option<(&Path, &Path)>,
) -> Result<serde_json::Value> {
    let tls = tls::client(ca, identity)?;
    let name = rustls::pki_types::ServerName::try_from(server_name)
        .map_err(|_| anyhow::anyhow!("invalid certificate hostname"))?;
    let stream = TcpStream::connect(connect)
        .await
        .context("connect to gateway")?;
    let stream = TlsConnector::from(tls)
        .connect(name, stream)
        .await
        .context("TLS handshake / certificate verification failed")?;
    ensure!(
        stream.get_ref().1.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3),
        "TLS 1.3 not negotiated"
    );
    ensure!(
        stream.get_ref().1.alpn_protocol() == Some(b"http/1.1".as_slice()),
        "unexpected ALPN"
    );
    let cipher = format!(
        "{:?}",
        stream
            .get_ref()
            .1
            .negotiated_cipher_suite()
            .context("no cipher suite")?
            .suite()
    );
    let group = format!(
        "{:?}",
        stream
            .get_ref()
            .1
            .negotiated_key_exchange_group()
            .context("no negotiated key exchange group")?
            .name()
    );
    let (mut sender, connection) = http1::handshake(TokioIo::new(stream)).await?;
    let driver = tokio::spawn(async move {
        let _ = connection.await;
    });
    struct Driver(tokio::task::JoinHandle<()>);
    impl Drop for Driver {
        fn drop(&mut self) {
            self.0.abort();
        }
    }
    let _driver = Driver(driver);
    let request = Request::builder()
        .uri(policy::POLICY_PATH)
        .version(Version::HTTP_11)
        .header(header::HOST, authority)
        .header(header::CONNECTION, "close")
        .body(Full::new(Bytes::new()))?;
    let response = sender.send_request(request).await?;
    ensure!(
        response.status() == StatusCode::OK,
        "policy endpoint returned {}",
        response.status()
    );
    let headers = response.headers();
    let hsts = headers
        .get(header::STRICT_TRANSPORT_SECURITY)
        .context("missing HSTS")?
        .to_str()?
        .to_owned();
    let age: u32 = hsts
        .strip_prefix("max-age=")
        .context("unexpected HSTS format")?
        .parse()
        .context("invalid HSTS max-age")?;
    ensure!(age >= 300, "HSTS age below profile minimum");
    ensure!(
        headers
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .and_then(|v| v.to_str().ok())
            == Some("nosniff"),
        "missing nosniff"
    );
    ensure!(
        headers.get("referrer-policy").and_then(|v| v.to_str().ok()) == Some("no-referrer"),
        "missing referrer policy"
    );
    let reported: serde_json::Value = serde_json::from_slice(
        &Limited::new(response.into_body(), 16 * 1024)
            .collect()
            .await
            .map_err(|_| anyhow::anyhow!("invalid or oversized policy response"))?
            .to_bytes(),
    )?;
    ensure!(
        reported.get("profile_version").and_then(|v| v.as_str()) == Some("0.1"),
        "unexpected profile version"
    );
    Ok(serde_json::json!({
        "observed": {
            "certificate_verified": true, "tls": "TLS 1.3", "alpn": "http/1.1",
            "cipher_suite": cipher, "key_exchange_group": group,
            "http_status": 200, "hsts": hsts,
            "nosniff": true, "referrer_policy": "no-referrer"
        },
        "server_reported_not_independently_verified": reported,
        "scope": "A single verified connection. This does not certify the server, exclude older TLS versions, or prove mTLS/0-RTT policy."
    }))
}

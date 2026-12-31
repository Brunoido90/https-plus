use anyhow::{bail, ensure, Context, Result};
use http::uri::Authority;
use serde::Deserialize;
use std::{
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
    time::Duration,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Profile {
    Public,
    Mutual,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub bind: SocketAddr,
    pub authority: String,
    pub certificate: PathBuf,
    pub private_key: PathBuf,
    pub profile: Profile,
    pub client_ca: Option<PathBuf>,
    pub upstream: Option<SocketAddr>,
    #[serde(default = "default_connections")]
    pub max_connections: usize,
    #[serde(default = "default_request")]
    pub max_request_bytes: usize,
    #[serde(default = "default_response")]
    pub max_response_bytes: usize,
    #[serde(default = "default_hsts")]
    pub hsts_max_age_seconds: u32,
}

const fn default_connections() -> usize {
    64
}
const fn default_request() -> usize {
    1024 * 1024
}
const fn default_response() -> usize {
    4 * 1024 * 1024
}
const fn default_hsts() -> u32 {
    31_536_000
}

pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
pub const HEADER_TIMEOUT: Duration = Duration::from_secs(5);
pub const BODY_TIMEOUT: Duration = Duration::from_secs(10);
pub const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(10);
pub const CONNECTION_TIMEOUT: Duration = Duration::from_secs(30);
pub const HEADER_BUFFER_BYTES: usize = 32 * 1024;

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("read configuration {}", path.display()))?;
        let mut cfg: Self = toml::from_str(&raw).context("invalid TOML configuration")?;
        let base = path.parent().unwrap_or_else(|| Path::new("."));
        cfg.certificate = base.join(&cfg.certificate);
        cfg.private_key = base.join(&cfg.private_key);
        cfg.client_ca = cfg.client_ca.map(|p| base.join(p));
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        validate_authority(&self.authority)?;
        ensure!(self.bind.port() != 0, "bind port must be nonzero");
        match (self.profile, &self.client_ca) {
            (Profile::Public, None) | (Profile::Mutual, Some(_)) => {}
            _ => bail!("mutual requires client_ca; public forbids client_ca"),
        }
        if let Some(upstream) = self.upstream {
            ensure!(
                upstream.ip().is_loopback() && upstream.port() != 0,
                "upstream must be a literal loopback IP with a nonzero port"
            );
            ensure!(
                upstream.port() != self.bind.port(),
                "upstream must use a different port from the gateway"
            );
        }
        ensure!(
            (1..=1024).contains(&self.max_connections),
            "max_connections: 1..=1024"
        );
        ensure!(
            (1..=16 * 1024 * 1024).contains(&self.max_request_bytes),
            "max_request_bytes: 1..=16777216"
        );
        ensure!(
            (1024..=16 * 1024 * 1024).contains(&self.max_response_bytes),
            "max_response_bytes: 1024..=16777216"
        );
        ensure!(
            (300..=31_536_000).contains(&self.hsts_max_age_seconds),
            "hsts_max_age_seconds: 300..=31536000"
        );
        Ok(())
    }
}

pub fn validate_authority(value: &str) -> Result<()> {
    ensure!(
        !value.is_empty()
            && value.is_ascii()
            && !value.chars().any(|c| matches!(c, '@' | '%' | '*')),
        "authority must be a literal ASCII hostname/IP, optionally with port"
    );
    let parsed: Authority = value.parse().context("invalid authority")?;
    ensure!(!parsed.host().is_empty(), "authority must contain a host");
    let host_without_brackets = parsed.host().trim_start_matches('[').trim_end_matches(']');
    let port_suffix = if value.starts_with('[') {
        let bracket = value.find(']').context("unterminated IPv6 address")?;
        &value[bracket + 1..]
    } else {
        value.find(':').map_or("", |index| &value[index..])
    };
    if !port_suffix.is_empty() {
        ensure!(
            port_suffix.starts_with(':') && parsed.port_u16().is_some_and(|p| p > 0),
            "invalid authority port"
        );
    }
    ensure!(
        host_without_brackets.parse::<std::net::IpAddr>().is_ok()
            || (host_without_brackets.len() <= 253
                && host_without_brackets
                    .split('.')
                    .all(|label| !label.is_empty()
                        && label.len() <= 63
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-'))),
        "invalid DNS hostname or IP"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn refuses_remote_upstream_and_profile_mismatch() {
        let mut cfg: Config = toml::from_str(
            r#"
bind = "127.0.0.1:8443"
authority = "localhost:8443"
certificate = "server.pem"
private_key = "server.key"
profile = "public"
"#,
        )
        .unwrap();
        assert!(cfg.validate().is_ok());
        cfg.upstream = Some("192.0.2.1:9000".parse().unwrap());
        assert!(cfg.validate().is_err());
        cfg.upstream = Some("127.0.0.1:9000".parse().unwrap());
        assert!(cfg.validate().is_ok());
        cfg.profile = Profile::Mutual;
        assert!(cfg.validate().is_err());
        cfg.client_ca = Some(PathBuf::from("ca.pem"));
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn authority_examples() {
        for value in ["localhost:8443", "example.org", "[::1]:8443"] {
            assert!(validate_authority(value).is_ok(), "{value}");
        }
        for value in [
            "",
            "http://localhost",
            "a@b",
            "*.example.org",
            "a b",
            "localhost:0",
            "localhost:",
            "localhost:notaport",
            "foo..bar",
        ] {
            assert!(validate_authority(value).is_err(), "{value}");
        }
    }
}

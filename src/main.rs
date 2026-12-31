#![forbid(unsafe_code)]
mod config;
mod gateway;
mod policy;
mod probe;
mod tls;

use anyhow::{ensure, Result};
use clap::{Parser, Subcommand};
use std::{net::SocketAddr, path::PathBuf};

#[derive(Parser)]
#[command(
    version,
    about = "HTTPS Plus: TLS 1.3-only HTTPS gateway (experimental profile)"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}
#[derive(Subcommand)]
enum Command {
    /// Start the TLS gateway.
    Serve {
        #[arg(short, long, default_value = "config/public.toml")]
        config: PathBuf,
    },
    /// Validate configuration and load TLS credentials; does not bind a socket.
    Check {
        #[arg(short, long, default_value = "config/public.toml")]
        config: PathBuf,
    },
    /// Inspect a live gateway over verified TLS; prints JSON evidence.
    Probe {
        #[arg(long)]
        connect: SocketAddr,
        #[arg(long)]
        server_name: String,
        #[arg(long)]
        authority: String,
        #[arg(long)]
        ca: PathBuf,
        #[arg(long, requires = "client_key")]
        client_cert: Option<PathBuf>,
        #[arg(long, requires = "client_cert")]
        client_key: Option<PathBuf>,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Serve { config } => {
            tracing_subscriber::fmt().with_target(false).init();
            let cfg = config::Config::load(&config)?;
            let tls = tls::server(&cfg)?;
            gateway::serve(cfg, tls).await?;
        }
        Command::Check { config } => {
            let cfg = config::Config::load(&config)?;
            let _tls = tls::server(&cfg)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "configuration_loaded": true,
                    "policy": policy::PolicyReport::from(&cfg),
                    "bind": cfg.bind.to_string(),
                    "authority": cfg.authority,
                    "proxy_enabled": cfg.upstream.is_some(),
                    "max_connections": cfg.max_connections,
                    "max_request_bytes": cfg.max_request_bytes,
                    "max_response_bytes": cfg.max_response_bytes,
                    "hsts_max_age_seconds": cfg.hsts_max_age_seconds,
                    "scope": "Configuration and key loading only; run probe and negative tests separately."
                }))?
            );
        }
        Command::Probe {
            connect,
            server_name,
            authority,
            ca,
            client_cert,
            client_key,
        } => {
            ensure!(
                client_cert.is_some() == client_key.is_some(),
                "supply both client certificate and key"
            );
            probe::run(
                connect,
                server_name,
                &authority,
                &ca,
                client_cert.as_deref().zip(client_key.as_deref()),
            )
            .await?;
        }
    }
    Ok(())
}

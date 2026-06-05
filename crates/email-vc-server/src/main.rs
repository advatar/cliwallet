mod mail;
mod routes;
mod state;

use anyhow::{Context, Result};
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use clap::{Parser, Subcommand};
use email_vc_core::PrivateJwk;
use std::net::SocketAddr;
use std::path::PathBuf;
use tokio::signal;
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(name = "email-vc-server")]
#[command(about = "Standalone email verification credential issuer")]
struct Cli {
    #[command(subcommand)]
    cmd: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    Keygen {
        #[arg(long, default_value = "issuer.key.json")]
        out: PathBuf,
        #[arg(long)]
        kid: Option<String>,
    },
    Serve {
        #[arg(long, env = "EMAIL_VC_LISTEN")]
        listen: Option<SocketAddr>,
        #[arg(long, env = "EMAIL_VC_ISSUER")]
        issuer: Option<String>,
        #[arg(long, env = "EMAIL_VC_ISSUER_KEY", default_value = "issuer.key.json")]
        issuer_key: PathBuf,
        #[arg(long, env = "EMAIL_VC_DEV_RETURN_CODE", default_value_t = false)]
        dev_return_code: bool,
        #[arg(long, env = "EMAIL_VC_CREDENTIAL_LIFETIME_DAYS", default_value_t = 30)]
        credential_lifetime_days: i64,
        #[arg(long, env = "EMAIL_VC_CHALLENGE_TTL_SECONDS", default_value_t = 600)]
        challenge_ttl_seconds: i64,
        #[arg(long, env = "EMAIL_VC_DELIVERY", default_value = "console")]
        delivery: String,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::from_default_env().add_directive("email_vc_server=info".parse()?),
        )
        .init();

    match Cli::parse().cmd {
        Command::Keygen { out, kid } => {
            let key = PrivateJwk::generate(kid.as_deref())?;
            std::fs::write(&out, serde_json::to_vec_pretty(&key)?)
                .with_context(|| format!("write {}", out.display()))?;
            println!("wrote issuer key to {}", out.display());
        }
        Command::Serve {
            listen,
            issuer,
            issuer_key,
            dev_return_code,
            credential_lifetime_days,
            challenge_ttl_seconds,
            delivery,
        } => {
            let listen = resolve_listen(listen)?;
            let issuer = resolve_issuer(issuer);
            let key = load_issuer_key(&issuer_key)?;
            let mailer = mail::MailerConfig::from_env(&delivery)?;
            let app_state = state::AppState::new(
                issuer,
                key,
                mailer,
                dev_return_code,
                credential_lifetime_days,
                challenge_ttl_seconds,
            );
            let app = routes::router(app_state);
            let listener = tokio::net::TcpListener::bind(listen).await?;
            println!("email-vc-server listening on http://{}", listen);
            axum::serve(listener, app)
                .with_graceful_shutdown(async {
                    let _ = signal::ctrl_c().await;
                })
                .await?;
        }
    }
    Ok(())
}

fn resolve_listen(listen: Option<SocketAddr>) -> Result<SocketAddr> {
    if let Some(listen) = listen {
        return Ok(listen);
    }
    if let Ok(port) = std::env::var("PORT") {
        return Ok(format!("0.0.0.0:{port}")
            .parse()
            .with_context(|| format!("parse PORT={port}"))?);
    }
    Ok("127.0.0.1:8080".parse()?)
}

fn resolve_issuer(issuer: Option<String>) -> String {
    if let Some(issuer) = issuer {
        return issuer;
    }
    if let Ok(domain) = std::env::var("RAILWAY_PUBLIC_DOMAIN") {
        return format!("https://{}", domain.trim_end_matches('/'));
    }
    "http://127.0.0.1:8080".to_string()
}

fn load_issuer_key(path: &PathBuf) -> Result<PrivateJwk> {
    if let Ok(key_json) = std::env::var("EMAIL_VC_ISSUER_KEY_JSON") {
        return serde_json::from_str(&key_json).context("parse EMAIL_VC_ISSUER_KEY_JSON");
    }
    if let Ok(key_b64) = std::env::var("EMAIL_VC_ISSUER_KEY_B64") {
        let bytes = BASE64_STANDARD
            .decode(key_b64.trim())
            .context("decode EMAIL_VC_ISSUER_KEY_B64")?;
        return serde_json::from_slice(&bytes).context("parse EMAIL_VC_ISSUER_KEY_B64");
    }
    serde_json::from_slice(
        &std::fs::read(path).with_context(|| format!("read {}", path.display()))?,
    )
    .with_context(|| format!("parse {}", path.display()))
}

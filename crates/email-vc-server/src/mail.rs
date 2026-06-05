use anyhow::{bail, Context, Result};
use lettre::transport::smtp::authentication::Credentials;
use lettre::{Message, SmtpTransport, Transport};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum MailerConfig {
    Console,
    Smtp {
        host: String,
        port: u16,
        username: String,
        password: String,
        from: String,
    },
    Resend {
        api_key: String,
        from: String,
        api_url: String,
    },
}

impl MailerConfig {
    pub fn from_env(kind: &str) -> Result<Self> {
        match kind {
            "console" => Ok(Self::Console),
            "smtp" => Ok(Self::Smtp {
                host: std::env::var("SMTP_HOST").context("SMTP_HOST required")?,
                port: std::env::var("SMTP_PORT")
                    .ok()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(587),
                username: std::env::var("SMTP_USERNAME").context("SMTP_USERNAME required")?,
                password: std::env::var("SMTP_PASSWORD").context("SMTP_PASSWORD required")?,
                from: std::env::var("SMTP_FROM").context("SMTP_FROM required")?,
            }),
            "resend" => Ok(Self::Resend {
                api_key: std::env::var("RESEND_API_KEY").context("RESEND_API_KEY required")?,
                from: std::env::var("RESEND_FROM").context("RESEND_FROM required")?,
                api_url: std::env::var("RESEND_API_URL")
                    .unwrap_or_else(|_| "https://api.resend.com/emails".to_string()),
            }),
            other => anyhow::bail!("unsupported delivery mode: {other}"),
        }
    }

    pub async fn send_challenge(&self, to: &str, code: &str, challenge_id: &str) -> Result<()> {
        let subject = "Your email verification code";
        let body = format!(
            "Your email verification code is: {code}\n\nChallenge ID: {challenge_id}\n\nIf you did not request this credential, ignore this message."
        );
        match self {
            MailerConfig::Console => {
                println!(
                    "\n=== EMAIL VC CHALLENGE ===\nTo: {to}\n{body}\n==========================\n"
                );
                Ok(())
            }
            MailerConfig::Smtp {
                host,
                port,
                username,
                password,
                from,
            } => {
                let email = Message::builder()
                    .from(from.parse()?)
                    .to(to.parse()?)
                    .subject(subject)
                    .body(body)?;
                let mailer = SmtpTransport::relay(host)?
                    .port(*port)
                    .credentials(Credentials::new(username.clone(), password.clone()))
                    .build();
                mailer.send(&email)?;
                Ok(())
            }
            MailerConfig::Resend {
                api_key,
                from,
                api_url,
            } => {
                let response = reqwest::Client::new()
                    .post(api_url)
                    .bearer_auth(api_key)
                    .json(&serde_json::json!({
                        "from": from,
                        "to": [to],
                        "subject": subject,
                        "text": body,
                    }))
                    .send()
                    .await
                    .context("send email through Resend")?;

                if !response.status().is_success() {
                    let status = response.status();
                    let text = response.text().await.unwrap_or_default();
                    bail!("Resend returned {status}: {text}");
                }
                Ok(())
            }
        }
    }
}

use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use email_vc_core::*;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::{Command as ProcessCommand, Stdio};

#[derive(Debug, Parser)]
#[command(name = "email-vc-cli")]
#[command(about = "CLI tooling for EmailAddressCredential issuance")]
struct Cli {
    #[command(subcommand)]
    cmd: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    Init {
        #[arg(long, default_value = "wallet.json")]
        wallet: PathBuf,
        #[arg(long, default_value = "local-wallet-key")]
        kid: String,
    },
    Request {
        #[arg(long)]
        issuer: String,
        #[arg(long)]
        email: String,
        #[arg(long, default_value = "wallet.json")]
        wallet: PathBuf,
        #[arg(long, value_enum, default_value_t = SubjectKind::User)]
        subject_type: SubjectKind,
        #[arg(long)]
        agent_instance_id: Option<String>,
        #[arg(long)]
        agent_class: Option<String>,
        #[arg(long)]
        operator_hint: Option<String>,
        #[arg(long, default_value = "challenge.json")]
        out: PathBuf,
    },
    Complete {
        #[arg(long)]
        issuer: String,
        #[arg(long)]
        code: String,
        #[arg(long, default_value = "wallet.json")]
        wallet: PathBuf,
        #[arg(long, default_value = "challenge.json")]
        challenge: PathBuf,
        #[arg(long, default_value = "email.vc.jwt")]
        out: PathBuf,
        #[arg(long, default_value_t = false)]
        both: bool,
    },
    /// Blocking pipe-friendly flow: request email verification, wait for code, emit the VC on stdout.
    ///
    /// When this binary is installed as `vmail`, `vmail alice@example.com --issuer ...` is
    /// rewritten to this subcommand, so it can be piped directly into `wallet install`.
    Issue {
        email: String,
        #[arg(long, env = "EMAIL_VC_ISSUER", default_value = "http://127.0.0.1:8080")]
        issuer: String,
        #[arg(long, default_value = "wallet.json")]
        wallet: PathBuf,
        #[arg(long, default_value_t = false)]
        init_wallet_if_missing: bool,
        #[arg(long, value_enum, default_value_t = SubjectKind::User)]
        subject_type: SubjectKind,
        #[arg(long)]
        agent_instance_id: Option<String>,
        #[arg(long)]
        agent_class: Option<String>,
        #[arg(long)]
        operator_hint: Option<String>,
        /// External holder DID. Use this with --holder-public-jwk and --proof-command for Secure Enclave wallets.
        #[arg(long)]
        holder_did: Option<String>,
        /// External holder public JWK as one JSON string, for example: --holder-public-jwk "$(wallet public-jwk)".
        #[arg(long, env = "EMAIL_VC_HOLDER_PUBLIC_JWK")]
        holder_public_jwk: Option<String>,
        /// Shell command that reads a holder-proof JSON object on stdin and prints a compact JWS on stdout.
        #[arg(long, env = "EMAIL_VC_PROOF_COMMAND")]
        proof_command: Option<String>,
        /// Provide the email code non-interactively. Otherwise vmail prompts on /dev/tty.
        #[arg(long)]
        code: Option<String>,
        /// Do not automatically use dev_code returned by a development issuer.
        #[arg(long, default_value_t = false)]
        no_dev_code: bool,
        #[arg(long, value_enum, default_value_t = IssueOutput::VcJwt)]
        output: IssueOutput,
    },
    Verify {
        #[arg(long)]
        issuer: String,
        #[arg(long)]
        credential: PathBuf,
    },
    ShowWallet {
        #[arg(long, default_value = "wallet.json")]
        wallet: PathBuf,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
enum SubjectKind {
    User,
    Agent,
}
impl From<SubjectKind> for SubjectType {
    fn from(v: SubjectKind) -> Self {
        match v {
            SubjectKind::User => SubjectType::User,
            SubjectKind::Agent => SubjectType::Agent,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
enum IssueOutput {
    VcJwt,
    Json,
    Response,
    InstallPackage,
}

#[derive(Debug, Serialize, Deserialize)]
struct WalletFile {
    holder_did: String,
    key: PrivateJwk,
}

#[derive(Debug, Serialize, Deserialize)]
struct StoredChallenge {
    email: String,
    challenge: ChallengeResponse,
}

#[derive(Debug, Serialize)]
struct ExternalProofContext<'a> {
    challenge_id: String,
    nonce: String,
    email: &'a str,
    holder_did: &'a str,
    aud: &'a str,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse_from(normalized_args());
    match cli.cmd {
        Command::Init { wallet, kid } => {
            let key = PrivateJwk::generate(Some(&kid))?;
            let holder_did = key.public_jwk().did_key()?;
            let wf = WalletFile { holder_did, key };
            write_json(&wallet, &wf)?;
            println!("created wallet {}", wallet.display());
        }
        Command::ShowWallet { wallet } => {
            let wf: WalletFile = read_json(&wallet)?;
            println!("holder_did: {}", wf.holder_did);
            println!(
                "public_jwk: {}",
                serde_json::to_string_pretty(&wf.key.public_jwk())?
            );
            println!("jwk_thumbprint: {}", wf.key.public_jwk().thumbprint()?);
        }
        Command::Request {
            issuer,
            email,
            wallet,
            subject_type,
            agent_instance_id,
            agent_class,
            operator_hint,
            out,
        } => {
            let wf: WalletFile = read_json(&wallet)?;
            let holder_public_key_jwk = wf.key.public_jwk();
            let agent = build_agent_binding(
                subject_type,
                &wf.holder_did,
                &holder_public_key_jwk,
                agent_instance_id,
                agent_class,
                operator_hint,
            );
            let req = ChallengeRequest {
                email: email.clone(),
                subject_type: subject_type.into(),
                holder_did: wf.holder_did,
                holder_public_key_jwk,
                agent,
            };
            let challenge = request_challenge(&issuer, &req).await?;
            write_json(
                &out,
                &StoredChallenge {
                    email,
                    challenge: challenge.clone(),
                },
            )?;
            println!("challenge_id: {}", challenge.challenge_id);
            println!("nonce: {}", challenge.nonce);
            println!("expires_at: {}", challenge.expires_at);
            if let Some(code) = challenge.dev_code {
                println!("dev_code: {}", code);
            }
        }
        Command::Complete {
            issuer,
            code,
            wallet,
            challenge,
            out,
            both,
        } => {
            let wf: WalletFile = read_json(&wallet)?;
            let stored: StoredChallenge = read_json(&challenge)?;
            let proof = create_holder_proof(
                ProofInput {
                    challenge_id: stored.challenge.challenge_id.to_string(),
                    nonce: stored.challenge.nonce.clone(),
                    email: stored.email,
                    holder_did: wf.holder_did,
                    aud: issuer.clone(),
                },
                &wf.key,
            )?;
            let req = CompleteChallengeRequest {
                code,
                holder_proof_jws: proof,
                format: if both {
                    CredentialFormat::Both
                } else {
                    CredentialFormat::VcJwt
                },
            };
            let issued = complete_challenge(&issuer, stored.challenge.challenge_id, &req).await?;
            if let Some(vc_jwt) = issued.vc_jwt {
                std::fs::write(&out, vc_jwt.as_bytes())?;
                println!("wrote VC-JWT to {}", out.display());
            }
            if let Some(vc) = issued.credential {
                let json_out = out.with_extension("json");
                write_json(&json_out, &vc)?;
                println!("wrote VC JSON to {}", json_out.display());
            }
        }
        Command::Issue {
            email,
            issuer,
            wallet,
            init_wallet_if_missing,
            subject_type,
            agent_instance_id,
            agent_class,
            operator_hint,
            holder_did,
            holder_public_jwk,
            proof_command,
            code,
            no_dev_code,
            output,
        } => {
            issue_pipe_friendly(
                email,
                issuer,
                wallet,
                init_wallet_if_missing,
                subject_type,
                agent_instance_id,
                agent_class,
                operator_hint,
                holder_did,
                holder_public_jwk,
                proof_command,
                code,
                !no_dev_code,
                output,
            )
            .await?;
        }
        Command::Verify { issuer, credential } => {
            let vc_jwt = std::fs::read_to_string(&credential)?;
            let issuer = issuer.trim_end_matches('/').to_string();
            let client = reqwest::Client::new();
            let metadata: serde_json::Value = client
                .get(well_known_url(&issuer, "jwt-vc-issuer"))
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            let metadata_issuer = metadata["issuer"]
                .as_str()
                .context("JWT VC issuer metadata missing issuer")?;
            if metadata_issuer != issuer {
                anyhow::bail!(
                    "JWT VC issuer metadata issuer mismatch: expected {}, got {}",
                    issuer,
                    metadata_issuer
                );
            }
            let jwks: serde_json::Value = match (metadata.get("jwks"), metadata.get("jwks_uri")) {
                (Some(jwks), None) => jwks.clone(),
                (None, Some(jwks_uri)) => {
                    let jwks_uri = jwks_uri
                        .as_str()
                        .context("JWT VC issuer metadata jwks_uri must be a string")?;
                    client
                        .get(jwks_uri)
                        .send()
                        .await?
                        .error_for_status()?
                        .json()
                        .await?
                }
                (Some(_), Some(_)) => {
                    anyhow::bail!("JWT VC issuer metadata must not contain both jwks and jwks_uri")
                }
                (None, None) => {
                    anyhow::bail!("JWT VC issuer metadata missing jwks or jwks_uri")
                }
            };
            let first = jwks["keys"]
                .as_array()
                .and_then(|a| a.first())
                .context("no jwks keys")?;
            let issuer_jwk: PublicJwk = serde_json::from_value(first.clone())?;
            let payload = verify_vc_jwt(vc_jwt.trim(), &issuer_jwk)?;
            if payload.iss != metadata_issuer {
                anyhow::bail!(
                    "credential issuer mismatch: expected {}, got {}",
                    metadata_issuer,
                    payload.iss
                );
            }
            println!("valid: true");
            println!("credential_id: {}", payload.jti);
            println!("subject: {}", payload.sub);
            println!("email: {}", payload.vc.credential_subject.email);
            println!("issuer: {}", payload.iss);
            println!("expires_at: {}", payload.vc.valid_until);
        }
    }
    Ok(())
}

async fn issue_pipe_friendly(
    email: String,
    issuer: String,
    wallet: PathBuf,
    init_wallet_if_missing: bool,
    subject_type: SubjectKind,
    agent_instance_id: Option<String>,
    agent_class: Option<String>,
    operator_hint: Option<String>,
    external_holder_did: Option<String>,
    external_holder_public_jwk: Option<String>,
    proof_command: Option<String>,
    code: Option<String>,
    use_dev_code: bool,
    output: IssueOutput,
) -> Result<()> {
    let issuer = issuer.trim_end_matches('/').to_string();
    let external_public_jwk = external_holder_public_jwk
        .as_deref()
        .map(serde_json::from_str::<PublicJwk>)
        .transpose()
        .context("parse --holder-public-jwk as PublicJwk JSON")?;

    let (holder_did, holder_public_key_jwk, local_wallet): (String, PublicJwk, Option<WalletFile>) =
        match (external_holder_did, external_public_jwk) {
            (Some(did), Some(public_jwk)) => (did, public_jwk, None),
            (None, None) => {
                let wf = load_or_create_wallet(&wallet, init_wallet_if_missing)?;
                let public_jwk = wf.key.public_jwk();
                (wf.holder_did.clone(), public_jwk, Some(wf))
            }
            _ => anyhow::bail!(
                "use both --holder-did and --holder-public-jwk, or omit both to use --wallet"
            ),
        };

    let agent = build_agent_binding(
        subject_type,
        &holder_did,
        &holder_public_key_jwk,
        agent_instance_id,
        agent_class,
        operator_hint,
    );
    let challenge_req = ChallengeRequest {
        email: email.clone(),
        subject_type: subject_type.into(),
        holder_did: holder_did.clone(),
        holder_public_key_jwk: holder_public_key_jwk.clone(),
        agent,
    };

    eprintln!("requesting email challenge from {issuer}");
    let challenge = request_challenge(&issuer, &challenge_req).await?;
    eprintln!(
        "challenge {} sent to {}; expires at {}",
        challenge.challenge_id, challenge.email_hint, challenge.expires_at
    );

    let code = match (
        code,
        use_dev_code.then(|| challenge.dev_code.clone()).flatten(),
    ) {
        (Some(code), _) => code,
        (None, Some(dev_code)) => {
            eprintln!("using dev_code returned by development issuer");
            dev_code
        }
        (None, None) => prompt_code()?,
    };

    let proof = if let Some(wf) = local_wallet.as_ref() {
        create_holder_proof(
            ProofInput {
                challenge_id: challenge.challenge_id.to_string(),
                nonce: challenge.nonce.clone(),
                email: email.clone(),
                holder_did: holder_did.clone(),
                aud: issuer.clone(),
            },
            &wf.key,
        )?
    } else {
        let cmd = proof_command.as_deref().context(
            "external holder mode requires --proof-command, for example: --proof-command 'wallet holder-proof'",
        )?;
        run_proof_command(
            cmd,
            &ExternalProofContext {
                challenge_id: challenge.challenge_id.to_string(),
                nonce: challenge.nonce.clone(),
                email: &email,
                holder_did: &holder_did,
                aud: &issuer,
            },
        )?
    };

    let requested_format = match output {
        IssueOutput::Json => CredentialFormat::Json,
        IssueOutput::Response | IssueOutput::InstallPackage => CredentialFormat::Both,
        IssueOutput::VcJwt => CredentialFormat::VcJwt,
    };
    let complete_req = CompleteChallengeRequest {
        code,
        holder_proof_jws: proof,
        format: requested_format,
    };
    let issued = complete_challenge(&issuer, challenge.challenge_id, &complete_req).await?;
    emit_issue_output(output, &issuer, &holder_did, &holder_public_key_jwk, issued)?;
    Ok(())
}

fn build_agent_binding(
    subject_type: SubjectKind,
    holder_did: &str,
    holder_public_key_jwk: &PublicJwk,
    agent_instance_id: Option<String>,
    agent_class: Option<String>,
    operator_hint: Option<String>,
) -> Option<AgentBinding> {
    if subject_type != SubjectKind::Agent {
        return None;
    }
    Some(AgentBinding {
        agent_instance_id: agent_instance_id.unwrap_or_else(|| format!("agent:{holder_did}")),
        agent_class,
        operator_hint,
        agent_public_key_jwk: Some(holder_public_key_jwk.clone()),
    })
}

async fn request_challenge(issuer: &str, req: &ChallengeRequest) -> Result<ChallengeResponse> {
    let client = reqwest::Client::new();
    let res = client
        .post(format!("{}/v1/challenges", issuer.trim_end_matches('/')))
        .json(req)
        .send()
        .await?;
    if !res.status().is_success() {
        anyhow::bail!("issuer returned {}: {}", res.status(), res.text().await?);
    }
    Ok(res.json().await?)
}

async fn complete_challenge(
    issuer: &str,
    challenge_id: uuid::Uuid,
    req: &CompleteChallengeRequest,
) -> Result<CompleteChallengeResponse> {
    let client = reqwest::Client::new();
    let url = format!(
        "{}/v1/challenges/{}/complete",
        issuer.trim_end_matches('/'),
        challenge_id
    );
    let res = client.post(url).json(req).send().await?;
    if !res.status().is_success() {
        anyhow::bail!("issuer returned {}: {}", res.status(), res.text().await?);
    }
    Ok(res.json().await?)
}

fn emit_issue_output(
    output: IssueOutput,
    issuer: &str,
    holder_did: &str,
    holder_public_jwk: &PublicJwk,
    issued: CompleteChallengeResponse,
) -> Result<()> {
    match output {
        IssueOutput::VcJwt => {
            println!(
                "{}",
                issued
                    .vc_jwt
                    .context("issuer response did not include vc_jwt")?
            );
        }
        IssueOutput::Json => {
            println!(
                "{}",
                serde_json::to_string_pretty(
                    &issued
                        .credential
                        .context("issuer response did not include credential JSON")?
                )?
            );
        }
        IssueOutput::Response => {
            println!("{}", serde_json::to_string_pretty(&issued)?);
        }
        IssueOutput::InstallPackage => {
            let package = json!({
                "type": "EmailVCInstallPackage",
                "version": 1,
                "issuer": issuer,
                "credential_id": issued.credential_id,
                "credential_format": issued.format,
                "vc_jwt": issued.vc_jwt,
                "credential": issued.credential,
                "holder_did": holder_did,
                "holder_public_key_jwk": holder_public_jwk,
            });
            println!("{}", serde_json::to_string_pretty(&package)?);
        }
    }
    Ok(())
}

fn load_or_create_wallet(path: &PathBuf, init_if_missing: bool) -> Result<WalletFile> {
    if path.exists() {
        return read_json(path);
    }
    if !init_if_missing {
        anyhow::bail!(
            "wallet file {} does not exist; run init first or pass --init-wallet-if-missing",
            path.display()
        );
    }
    let key = PrivateJwk::generate(Some("vmail-local-holder-key"))?;
    let holder_did = key.public_jwk().did_key()?;
    let wf = WalletFile { holder_did, key };
    write_json(path, &wf)?;
    eprintln!("created local software wallet {}", path.display());
    Ok(wf)
}

fn run_proof_command(cmd: &str, ctx: &ExternalProofContext<'_>) -> Result<String> {
    let mut child = ProcessCommand::new("sh")
        .arg("-c")
        .arg(cmd)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .with_context(|| format!("spawn proof command: {cmd}"))?;

    {
        let stdin = child.stdin.as_mut().context("open proof command stdin")?;
        stdin.write_all(&serde_json::to_vec(ctx)?)?;
        stdin.write_all(b"\n")?;
    }
    drop(child.stdin.take());

    let output = child.wait_with_output()?;
    if !output.status.success() {
        anyhow::bail!("proof command exited with {}", output.status);
    }
    let proof = String::from_utf8(output.stdout)?.trim().to_string();
    if proof.is_empty() {
        anyhow::bail!("proof command printed no proof JWS");
    }
    Ok(proof)
}

fn prompt_code() -> Result<String> {
    eprint!("enter email verification code: ");
    io::stderr().flush().ok();

    #[cfg(unix)]
    {
        if let Ok(file) = std::fs::OpenOptions::new().read(true).open("/dev/tty") {
            let mut reader = io::BufReader::new(file);
            let mut code = String::new();
            reader.read_line(&mut code)?;
            return Ok(code.trim().to_string());
        }
    }

    let mut code = String::new();
    io::stdin().read_line(&mut code)?;
    Ok(code.trim().to_string())
}

fn read_json<T: for<'de> Deserialize<'de>>(path: &PathBuf) -> Result<T> {
    Ok(serde_json::from_slice(
        &std::fs::read(path).with_context(|| format!("read {}", path.display()))?,
    )?)
}

fn write_json<T: Serialize>(path: &PathBuf, value: &T) -> Result<()> {
    std::fs::write(path, serde_json::to_vec_pretty(value)?)?;
    Ok(())
}

fn normalized_args() -> Vec<String> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        return args;
    }
    let exe_name = Path::new(&args[0])
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or_default();
    let first = args[1].as_str();
    let known = [
        "init",
        "request",
        "complete",
        "issue",
        "verify",
        "show-wallet",
        "help",
    ];
    if exe_name == "vmail" && !first.starts_with('-') && !known.contains(&first) {
        let mut rewritten = Vec::with_capacity(args.len() + 1);
        rewritten.push(args[0].clone());
        rewritten.push("issue".to_string());
        rewritten.extend(args[1..].iter().cloned());
        rewritten
    } else {
        args
    }
}

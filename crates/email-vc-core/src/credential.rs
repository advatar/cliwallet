use crate::{
    sha256_b64url, AgentBinding, EmailVerificationEvidence, HolderBinding, PrivateJwk, PublicJwk,
    SubjectType,
};
use anyhow::Result;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmailAddressCredential {
    #[serde(rename = "@context")]
    pub context: Vec<String>,
    pub id: String,
    #[serde(rename = "type")]
    pub types: Vec<String>,
    pub issuer: String,
    #[serde(rename = "validFrom")]
    pub valid_from: DateTime<Utc>,
    #[serde(rename = "validUntil")]
    pub valid_until: DateTime<Utc>,
    #[serde(rename = "credentialSubject")]
    pub credential_subject: EmailCredentialSubject,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<Vec<EmailVerificationEvidence>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmailCredentialSubject {
    pub id: String,
    pub email: String,
    pub email_normalized: String,
    pub email_verified: bool,
    pub subject_type: SubjectType,
    pub holder: HolderBinding,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<AgentBinding>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VcJwtPayload {
    pub iss: String,
    pub sub: String,
    pub nbf: i64,
    pub exp: i64,
    pub iat: i64,
    pub jti: String,
    pub vc: EmailAddressCredential,
}

#[derive(Debug, Clone)]
pub struct IssueEmailCredentialInput {
    pub issuer: String,
    pub credential_id_base: String,
    pub holder_did: String,
    pub holder_public_key_jwk: PublicJwk,
    pub email: String,
    pub subject_type: SubjectType,
    pub agent: Option<AgentBinding>,
    pub challenge_id: String,
    pub nonce: String,
    pub lifetime_days: i64,
}

pub fn build_email_credential(input: IssueEmailCredentialInput) -> Result<EmailAddressCredential> {
    let now = Utc::now();
    let holder_thumb = input.holder_public_key_jwk.thumbprint()?;
    let id = format!(
        "{}/credentials/email/{}",
        input.credential_id_base.trim_end_matches('/'),
        Uuid::new_v4()
    );
    let email_normalized = normalize_email(&input.email);
    Ok(EmailAddressCredential {
        context: vec![
            "https://www.w3.org/ns/credentials/v2".to_string(),
            "https://schemas.wauth.dev/contexts/email-address-credential-v0.1.jsonld".to_string(),
        ],
        id,
        types: vec![
            "VerifiableCredential".to_string(),
            "EmailAddressCredential".to_string(),
        ],
        issuer: input.issuer.clone(),
        valid_from: now,
        valid_until: now + Duration::days(input.lifetime_days),
        credential_subject: EmailCredentialSubject {
            id: input.holder_did.clone(),
            email: input.email.clone(),
            email_normalized: email_normalized.clone(),
            email_verified: true,
            subject_type: input.subject_type,
            holder: HolderBinding {
                holder_did: input.holder_did,
                holder_public_key_jwk: input.holder_public_key_jwk,
                holder_jwk_thumbprint: holder_thumb,
            },
            agent: input.agent,
        },
        evidence: Some(vec![EmailVerificationEvidence {
            method: "email_code_challenge".to_string(),
            challenge_id: input.challenge_id,
            nonce_hash: format!("sha256:{}", sha256_b64url(input.nonce.as_bytes())),
            email_hash: format!("sha256:{}", sha256_b64url(email_normalized.as_bytes())),
            verified_at: now,
        }]),
    })
}

pub fn sign_vc_jwt(credential: &EmailAddressCredential, issuer_key: &PrivateJwk) -> Result<String> {
    let payload = VcJwtPayload {
        iss: credential.issuer.clone(),
        sub: credential.credential_subject.id.clone(),
        nbf: credential.valid_from.timestamp(),
        exp: credential.valid_until.timestamp(),
        iat: credential.valid_from.timestamp(),
        jti: credential.id.clone(),
        vc: credential.clone(),
    };
    issuer_key.sign_jws(&payload, Some("vc+jwt"))
}

pub fn verify_vc_jwt(jws: &str, issuer_jwk: &PublicJwk) -> Result<VcJwtPayload> {
    let (_, payload): (_, VcJwtPayload) = crate::verify_jws(jws, issuer_jwk)?;
    Ok(payload)
}

pub fn normalize_email(email: &str) -> String {
    email.trim().to_ascii_lowercase()
}

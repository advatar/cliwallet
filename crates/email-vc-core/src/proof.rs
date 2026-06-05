use crate::{verify_jws, PrivateJwk, PublicJwk};
use anyhow::{bail, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HolderProofPayload {
    pub typ: String,
    pub challenge_id: String,
    pub nonce: String,
    pub email: String,
    pub holder_did: String,
    pub holder_jwk_thumbprint: String,
    pub aud: String,
    pub iat: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProofInput {
    pub challenge_id: String,
    pub nonce: String,
    pub email: String,
    pub holder_did: String,
    pub aud: String,
}

pub fn create_holder_proof(input: ProofInput, holder_key: &PrivateJwk) -> Result<String> {
    let payload = HolderProofPayload {
        typ: "email-vc-holder-proof-v1".to_string(),
        challenge_id: input.challenge_id,
        nonce: input.nonce,
        email: input.email,
        holder_did: input.holder_did,
        holder_jwk_thumbprint: holder_key.public_jwk().thumbprint()?,
        aud: input.aud,
        iat: Utc::now().timestamp(),
    };
    holder_key.sign_jws(&payload, Some("email-vc-holder-proof+jwt"))
}

#[derive(Debug, Clone)]
pub struct ExpectedHolderProof<'a> {
    pub challenge_id: &'a str,
    pub nonce: &'a str,
    pub email: &'a str,
    pub holder_did: &'a str,
    pub aud: &'a str,
    pub holder_public_key: &'a PublicJwk,
    pub max_age_seconds: i64,
}

pub fn verify_holder_proof(
    jws: &str,
    expected: ExpectedHolderProof<'_>,
) -> Result<HolderProofPayload> {
    let (_, payload): (_, HolderProofPayload) = verify_jws(jws, expected.holder_public_key)?;
    if payload.typ != "email-vc-holder-proof-v1" {
        bail!("unexpected holder proof typ");
    }
    if payload.challenge_id != expected.challenge_id {
        bail!("holder proof challenge_id mismatch");
    }
    if payload.nonce != expected.nonce {
        bail!("holder proof nonce mismatch");
    }
    if payload.email.to_ascii_lowercase() != expected.email.to_ascii_lowercase() {
        bail!("holder proof email mismatch");
    }
    if payload.holder_did != expected.holder_did {
        bail!("holder proof DID mismatch");
    }
    if payload.aud != expected.aud {
        bail!("holder proof audience mismatch");
    }
    if payload.holder_jwk_thumbprint != expected.holder_public_key.thumbprint()? {
        bail!("holder proof key thumbprint mismatch");
    }
    let now = Utc::now().timestamp();
    if payload.iat > now + 60 || now - payload.iat > expected.max_age_seconds {
        bail!("holder proof outside acceptable age window");
    }
    Ok(payload)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmailVerificationEvidence {
    pub method: String,
    pub challenge_id: String,
    pub nonce_hash: String,
    pub email_hash: String,
    pub verified_at: DateTime<Utc>,
}

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SubjectType {
    User,
    Agent,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HolderBinding {
    pub holder_did: String,
    pub holder_public_key_jwk: crate::PublicJwk,
    pub holder_jwk_thumbprint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentBinding {
    pub agent_instance_id: String,
    pub agent_class: Option<String>,
    pub operator_hint: Option<String>,
    pub agent_public_key_jwk: Option<crate::PublicJwk>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChallengeRequest {
    pub email: String,
    pub subject_type: SubjectType,
    pub holder_did: String,
    pub holder_public_key_jwk: crate::PublicJwk,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<AgentBinding>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChallengeResponse {
    pub challenge_id: Uuid,
    pub issuer: String,
    pub email_hint: String,
    pub nonce: String,
    pub expires_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dev_code: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompleteChallengeRequest {
    pub code: String,
    pub holder_proof_jws: String,
    #[serde(default = "default_format")]
    pub format: CredentialFormat,
}

fn default_format() -> CredentialFormat {
    CredentialFormat::VcJwt
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum CredentialFormat {
    VcJwt,
    Json,
    Both,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompleteChallengeResponse {
    pub credential_id: String,
    pub format: CredentialFormat,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vc_jwt: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<crate::EmailAddressCredential>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationResult {
    pub valid: bool,
    pub subject: String,
    pub email: String,
    pub issuer: String,
    pub credential_id: String,
    pub expires_at: Option<DateTime<Utc>>,
}

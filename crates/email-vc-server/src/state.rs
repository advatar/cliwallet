use crate::mail::MailerConfig;
use chrono::{DateTime, Utc};
use email_vc_core::{AgentBinding, PrivateJwk, PublicJwk, SubjectType};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use uuid::Uuid;

#[derive(Clone)]
pub struct AppState {
    pub issuer: String,
    pub issuer_key: PrivateJwk,
    pub mailer: MailerConfig,
    pub dev_return_code: bool,
    pub credential_lifetime_days: i64,
    pub challenge_ttl_seconds: i64,
    pub challenges: Arc<Mutex<HashMap<Uuid, PendingChallenge>>>,
}

impl AppState {
    pub fn new(
        issuer: String,
        issuer_key: PrivateJwk,
        mailer: MailerConfig,
        dev_return_code: bool,
        credential_lifetime_days: i64,
        challenge_ttl_seconds: i64,
    ) -> Self {
        Self {
            issuer,
            issuer_key,
            mailer,
            dev_return_code,
            credential_lifetime_days,
            challenge_ttl_seconds,
            challenges: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

#[derive(Debug, Clone)]
pub struct PendingChallenge {
    pub email: String,
    pub code: String,
    pub nonce: String,
    pub subject_type: SubjectType,
    pub holder_did: String,
    pub holder_public_key_jwk: PublicJwk,
    pub agent: Option<AgentBinding>,
    pub expires_at: DateTime<Utc>,
    pub completed: bool,
}

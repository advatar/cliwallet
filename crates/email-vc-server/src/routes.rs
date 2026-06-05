use crate::state::{AppState, PendingChallenge};
use axum::extract::{Path, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{Duration, Utc};
use email_vc_core::*;
use serde_json::json;
use tower_http::cors::CorsLayer;
use uuid::Uuid;

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/.well-known/jwks.json", get(jwks))
        .route("/.well-known/jwks.json/*issuer_path", get(jwks_for_path))
        .route("/.well-known/jwt-vc-issuer", get(jwt_vc_issuer_metadata))
        .route(
            "/.well-known/jwt-vc-issuer/*issuer_path",
            get(jwt_vc_issuer_metadata_for_path),
        )
        .route(
            "/.well-known/openid-credential-issuer",
            get(openid_credential_issuer_metadata),
        )
        .route(
            "/.well-known/openid-credential-issuer/*issuer_path",
            get(openid_credential_issuer_metadata_for_path),
        )
        .route("/v1/challenges", post(create_challenge))
        .route("/v1/challenges/:id/complete", post(complete_challenge))
        .with_state(state)
        .layer(CorsLayer::permissive())
}

async fn healthz() -> impl IntoResponse {
    Json(json!({"status":"ok"}))
}

async fn jwks(State(state): State<AppState>) -> Result<impl IntoResponse, ApiError> {
    ensure_well_known_path_matches(&state.issuer, None)?;
    Ok(jwks_response(&state))
}

async fn jwks_for_path(
    State(state): State<AppState>,
    Path(issuer_path): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_well_known_path_matches(&state.issuer, Some(&issuer_path))?;
    Ok(jwks_response(&state))
}

async fn jwt_vc_issuer_metadata(
    State(state): State<AppState>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_well_known_path_matches(&state.issuer, None)?;
    Ok(Json(jwt_vc_issuer_metadata_document(&state)))
}

async fn jwt_vc_issuer_metadata_for_path(
    State(state): State<AppState>,
    Path(issuer_path): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_well_known_path_matches(&state.issuer, Some(&issuer_path))?;
    Ok(Json(jwt_vc_issuer_metadata_document(&state)))
}

async fn openid_credential_issuer_metadata(
    State(state): State<AppState>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_well_known_path_matches(&state.issuer, None)?;
    Ok(Json(openid_credential_issuer_metadata_document(&state)))
}

async fn openid_credential_issuer_metadata_for_path(
    State(state): State<AppState>,
    Path(issuer_path): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_well_known_path_matches(&state.issuer, Some(&issuer_path))?;
    Ok(Json(openid_credential_issuer_metadata_document(&state)))
}

fn jwks_response(state: &AppState) -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "application/jwk-set+json"),
            (header::CACHE_CONTROL, "public, max-age=300"),
        ],
        Json(jwks_document(state)),
    )
}

fn jwks_document(state: &AppState) -> serde_json::Value {
    let mut jwk = serde_json::to_value(state.issuer_key.public_jwk()).expect("serialize JWK");
    if let serde_json::Value::Object(fields) = &mut jwk {
        fields.insert("use".to_string(), json!("sig"));
        fields.insert("alg".to_string(), json!("EdDSA"));
    }
    json!({"keys":[jwk]})
}

fn jwt_vc_issuer_metadata_document(state: &AppState) -> serde_json::Value {
    json!({
        "issuer": &state.issuer,
        "jwks_uri": well_known_url(&state.issuer, "jwks.json"),
    })
}

fn openid_credential_issuer_metadata_document(state: &AppState) -> serde_json::Value {
    json!({
        "credential_issuer": &state.issuer,
        "jwks_uri": well_known_url(&state.issuer, "jwks.json"),
        "jwt_vc_issuer_metadata": well_known_url(&state.issuer, "jwt-vc-issuer"),
        "challenge_endpoint": format!("{}/v1/challenges", state.issuer.trim_end_matches('/')),
        "credential_configurations_supported": {
            "EmailAddressCredential": {
                "format": "vc+jwt",
                "credential_definition": {
                    "type": ["VerifiableCredential", "EmailAddressCredential"]
                }
            }
        }
    })
}

fn ensure_well_known_path_matches(
    issuer: &str,
    requested_path: Option<&str>,
) -> Result<(), ApiError> {
    let expected = issuer_well_known_path(issuer).unwrap_or_default();
    let requested = requested_path.unwrap_or("").trim_matches('/');
    if requested == expected {
        Ok(())
    } else {
        Err(ApiError::not_found("issuer metadata not found"))
    }
}

async fn create_challenge(
    State(state): State<AppState>,
    Json(req): Json<ChallengeRequest>,
) -> Result<Json<ChallengeResponse>, ApiError> {
    if !req.email.contains('@') || req.email.len() > 320 {
        return Err(ApiError::bad_request("invalid email"));
    }
    if req.holder_did.trim().is_empty() {
        return Err(ApiError::bad_request("holder_did required"));
    }
    let challenge_id = Uuid::new_v4();
    let code = random_code();
    let nonce = random_nonce();
    let expires_at = Utc::now() + Duration::seconds(state.challenge_ttl_seconds);
    let pending = PendingChallenge {
        email: normalize_email(&req.email),
        code: code.clone(),
        nonce: nonce.clone(),
        subject_type: req.subject_type,
        holder_did: req.holder_did,
        holder_public_key_jwk: req.holder_public_key_jwk,
        agent: req.agent,
        expires_at,
        completed: false,
    };
    state
        .mailer
        .send_challenge(&pending.email, &code, &challenge_id.to_string())
        .await?;
    state
        .challenges
        .lock()
        .unwrap()
        .insert(challenge_id, pending);
    Ok(Json(ChallengeResponse {
        challenge_id,
        issuer: state.issuer.clone(),
        email_hint: mask_email(&req.email),
        nonce,
        expires_at,
        dev_code: state.dev_return_code.then_some(code),
    }))
}

async fn complete_challenge(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(req): Json<CompleteChallengeRequest>,
) -> Result<Json<CompleteChallengeResponse>, ApiError> {
    let mut challenges = state.challenges.lock().unwrap();
    let pending = challenges
        .get_mut(&id)
        .ok_or_else(|| ApiError::not_found("challenge not found"))?;
    if pending.completed {
        return Err(ApiError::bad_request("challenge already completed"));
    }
    if pending.expires_at < Utc::now() {
        return Err(ApiError::bad_request("challenge expired"));
    }
    if req.code.trim() != pending.code {
        return Err(ApiError::unauthorized("invalid code"));
    }
    verify_holder_proof(
        &req.holder_proof_jws,
        ExpectedHolderProof {
            challenge_id: &id.to_string(),
            nonce: &pending.nonce,
            email: &pending.email,
            holder_did: &pending.holder_did,
            aud: &state.issuer,
            holder_public_key: &pending.holder_public_key_jwk,
            max_age_seconds: state.challenge_ttl_seconds + 60,
        },
    )?;

    let credential = build_email_credential(IssueEmailCredentialInput {
        issuer: state.issuer.clone(),
        credential_id_base: state.issuer.clone(),
        holder_did: pending.holder_did.clone(),
        holder_public_key_jwk: pending.holder_public_key_jwk.clone(),
        email: pending.email.clone(),
        subject_type: pending.subject_type,
        agent: pending.agent.clone(),
        challenge_id: id.to_string(),
        nonce: pending.nonce.clone(),
        lifetime_days: state.credential_lifetime_days,
    })?;
    let vc_jwt = sign_vc_jwt(&credential, &state.issuer_key)?;
    pending.completed = true;
    let resp = match req.format {
        CredentialFormat::VcJwt => CompleteChallengeResponse {
            credential_id: credential.id.clone(),
            format: req.format,
            vc_jwt: Some(vc_jwt),
            credential: None,
        },
        CredentialFormat::Json => CompleteChallengeResponse {
            credential_id: credential.id.clone(),
            format: req.format,
            vc_jwt: None,
            credential: Some(credential),
        },
        CredentialFormat::Both => CompleteChallengeResponse {
            credential_id: credential.id.clone(),
            format: req.format,
            vc_jwt: Some(vc_jwt),
            credential: Some(credential),
        },
    };
    Ok(Json(resp))
}

fn mask_email(email: &str) -> String {
    let mut parts = email.split('@');
    let local = parts.next().unwrap_or("");
    let domain = parts.next().unwrap_or("");
    let masked = if local.len() <= 2 {
        "**".to_string()
    } else {
        format!("{}***{}", &local[..1], &local[local.len() - 1..])
    };
    format!("{}@{}", masked, domain)
}

#[derive(Debug)]
pub struct ApiError {
    status: StatusCode,
    message: String,
}

impl ApiError {
    fn bad_request(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            message: msg.into(),
        }
    }
    fn unauthorized(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::UNAUTHORIZED,
            message: msg.into(),
        }
    }
    fn not_found(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            message: msg.into(),
        }
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: e.to_string(),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(json!({"error": self.message}))).into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mail::MailerConfig;
    use axum::body::{to_bytes, Body};
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt;

    fn test_state(issuer: &str) -> AppState {
        AppState::new(
            issuer.to_string(),
            PrivateJwk::generate(Some("issuer-key")).unwrap(),
            MailerConfig::Console,
            true,
            30,
            600,
        )
    }

    async fn get(app: Router, path: &str) -> Response {
        app.oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
            .await
            .unwrap()
    }

    async fn response_json(response: Response) -> serde_json::Value {
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    #[tokio::test]
    async fn publishes_jwt_vc_issuer_metadata_and_jwks() {
        let app = router(test_state("https://issuer.example.com"));

        let response = get(app.clone(), "/.well-known/jwt-vc-issuer").await;
        assert_eq!(response.status(), StatusCode::OK);
        let metadata = response_json(response).await;
        assert_eq!(metadata["issuer"], "https://issuer.example.com");
        assert_eq!(
            metadata["jwks_uri"],
            "https://issuer.example.com/.well-known/jwks.json"
        );
        assert!(metadata.get("jwks").is_none());

        let response = get(app, "/.well-known/jwks.json").await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            "application/jwk-set+json"
        );
        let jwks = response_json(response).await;
        assert_eq!(jwks["keys"][0]["kid"], "issuer-key");
        assert_eq!(jwks["keys"][0]["kty"], "OKP");
        assert_eq!(jwks["keys"][0]["crv"], "Ed25519");
        assert_eq!(jwks["keys"][0]["use"], "sig");
        assert_eq!(jwks["keys"][0]["alg"], "EdDSA");
    }

    #[tokio::test]
    async fn supports_standard_well_known_path_for_path_based_issuer() {
        let app = router(test_state("https://issuer.example.com/tenant/1234"));

        let response = get(app.clone(), "/.well-known/jwt-vc-issuer").await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);

        let response = get(app.clone(), "/.well-known/jwt-vc-issuer/tenant/1234").await;
        assert_eq!(response.status(), StatusCode::OK);
        let metadata = response_json(response).await;
        assert_eq!(metadata["issuer"], "https://issuer.example.com/tenant/1234");
        assert_eq!(
            metadata["jwks_uri"],
            "https://issuer.example.com/.well-known/jwks.json/tenant/1234"
        );

        let response = get(app, "/.well-known/jwks.json/tenant/1234").await;
        assert_eq!(response.status(), StatusCode::OK);
        let jwks = response_json(response).await;
        assert_eq!(jwks["keys"].as_array().unwrap().len(), 1);
    }
}

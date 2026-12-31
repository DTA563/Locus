//! HTTP router and handlers for Locus Attest-CA.

use std::sync::Arc;

use axum::{
    extract::State,
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use base64::engine::general_purpose::{STANDARD as BASE64_STD, URL_SAFE_NO_PAD};
use base64::Engine;
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use time::OffsetDateTime;

use crate::attest::android::verify_android_attestation;
use crate::attest::ios::verify_ios_attestation;
use crate::config::{ServiceConfig, DEFAULT_CRL_TTL_SECONDS};
use crate::error::ApiError;
use crate::store::AttestStore;
use crate::types::{
    hash_recovery_code, normalize_serial_hex, AttestationProof, ChallengeResponse, CrlBundle,
    EnrollRequest, EnrollResponse, HealthResponse, IssuedCertificateRecord, RevokeRequest,
    RevokeResponse,
};

/// Shared clock trait allowing deterministic expiry testing without wall-clock sleeps.
pub trait Clock: Send + Sync {
    fn now_utc(&self) -> OffsetDateTime;
}

/// Real UTC system clock.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_utc(&self) -> OffsetDateTime {
        OffsetDateTime::now_utc()
    }
}

/// Shared application state injected into Axum route handlers.
#[derive(Clone)]
pub struct AppState {
    pub store: Arc<dyn AttestStore>,
    pub config: ServiceConfig,
    pub clock: Arc<dyn Clock>,
}

/// Builds the complete `attest-ca` HTTP router.
pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/v1/attest/challenge", post(issue_challenge))
        .route("/v1/attest/enroll", post(enroll_device))
        .route("/v1/crl", get(get_crl))
        .route("/v1/crl/revoke", post(revoke_certificate))
        .with_state(state)
}

async fn healthz() -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok",
        service: "attest-ca",
        version: env!("CARGO_PKG_VERSION"),
    })
}

async fn issue_challenge(
    State(state): State<AppState>,
) -> Result<(StatusCode, Json<ChallengeResponse>), ApiError> {
    let mut nonce = [0u8; 32];
    OsRng.fill_bytes(&mut nonce);

    let now_utc = u64::try_from(state.clock.now_utc().unix_timestamp()).unwrap_or(0);
    let ttl = state.config.challenge_ttl_seconds;
    let expires_at_utc = now_utc
        .checked_add(ttl)
        .ok_or_else(|| ApiError::Storage("challenge expiry overflow".to_string()))?;

    state.store.insert_challenge(&nonce, expires_at_utc).await?;

    Ok((
        StatusCode::CREATED,
        Json(ChallengeResponse {
            nonce_b64: URL_SAFE_NO_PAD.encode(nonce),
            nonce_hex: hex::encode(nonce),
            expires_at_utc,
            ttl_seconds: ttl,
        }),
    ))
}

fn decode_nonce(nonce_b64: &str) -> Result<Vec<u8>, ApiError> {
    let trimmed = nonce_b64.trim();
    let bytes = URL_SAFE_NO_PAD
        .decode(trimmed)
        .or_else(|_| BASE64_STD.decode(trimmed))
        .map_err(|e| ApiError::BadRequest(format!("invalid nonce_b64: {e}")))?;
    if bytes.len() != 32 {
        return Err(ApiError::BadRequest(
            "challenge nonce must be exactly 32 bytes".to_string(),
        ));
    }
    Ok(bytes)
}

async fn enroll_device(
    State(state): State<AppState>,
    Json(req): Json<EnrollRequest>,
) -> Result<(StatusCode, Json<EnrollResponse>), ApiError> {
    let nonce = decode_nonce(&req.nonce_b64)?;
    let now = state.clock.now_utc();
    let now_utc = u64::try_from(now.unix_timestamp()).unwrap_or(0);

    // Atomically consume the challenge nonce first so replays fail even on attestation errors.
    state.store.consume_challenge(&nonce, now_utc).await?;

    let verified = match &req.attestation {
        AttestationProof::Android(payload) => {
            verify_android_attestation(
                payload,
                &nonce,
                &state.config.google_root_cas_der,
                &state.config.android_package_name,
                state.config.play_integrity_verifier.as_ref(),
                now,
            )
            .await?
        }
        AttestationProof::Ios(payload) => verify_ios_attestation(
            payload,
            &nonce,
            &state.config.apple_root_cas_der,
            &state.config.ios_app_id,
            state.config.ios_allow_dev_aaguid,
            now,
        )?,
    };

    let issued = state.config.locus_ca.issue_device_cert(
        &verified.device_spki_der,
        verified.platform,
        now,
        state.config.leaf_cert_ttl_days,
    )?;

    // Generate 256-bit one-time recovery code; persist ONLY its domain-separated SHA-256 hash.
    let mut recovery_raw = [0u8; 32];
    OsRng.fill_bytes(&mut recovery_raw);
    let recovery_code = URL_SAFE_NO_PAD.encode(recovery_raw);
    let recovery_code_hash = hash_recovery_code(&recovery_code);
    let public_key_sha256: [u8; 32] = Sha256::digest(&verified.device_spki_der).into();

    state
        .store
        .insert_certificate(IssuedCertificateRecord {
            serial_hex: issued.serial_hex.clone(),
            public_key_sha256,
            platform: verified.platform,
            recovery_code_hash,
            issued_at_utc: issued.issued_at_utc,
            expires_at_utc: issued.expires_at_utc,
            revoked_at_utc: None,
            revocation_reason: None,
        })
        .await?;

    tracing::info!(
        serial_hex = %issued.serial_hex,
        platform = %verified.platform.as_str(),
        expires_at_utc = issued.expires_at_utc,
        "issued short-lived C2PA signing certificate"
    );

    Ok((
        StatusCode::CREATED,
        Json(EnrollResponse {
            cert_chain_pem: issued.cert_chain_pem,
            serial_hex: issued.serial_hex,
            platform: verified.platform,
            issued_at_utc: issued.issued_at_utc,
            expires_at_utc: issued.expires_at_utc,
            recovery_code,
        }),
    ))
}

async fn get_crl(State(state): State<AppState>) -> Result<Json<CrlBundle>, ApiError> {
    let entries = state.store.list_revoked().await?;
    let now_utc = u64::try_from(state.clock.now_utc().unix_timestamp()).unwrap_or(0);
    let bundle = state
        .config
        .locus_ca
        .sign_crl(entries, now_utc, DEFAULT_CRL_TTL_SECONDS)?;
    Ok(Json(bundle))
}

async fn revoke_certificate(
    State(state): State<AppState>,
    Json(req): Json<RevokeRequest>,
) -> Result<Json<RevokeResponse>, ApiError> {
    let serial_hex = normalize_serial_hex(&req.serial_hex);
    if serial_hex.is_empty() || req.recovery_code.trim().is_empty() {
        return Err(ApiError::BadRequest(
            "serial_hex and recovery_code are required".to_string(),
        ));
    }
    let reason = req
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("key_compromise");
    let now_utc = u64::try_from(state.clock.now_utc().unix_timestamp()).unwrap_or(0);

    let entry = state
        .store
        .revoke_certificate(&serial_hex, &req.recovery_code, reason, now_utc)
        .await?;

    tracing::info!(
        serial_hex = %entry.serial_hex,
        reason = %entry.reason,
        "revoked device certificate"
    );

    Ok(Json(RevokeResponse {
        serial_hex: entry.serial_hex,
        revoked_at_utc: entry.revoked_at_utc,
        reason: entry.reason,
    }))
}

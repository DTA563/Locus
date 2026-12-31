//! Error taxonomy and HTTP status mapping for `attest-ca`.
//!
//! Errors deliberately avoid echoing raw nonces, recovery codes, or certificate
//! internals that are unnecessary for the caller.

use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use serde::Serialize;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ApiError {
    #[error("bad request: {0}")]
    BadRequest(String),

    #[error("challenge nonce is invalid, expired, or already consumed")]
    ChallengeInvalidOrExpired,

    #[error("attestation verification failed: {0}")]
    AttestationRejected(String),

    #[error("invalid revocation credentials")]
    RevocationUnauthorized,

    #[error("storage error: {0}")]
    Storage(String),

    #[error("certificate authority error: {0}")]
    Ca(String),
}

#[derive(Debug, Serialize)]
struct ErrorBody {
    error: String,
    code: &'static str,
}

impl ApiError {
    fn status_and_code(&self) -> (StatusCode, &'static str) {
        match self {
            Self::BadRequest(_) => (StatusCode::BAD_REQUEST, "BAD_REQUEST"),
            Self::ChallengeInvalidOrExpired => {
                (StatusCode::UNAUTHORIZED, "CHALLENGE_INVALID_OR_EXPIRED")
            }
            Self::AttestationRejected(_) => (StatusCode::FORBIDDEN, "ATTESTATION_REJECTED"),
            Self::RevocationUnauthorized => (StatusCode::UNAUTHORIZED, "REVOCATION_UNAUTHORIZED"),
            Self::Storage(_) => (StatusCode::INTERNAL_SERVER_ERROR, "STORAGE_ERROR"),
            Self::Ca(_) => (StatusCode::INTERNAL_SERVER_ERROR, "CA_ERROR"),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, code) = self.status_and_code();
        let message = match &self {
            Self::Storage(_) | Self::Ca(_) => {
                tracing::error!(code = code, detail = %self, "internal attest-ca error");
                "internal server error".to_string()
            }
            other => other.to_string(),
        };
        (
            status,
            Json(ErrorBody {
                error: message,
                code,
            }),
        )
            .into_response()
    }
}

//! Stateless off-device hardware attestation verifier and short-lived X.509 C2PA cert issuer.
//!
//! Strictly zero-PII: never receives photos, GPS coordinates, or private ZK witnesses.

pub mod attest;
pub mod ca;
pub mod config;
pub mod error;
pub mod routes;
pub mod store;
pub mod types;

pub use ca::{IssuedCertificate, LocusIntermediateCa};
pub use config::{
    ServiceConfig, APPLE_AAGUID_DEVELOPMENT, APPLE_AAGUID_PRODUCTION,
    DEFAULT_CHALLENGE_TTL_SECONDS, DEFAULT_CRL_TTL_SECONDS, DEFAULT_LEAF_CERT_TTL_DAYS,
};
pub use error::ApiError;
pub use routes::{build_router, AppState, Clock, SystemClock};
pub use store::{AttestStore, InMemoryStore, PostgresStore};
pub use types::{
    AndroidAttestationPayload, AttestationProof, ChallengeResponse, CrlBundle, CrlEntry,
    EnrollRequest, EnrollResponse, HealthResponse, IosAttestationPayload, IssuedCertificateRecord,
    Platform, RevokeRequest, RevokeResponse,
};

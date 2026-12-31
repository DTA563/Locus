//! Configuration for pinned hardware roots, CA material, and verifier policies.

use std::fs;
use std::path::Path;
use std::sync::Arc;

use p256::ecdsa::VerifyingKey;
use p256::pkcs8::DecodePublicKey;
use x509_parser::pem::parse_x509_pem;

use crate::attest::android::PlayIntegrityVerifier;
use crate::ca::LocusIntermediateCa;
use crate::error::ApiError;

/// Default single-use challenge nonce lifetime (60 seconds).
pub const DEFAULT_CHALLENGE_TTL_SECONDS: u64 = 60;
/// Default issued leaf C2PA signing certificate lifetime (7 days).
pub const DEFAULT_LEAF_CERT_TTL_DAYS: u64 = 7;
/// Default signed CRL bundle freshness window (1 hour).
pub const DEFAULT_CRL_TTL_SECONDS: u64 = 3600;

/// Production Apple App Attest AAGUID (`"appattest"` padded with 7 zero bytes).
pub const APPLE_AAGUID_PRODUCTION: [u8; 16] = *b"appattest\0\0\0\0\0\0\0";
/// Development Apple App Attest AAGUID (`"appattestdevelop"`).
pub const APPLE_AAGUID_DEVELOPMENT: [u8; 16] = *b"appattestdevelop";

/// Loaded service configuration passed into the router builder.
#[derive(Clone)]
pub struct ServiceConfig {
    pub locus_ca: Arc<LocusIntermediateCa>,
    /// Pinned Google hardware attestation root CA certificates (DER).
    pub google_root_cas_der: Vec<Vec<u8>>,
    /// Pinned Apple App Attest root CA certificates (DER).
    pub apple_root_cas_der: Vec<Vec<u8>>,
    /// Android package name enforced on Play Integrity verdicts.
    pub android_package_name: String,
    /// Verifier used for Android Play Integrity tokens.
    pub play_integrity_verifier: Arc<dyn PlayIntegrityVerifier>,
    /// iOS App ID (`<TEAM_ID>.<BUNDLE_ID>`) whose SHA-256 must match `rpIdHash`.
    pub ios_app_id: String,
    /// Whether `appattestdevelop` AAGUID is accepted (keep `false` in production).
    pub ios_allow_dev_aaguid: bool,
    /// Challenge nonce TTL in seconds (default 60).
    pub challenge_ttl_seconds: u64,
    /// Issued leaf cert lifetime in days (default 7).
    pub leaf_cert_ttl_days: u64,
}

impl ServiceConfig {
    /// Parses one or more PEM-encoded X.509 certificates into DER byte vectors.
    pub fn parse_pem_certs(pem_bundle: &str) -> Result<Vec<Vec<u8>>, ApiError> {
        let mut remaining = pem_bundle.as_bytes();
        let mut certs = Vec::new();
        while !remaining.iter().all(|b| b.is_ascii_whitespace()) {
            let (rest, pem) = parse_x509_pem(remaining).map_err(|e| {
                ApiError::BadRequest(format!("invalid X.509 PEM certificate bundle: {e}"))
            })?;
            if pem.label != "CERTIFICATE" {
                return Err(ApiError::BadRequest(format!(
                    "unexpected PEM block label '{}', expected CERTIFICATE",
                    pem.label
                )));
            }
            certs.push(pem.contents);
            remaining = rest;
        }
        if certs.is_empty() {
            return Err(ApiError::BadRequest(
                "PEM bundle contains no X.509 certificates".to_string(),
            ));
        }
        Ok(certs)
    }

    /// Reads a UTF-8 file from disk with a clean error message.
    pub fn read_pem_file(path: &str, label: &str) -> Result<String, ApiError> {
        fs::read_to_string(Path::new(path))
            .map_err(|e| ApiError::BadRequest(format!("failed to read {label} at {path}: {e}")))
    }

    /// Parses a P-256 SPKI public key PEM file.
    pub fn parse_p256_pubkey_pem(pem: &str) -> Result<VerifyingKey, ApiError> {
        VerifyingKey::from_public_key_pem(pem)
            .map_err(|e| ApiError::BadRequest(format!("invalid P-256 public key PEM: {e}")))
    }
}

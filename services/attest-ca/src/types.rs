//! HTTP DTOs and domain records for Locus Attest-CA (zero PII).

use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
use p256::pkcs8::DecodePublicKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::ApiError;

/// Hardware-attested platform identifier stored in `issued_certificates`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Platform {
    AndroidStrongbox,
    AndroidTee,
    IosAppAttest,
}

impl Platform {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AndroidStrongbox => "android_strongbox",
            Self::AndroidTee => "android_tee",
            Self::IosAppAttest => "ios_app_attest",
        }
    }

    pub fn parse(value: &str) -> Result<Self, ApiError> {
        match value {
            "android_strongbox" => Ok(Self::AndroidStrongbox),
            "android_tee" => Ok(Self::AndroidTee),
            "ios_app_attest" => Ok(Self::IosAppAttest),
            other => Err(ApiError::Storage(format!("unknown platform value: {other}"))),
        }
    }
}

/// Response from `POST /v1/attest/challenge`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChallengeResponse {
    /// 32-byte CSPRNG challenge nonce, base64url-encoded (no padding).
    pub nonce_b64: String,
    /// 32-byte CSPRNG challenge nonce, hex-encoded.
    pub nonce_hex: String,
    /// Challenge expiry timestamp (Unix UTC seconds).
    pub expires_at_utc: u64,
    /// Configured TTL in seconds (default 60).
    pub ttl_seconds: u64,
}

/// Android hardware attestation payload inside `POST /v1/attest/enroll`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AndroidAttestationPayload {
    /// Leaf-first X.509 certificate chain (base64 standard-encoded DER certs).
    pub cert_chain_der_b64: Vec<String>,
    /// ES256 JWS Play Integrity verdict token verified off-device.
    pub play_integrity_token: String,
    /// Optional explicit mock-location flag reported by `Location.isMock()`.
    /// Any `Some(true)` value is rejected immediately.
    #[serde(default)]
    pub location_is_mock: Option<bool>,
    /// Optional DER SubjectPublicKeyInfo (base64) asserted to match the leaf cert.
    #[serde(default)]
    pub signing_public_key_spki_b64: Option<String>,
}

/// iOS App Attest payload inside `POST /v1/attest/enroll`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IosAttestationPayload {
    /// Raw CBOR Apple App Attest attestation object, base64-encoded.
    pub attestation_object_b64: String,
    /// Optional App Attest key identifier (SHA-256 of uncompressed P-256 point), base64.
    #[serde(default)]
    pub key_id_b64: Option<String>,
    /// Optional explicit simulated-location flag (`CLLocationSourceInformation.isSimulatedBySoftware`).
    /// Any `Some(true)` value is rejected immediately.
    #[serde(default)]
    pub is_simulated_location: Option<bool>,
    /// Optional DER SubjectPublicKeyInfo (base64) asserted to match `x5c[0]`.
    #[serde(default)]
    pub signing_public_key_spki_b64: Option<String>,
}

/// Platform-tagged attestation proof for `POST /v1/attest/enroll`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AttestationProof {
    Android(AndroidAttestationPayload),
    Ios(IosAttestationPayload),
}

/// Request body for `POST /v1/attest/enroll`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrollRequest {
    /// Single-use challenge nonce returned by `/v1/attest/challenge` (base64url or standard base64).
    pub nonce_b64: String,
    /// Platform-specific hardware attestation proof.
    pub attestation: AttestationProof,
}

/// Response body from `POST /v1/attest/enroll`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrollResponse {
    /// Issued leaf + Locus Intermediate CA certificate chain PEM (Root CA excluded).
    pub cert_chain_pem: String,
    /// Lowercase hex serial number of the issued leaf certificate.
    pub serial_hex: String,
    /// Authoritative hardware-verified platform determined by the server.
    pub platform: Platform,
    /// Certificate issue timestamp (Unix UTC seconds).
    pub issued_at_utc: u64,
    /// Certificate expiry timestamp (Unix UTC seconds, 7 days from issuance).
    pub expires_at_utc: u64,
    /// One-time high-entropy recovery code required for lost-device revocation.
    /// Never stored in plaintext or logged by the server.
    pub recovery_code: String,
}

/// Request body for `POST /v1/crl/revoke`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevokeRequest {
    /// Hex serial number of the certificate to revoke.
    pub serial_hex: String,
    /// One-time recovery code returned at enrollment.
    pub recovery_code: String,
    /// Optional revocation reason (defaults to `key_compromise`).
    #[serde(default)]
    pub reason: Option<String>,
}

/// Response body for `POST /v1/crl/revoke`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevokeResponse {
    pub serial_hex: String,
    pub revoked_at_utc: u64,
    pub reason: String,
}

/// Individual revoked certificate entry inside `CrlBundle`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrlEntry {
    pub serial_hex: String,
    pub revoked_at_utc: u64,
    pub reason: String,
}

/// Signed CRL JSON bundle returned by `GET /v1/crl`.
///
/// Directly deserializable as `locus_core::CrlSnapshot` via `revoked_serials_hex`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrlBundle {
    pub revoked_serials_hex: Vec<String>,
    pub entries: Vec<CrlEntry>,
    pub issued_at_utc: u64,
    /// Expiry timestamp (Unix UTC seconds) bound under the CA signature to reject stale replays.
    pub expires_at_utc: u64,
    /// Hex-encoded DER SubjectPublicKeyInfo of the signing Locus Intermediate CA.
    pub issuer_ca_pubkey_spki_der_hex: String,
    /// Hex-encoded IEEE P1363 raw 64-byte ECDSA P-256 signature (`r || s`).
    pub signature_hex: String,
}

impl CrlBundle {
    /// Deterministic canonical payload signed by the Locus Intermediate CA.
    pub fn canonical_signing_bytes(
        issued_at_utc: u64,
        expires_at_utc: u64,
        revoked_serials_hex: &[String],
        entries: &[CrlEntry],
    ) -> Result<Vec<u8>, ApiError> {
        #[derive(Serialize)]
        struct Payload<'a> {
            version: u32,
            issued_at_utc: u64,
            expires_at_utc: u64,
            revoked_serials_hex: &'a [String],
            entries: &'a [CrlEntry],
        }
        let mut out = b"locus:crl:v1\n".to_vec();
        let json = serde_json::to_vec(&Payload {
            version: 1,
            issued_at_utc,
            expires_at_utc,
            revoked_serials_hex,
            entries,
        })
        .map_err(|e| ApiError::Ca(format!("CRL canonical serialization failed: {e}")))?;
        out.extend_from_slice(&json);
        Ok(out)
    }

    /// Cryptographically verifies this CRL bundle against an expected CA SPKI DER key.
    pub fn verify_signature(&self, expected_spki_der: &[u8]) -> Result<(), ApiError> {
        let embedded_spki = hex::decode(&self.issuer_ca_pubkey_spki_der_hex)
            .map_err(|e| ApiError::Ca(format!("invalid CRL pubkey hex: {e}")))?;
        if embedded_spki != expected_spki_der {
            return Err(ApiError::Ca("CRL issuer public key mismatch".to_string()));
        }
        if self.expires_at_utc <= self.issued_at_utc {
            return Err(ApiError::Ca(
                "CRL expires_at_utc must be strictly greater than issued_at_utc".to_string(),
            ));
        }
        let vk = VerifyingKey::from_public_key_der(expected_spki_der)
            .map_err(|e| ApiError::Ca(format!("invalid CRL P-256 SPKI: {e}")))?;
        let sig_bytes = hex::decode(&self.signature_hex)
            .map_err(|e| ApiError::Ca(format!("invalid CRL signature hex: {e}")))?;
        let sig = Signature::from_slice(&sig_bytes)
            .map_err(|e| ApiError::Ca(format!("invalid CRL P-256 signature: {e}")))?;
        let msg = Self::canonical_signing_bytes(
            self.issued_at_utc,
            self.expires_at_utc,
            &self.revoked_serials_hex,
            &self.entries,
        )?;
        vk.verify(&msg, &sig)
            .map_err(|_| ApiError::Ca("CRL signature verification failed".to_string()))
    }
}

/// Normalizes a hex certificate serial number (lowercase, strip `0x` prefix and `:` separators).
pub fn normalize_serial_hex(serial_hex: &str) -> String {
    let trimmed = serial_hex.trim().to_ascii_lowercase();
    let without_prefix = trimmed.strip_prefix("0x").unwrap_or(&trimmed);
    without_prefix.replace(':', "")
}

/// Health endpoint response (`GET /healthz`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthResponse {
    pub status: &'static str,
    pub service: &'static str,
    pub version: &'static str,
}

/// Domain-separated SHA-256 hash of a one-time recovery code.
pub fn hash_recovery_code(recovery_code: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"locus:recovery_code:v1:");
    hasher.update(recovery_code.trim().as_bytes());
    hasher.finalize().into()
}

/// Stored metadata for an issued certificate (zero PII).
#[derive(Debug, Clone)]
pub struct IssuedCertificateRecord {
    pub serial_hex: String,
    pub public_key_sha256: [u8; 32],
    pub platform: Platform,
    pub recovery_code_hash: [u8; 32],
    pub issued_at_utc: u64,
    pub expires_at_utc: u64,
    pub revoked_at_utc: Option<u64>,
    pub revocation_reason: Option<String>,
}

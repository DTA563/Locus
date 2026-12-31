//! Shared provenance types, assertion schemas, and error taxonomy for Locus.

use serde::{Deserialize, Serialize};

/// C2PA custom assertion label for private unredacted capture location/time.
pub const ASSERTION_RAW_LOCATION: &str = "org.locus.raw_location";
/// C2PA custom assertion label locking capture commitments (H_a, M_orig, TSA status).
pub const ASSERTION_CAPTURE_COMMITMENTS: &str = "org.locus.capture_commitments";
/// C2PA custom assertion label carrying a Noir `geo_radius` proof and public inputs.
pub const ASSERTION_ZK_GEO_RADIUS: &str = "org.locus.zk.geo_radius";
/// C2PA custom assertion label carrying a Noir `pixel_edit` proof and public inputs.
pub const ASSERTION_ZK_PIXEL_EDIT: &str = "org.locus.zk.pixel_edit";

/// Final verification verdict presented by both Mobile and Web Verifier surfaces.
///
/// The default verdict is fail-closed (`Verdict::Failed`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Verdict {
    /// All applicable checks passed: C2PA v2 signature, trusted hardware-rooted
    /// cert chain, non-revoked CRL status, RFC 3161 timestamp, and bound ZK proofs.
    Verified,
    /// Valid signature and proofs, with a non-fatal caveat such as
    /// `PENDING_OFFLINE` awaiting RFC 3161 timestamp attachment.
    Caution,
    /// Verification failed or has not yet completed. Always fail closed.
    #[default]
    Failed,
}

/// User-selected location privacy mode during soft-redaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PrivacyMode {
    /// Exact GPS coordinates retained in the signed manifest.
    Exact,
    /// Raw GPS redacted; Noir ZK proof binds location within radius R of a landmark.
    #[default]
    Radius,
    /// Location assertion omitted from the shared output.
    Hidden,
}

/// Trusted timestamp status recorded on a capture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TsaStatus {
    Verified,
    PendingOffline,
    #[default]
    Failed,
}

/// Core error taxonomy for provenance verification and soft-redaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocusError {
    /// Manifest could not be parsed or validated.
    InvalidManifest(String),
    /// Redacted output still contained leaked raw location or witness bytes.
    WitnessLeakDetected(String),
    /// ZK proof public input did not match the signed parent claim hash.
    ProofHashMismatch(String),
    /// ZK proof verification failed or prover/verifier rejected the proof.
    InvalidProof(String),
    /// Hardware certificate chain or revocation check failed.
    UntrustedCertificate(String),
    /// Numeric overflow or invalid input while evaluating constraints.
    InvalidInput(String),
    /// Underlying C2PA SDK failure.
    C2paError(String),
}

impl std::fmt::Display for LocusError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidManifest(msg) => write!(f, "invalid manifest: {msg}"),
            Self::WitnessLeakDetected(msg) => write!(f, "witness leak detected: {msg}"),
            Self::ProofHashMismatch(msg) => write!(f, "proof hash mismatch: {msg}"),
            Self::InvalidProof(msg) => write!(f, "invalid ZK proof: {msg}"),
            Self::UntrustedCertificate(msg) => write!(f, "untrusted certificate: {msg}"),
            Self::InvalidInput(msg) => write!(f, "invalid input: {msg}"),
            Self::C2paError(msg) => write!(f, "C2PA error: {msg}"),
        }
    }
}

impl std::error::Error for LocusError {}

/// Private unredacted location and time assertion stored in the initial capture
/// manifest (`org.locus.raw_location`). Stripped during soft-redaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawLocationAssertion {
    /// Exact latitude in microdegrees (for example, `9_098_123`).
    pub raw_lat_microdeg: i64,
    /// Exact longitude in microdegrees (for example, `7_402_987`).
    pub raw_lon_microdeg: i64,
    /// Exact biased ECEF coordinates in meters.
    pub bx: u64,
    pub by: u64,
    pub bz: u64,
    /// Capture Unix timestamp (UTC seconds).
    pub captured_at_utc: u64,
    /// Random 32-byte salt hex string used in SHA-256 commitment `H_a`.
    pub salt_hex: String,
    /// Human-readable private sentinel markers checked by zero-leak scans.
    pub raw_marker: String,
}

impl RawLocationAssertion {
    /// Returns sensitive byte substrings that must appear zero times in any
    /// redacted output file.
    pub fn forbidden_leaks(&self) -> Vec<String> {
        let mut leaks = vec![
            self.raw_lat_microdeg.to_string(),
            self.raw_lon_microdeg.to_string(),
            self.salt_hex.clone(),
        ];
        if !self.raw_marker.is_empty() {
            leaks.push(self.raw_marker.clone());
        }
        leaks
    }
}

/// Public commitments locked inside the hardware-signed parent capture claim
/// (`org.locus.capture_commitments`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureCommitments {
    /// Hex SHA-256 hash `H_a` of canonical 64-byte `A_raw`.
    pub location_commitment_sha256: String,
    /// Hex/decimal BN254 Poseidon2 Merkle root `M_orig` of the 4x4 tile grid.
    pub tile_merkle_root: String,
    /// Trusted timestamp status at signing time.
    pub tsa_status: TsaStatus,
    /// Optional RFC 3161 TSA timestamp (UTC seconds).
    pub tsa_timestamp_utc: Option<u64>,
    /// Capture Unix timestamp (UTC seconds) reported by device.
    pub captured_at_utc: u64,
    /// Optional device signing certificate serial number (hex) for CRL checks.
    pub cert_serial_hex: String,
}

/// Serialized Noir `geo_radius` proof and public inputs (`org.locus.zk.geo_radius`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeoRadiusAssertion {
    /// Expected SHA-256 commitment `H_a` (hex). Must equal parent claim's value.
    pub expected_hash_hex: String,
    /// Public landmark biased ECEF coordinates in meters.
    pub bx0: u64,
    pub by0: u64,
    pub bz0: u64,
    /// Allowed radius in meters.
    pub radius_m: u64,
    /// Public time window bounds (UTC seconds).
    pub t_min: u64,
    pub t_max: u64,
    /// Optional human-readable landmark name for zero-jargon UI display.
    pub landmark_name: Option<String>,
    /// UltraHonk proof bytes encoded as hex.
    pub proof_hex: String,
    /// Barretenberg public inputs serialized as hex field strings.
    pub public_inputs: Vec<String>,
    /// UltraHonk verification key bytes encoded as hex.
    pub vk_hex: String,
}

/// Serialized Noir `pixel_edit` proof and public inputs (`org.locus.zk.pixel_edit`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PixelEditAssertion {
    /// Original tile Merkle root `M_orig`. Must equal parent claim's value.
    pub orig_root: String,
    /// Edited output tile Merkle root `M_edit`. Recomputed from output pixels.
    pub edit_root: String,
    /// Inclusive-start, exclusive-end crop bounding box in tile coordinates (0..=4).
    pub crop_box: [u32; 4],
    /// Mask of blurred tiles indexed by output slot `oy * 4 + ox`.
    pub blur_mask: [bool; 16],
    /// UltraHonk proof bytes encoded as hex.
    pub proof_hex: String,
    /// Barretenberg public inputs serialized as hex field strings.
    pub public_inputs: Vec<String>,
    /// UltraHonk verification key bytes encoded as hex.
    pub vk_hex: String,
}

/// Lightweight snapshot of `services/attest-ca` Certificate Revocation List.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrlSnapshot {
    pub revoked_serials_hex: Vec<String>,
}

impl CrlSnapshot {
    pub fn is_revoked(&self, serial_hex: &str) -> bool {
        let needle = serial_hex.trim().to_ascii_lowercase();
        self.revoked_serials_hex
            .iter()
            .any(|s| s.trim().to_ascii_lowercase() == needle)
    }
}

/// Plain-English + forensic report returned by `verify_asset`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationReport {
    pub verdict: Verdict,
    pub c2pa_trusted: bool,
    pub cert_revoked: bool,
    pub tsa_status: TsaStatus,
    pub privacy_mode: PrivacyMode,
    pub redaction_verified: bool,
    pub geo_proof_valid: Option<bool>,
    pub pixel_edit_proof_valid: Option<bool>,
    pub parent_location_hash_hex: Option<String>,
    pub parent_tile_merkle_root: Option<String>,
    pub cert_serial_hex: Option<String>,
    pub landmark_name: Option<String>,
    pub radius_m: Option<u64>,
    pub failures: Vec<String>,
}

impl Default for VerificationReport {
    fn default() -> Self {
        Self {
            verdict: Verdict::Failed,
            c2pa_trusted: false,
            cert_revoked: false,
            tsa_status: TsaStatus::Failed,
            privacy_mode: PrivacyMode::Hidden,
            redaction_verified: false,
            geo_proof_valid: None,
            pixel_edit_proof_valid: None,
            parent_location_hash_hex: None,
            parent_tile_merkle_root: None,
            cert_serial_hex: None,
            landmark_name: None,
            radius_m: None,
            failures: Vec::new(),
        }
    }
}

/// Detached `.locus.proof` sidecar bundle for surviving messaging-app metadata stripping.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocusProofSidecar {
    pub version: u32,
    pub original_image_sha256: String,
    pub commitments: CaptureCommitments,
    pub geo_radius_proof: Option<GeoRadiusAssertion>,
    pub pixel_edit_proof: Option<PixelEditAssertion>,
}

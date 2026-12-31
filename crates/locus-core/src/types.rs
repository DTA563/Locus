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

/// BN254 scalar field modulus `r` in big-endian bytes.
pub const BN254_FR_MODULUS_BE: [u8; 32] = [
    0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58, 0x5d,
    0x28, 0x33, 0xe8, 0x48, 0x79, 0xb9, 0x70, 0x91, 0x43, 0xe1, 0xf5, 0x93, 0xf0, 0x00, 0x00, 0x01,
];

/// Parses a hex-encoded BN254 `Fr` element into canonical 32-byte big-endian form,
/// rejecting empty, malformed, oversized, or non-canonical (`>= r`) encodings.
pub fn parse_bn254_fr_hex(s: &str) -> Result<[u8; 32], LocusError> {
    let trimmed = s.trim();
    let raw = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(LocusError::InvalidProof(format!(
            "invalid BN254 Fr hex string: '{s}'"
        )));
    }
    let stripped = raw.trim_start_matches('0');
    let normalized = if stripped.is_empty() {
        "00".to_string()
    } else if stripped.len() % 2 == 1 {
        format!("0{stripped}")
    } else {
        stripped.to_string()
    };
    if normalized.len() > 64 {
        return Err(LocusError::InvalidProof(format!(
            "BN254 Fr hex exceeds 32 bytes: '{s}'"
        )));
    }
    let bytes = hex::decode(&normalized)
        .map_err(|e| LocusError::InvalidProof(format!("invalid BN254 Fr hex '{s}': {e}")))?;
    let mut out = [0u8; 32];
    out[32 - bytes.len()..].copy_from_slice(&bytes);
    if out >= BN254_FR_MODULUS_BE {
        return Err(LocusError::InvalidProof(format!(
            "non-canonical BN254 Fr value >= modulus: '{s}'"
        )));
    }
    Ok(out)
}

/// Returns true iff two hex-encoded BN254 `Fr` values represent the exact same
/// canonical field element. Fails closed on malformed or non-canonical inputs.
pub fn bn254_fr_eq(a: &str, b: &str) -> Result<bool, LocusError> {
    Ok(parse_bn254_fr_hex(a)? == parse_bn254_fr_hex(b)?)
}

/// Normalizes an X.509 certificate serial hex string for consistent CRL matching
/// (trims whitespace, lowercases, strips `0x`, colons/hyphens/spaces, and leading zeros).
pub fn normalize_cert_serial_hex(serial_hex: &str) -> String {
    let trimmed = serial_hex.trim().to_ascii_lowercase();
    let without_prefix = trimmed.strip_prefix("0x").unwrap_or(&trimmed);
    let compact: String = without_prefix
        .chars()
        .filter(|c| !matches!(c, ':' | '-' | ' ' | '\t'))
        .collect();
    if compact.is_empty() {
        return String::new();
    }
    let stripped = compact.trim_start_matches('0');
    if stripped.is_empty() {
        "0".to_string()
    } else {
        stripped.to_string()
    }
}

fn cbor_uint_bytes(v: u64) -> Vec<u8> {
    if v < 24 {
        vec![v as u8]
    } else if v <= u8::MAX as u64 {
        vec![0x18, v as u8]
    } else if v <= u16::MAX as u64 {
        let mut out = vec![0x19];
        out.extend_from_slice(&(v as u16).to_be_bytes());
        out
    } else if v <= u32::MAX as u64 {
        let mut out = vec![0x1a];
        out.extend_from_slice(&(v as u32).to_be_bytes());
        out
    } else {
        let mut out = vec![0x1b];
        out.extend_from_slice(&v.to_be_bytes());
        out
    }
}

fn cbor_int_bytes(v: i64) -> Vec<u8> {
    if v >= 0 {
        cbor_uint_bytes(v as u64)
    } else {
        let arg = (-1i128 - i128::from(v)) as u64;
        let mut out = cbor_uint_bytes(arg);
        out[0] |= 0x20;
        out
    }
}

impl RawLocationAssertion {
    /// Returns sensitive ASCII substrings that must appear zero times in any
    /// redacted output file.
    pub fn forbidden_leaks(&self) -> Vec<String> {
        let mut leaks = vec![
            self.raw_lat_microdeg.to_string(),
            self.raw_lon_microdeg.to_string(),
            self.bx.to_string(),
            self.by.to_string(),
            self.bz.to_string(),
            self.captured_at_utc.to_string(),
            self.salt_hex.to_ascii_lowercase(),
            self.salt_hex.to_ascii_uppercase(),
        ];
        if !self.raw_marker.is_empty() {
            leaks.push(self.raw_marker.clone());
        }
        leaks.dedup();
        leaks
    }

    /// Returns sensitive raw byte patterns (ASCII strings, CBOR big-endian integer
    /// encodings, raw decoded 32-byte salt, and private field markers) that must
    /// appear zero times in any redacted output file.
    pub fn forbidden_leak_bytes(&self) -> Vec<Vec<u8>> {
        let mut leaks: Vec<Vec<u8>> = self
            .forbidden_leaks()
            .into_iter()
            .filter(|s| !s.is_empty())
            .map(|s| s.into_bytes())
            .collect();

        // Private struct field names should never survive soft-redaction.
        for key in ["raw_lat_microdeg", "raw_lon_microdeg", "raw_marker"] {
            leaks.push(key.as_bytes().to_vec());
        }

        // Decoded raw 32-byte salt (in case serialized as binary bytes instead of hex).
        if let Ok(salt_bytes) = hex::decode(self.salt_hex.trim().trim_start_matches("0x")) {
            if salt_bytes.len() >= 16 {
                leaks.push(salt_bytes);
            }
        }

        // CBOR minimal integer encodings (only >= 4 bytes to avoid JPEG entropy false positives).
        for signed_val in [self.raw_lat_microdeg, self.raw_lon_microdeg] {
            let encoded = cbor_int_bytes(signed_val);
            if encoded.len() >= 4 {
                leaks.push(encoded);
            }
        }
        for unsigned_val in [self.bx, self.by, self.bz, self.captured_at_utc] {
            let encoded = cbor_uint_bytes(unsigned_val);
            if encoded.len() >= 4 {
                leaks.push(encoded);
            }
            // Also guard against non-minimal 64-bit CBOR encoding.
            let mut fixed64 = vec![0x1b];
            fixed64.extend_from_slice(&unsigned_val.to_be_bytes());
            leaks.push(fixed64);
        }

        leaks
    }
}

/// Public commitments locked inside the hardware-signed parent capture claim
/// (`org.locus.capture_commitments`).
///
/// Exact capture timestamp (`captured_at_utc`) is intentionally excluded here
/// so soft-redaction removes it completely, leaving only the ZK `[t_min, t_max]`
/// window and validated RFC 3161 TSA timestamp when present.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureCommitments {
    /// Hex SHA-256 hash `H_a` of canonical 64-byte `A_raw`.
    pub location_commitment_sha256: String,
    /// Hex/decimal BN254 Poseidon2 Merkle root `M_orig` of the 4x4 tile grid.
    pub tile_merkle_root: String,
    /// Trusted timestamp status at signing time (never trusted without `sigTst`).
    pub tsa_status: TsaStatus,
    /// Optional RFC 3161 TSA timestamp (UTC seconds).
    pub tsa_timestamp_utc: Option<u64>,
    /// Informational device signing certificate serial number (hex).
    /// Verifiers MUST extract the real serial from the validated COSE `x5chain`.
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
        let needle = normalize_cert_serial_hex(serial_hex);
        if needle.is_empty() {
            return false;
        }
        self.revoked_serials_hex
            .iter()
            .any(|s| normalize_cert_serial_hex(s) == needle)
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

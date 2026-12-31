//! WebAssembly bindings exposing local, zero-telemetry, fail-closed Locus
//! verification to the browser Web Worker (`apps/web-verifier/`).
//!
//! Verification runs in three fail-closed stages:
//! 1. `prepare_verification` (or `prepare_sidecar_verification`): validates the
//!    C2PA v2 `Context` chain, CRL revocation status, soft-redaction
//!    completeness, parent-claim commitment binding, public-input consistency,
//!    BN254 Poseidon2 tile Merkle root `M_edit`, and pinned VK SHA-256 digests.
//! 2. Browser Web Worker: runs single-threaded `@aztec/bb.js` UltraHonk proof
//!    verification inside `try/catch` (fail-closed) using locally bundled CRS
//!    assets and pinned VK bytes.
//! 3. `finalize_verification`: combines Stage 1 and Stage 2 results fail-closed
//!    into the final `VerificationReport`.

use std::io::Cursor;

use ark_bn254::Fr;
use ark_ff::{BigInteger256, PrimeField};
use c2pa::{validation_results::ValidationState, Manifest, Reader};
use locus_core::{
    build_context, CaptureCommitments, CrlSnapshot, GeoRadiusAssertion, LocusError,
    LocusProofSidecar, PixelEditAssertion, PrivacyMode, TsaStatus, Verdict, VerificationReport,
    ASSERTION_CAPTURE_COMMITMENTS, ASSERTION_RAW_LOCATION, ASSERTION_ZK_GEO_RADIUS,
    ASSERTION_ZK_PIXEL_EDIT,
};
use locus_zk::compute_edited_tile_root;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use wasm_bindgen::prelude::*;

/// Pinned SHA-256 digest of the compiled `geo_radius` UltraHonk verification key.
pub const PINNED_GEO_RADIUS_VK_SHA256: &str =
    "0aad1c101f3c31a7f5ad56865b60fdd1fdf8d5d272cf7e698e20b6f9d7d63feb";

/// Pinned SHA-256 digest of the compiled `pixel_edit` UltraHonk verification key.
/// Verified against `fixtures/adversarial/valid_cropped_blurred.jpg`.
pub const PINNED_PIXEL_EDIT_VK_SHA256: &str =
    "9a0a754a69540ec672c75f245295a58eb6d35d9054a4187676b36f1a0ab4fd3f";

/// Serialized UltraHonk verification task handed to `@aztec/bb.js` in the Web Worker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZkVerifyTask {
    pub circuit: String,
    pub proof_hex: String,
    pub public_inputs: Vec<String>,
    pub vk_hex: String,
    pub vk_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeWindow {
    pub t_min: u64,
    pub t_max: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EditSummary {
    pub is_cropped: bool,
    pub blurred_tile_count: usize,
    pub crop_box: [u32; 4],
    pub edit_root: String,
}

/// Intermediate result returned by Stage 1 (`prepare_*`).
/// Always carries `report.verdict == Verdict::Failed` until Stage 3 finalizes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreparedVerification {
    pub report: VerificationReport,
    pub mode: String,
    pub image_sha256: String,
    pub device_captured_at_utc: Option<u64>,
    pub tsa_timestamp_utc: Option<u64>,
    pub geo_time_window: Option<TimeWindow>,
    pub edit_summary: Option<EditSummary>,
    pub geo_vk_pinned_match: Option<bool>,
    pub pixel_edit_vk_pinned_match: Option<bool>,
    pub computed_edit_root: Option<String>,
    pub geo_task: Option<ZkVerifyTask>,
    pub pixel_edit_task: Option<ZkVerifyTask>,
    pub ready_for_zk: bool,
    pub precheck_passed_no_zk: bool,
}

impl Default for PreparedVerification {
    fn default() -> Self {
        Self {
            report: VerificationReport::default(),
            mode: "embedded".to_string(),
            image_sha256: String::new(),
            device_captured_at_utc: None,
            tsa_timestamp_utc: None,
            geo_time_window: None,
            edit_summary: None,
            geo_vk_pinned_match: None,
            pixel_edit_vk_pinned_match: None,
            computed_edit_root: None,
            geo_task: None,
            pixel_edit_task: None,
            ready_for_zk: false,
            precheck_passed_no_zk: false,
        }
    }
}

/// Returns the semantic version of the Locus WASM verifier crate.
#[wasm_bindgen]
pub fn verifier_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

/// Returns the pinned SHA-256 hex digest of the `geo_radius` UltraHonk VK.
#[wasm_bindgen]
pub fn pinned_geo_vk_sha256() -> String {
    PINNED_GEO_RADIUS_VK_SHA256.to_string()
}

/// Returns the pinned SHA-256 hex digest of the `pixel_edit` UltraHonk VK.
#[wasm_bindgen]
pub fn pinned_pixel_edit_vk_sha256() -> String {
    PINNED_PIXEL_EDIT_VK_SHA256.to_string()
}

/// Stage 1 entrypoint for embedded C2PA v2 verification inside the browser Web Worker.
#[wasm_bindgen]
pub fn prepare_verification(
    image_bytes: &[u8],
    trust_anchor_pem: &str,
    crl_json: &str,
) -> String {
    let prepared = prepare_verification_internal(image_bytes, trust_anchor_pem, crl_json);
    serde_json::to_string(&prepared).unwrap_or_else(|e| {
        let mut fallback = PreparedVerification::default();
        fallback
            .report
            .failures
            .push(format!("serialization error: {e}"));
        serde_json::to_string(&fallback).expect("fallback serialization cannot fail")
    })
}

/// Stage 1 entrypoint for detached `.locus.proof` sidecar verification.
#[wasm_bindgen]
pub fn prepare_sidecar_verification(
    image_bytes: &[u8],
    sidecar_json: &str,
    crl_json: &str,
) -> String {
    let prepared = prepare_sidecar_verification_internal(image_bytes, sidecar_json, crl_json);
    serde_json::to_string(&prepared).unwrap_or_else(|e| {
        let mut fallback = PreparedVerification {
            mode: "sidecar".to_string(),
            ..Default::default()
        };
        fallback
            .report
            .failures
            .push(format!("serialization error: {e}"));
        serde_json::to_string(&fallback).expect("fallback serialization cannot fail")
    })
}

/// Stage 3 entrypoint combining Stage 1 prepared state with `@aztec/bb.js` results.
#[wasm_bindgen]
pub fn finalize_verification(
    prepared_json: &str,
    geo_proof_ok: Option<bool>,
    pixel_edit_proof_ok: Option<bool>,
) -> String {
    let report = match serde_json::from_str::<PreparedVerification>(prepared_json) {
        Ok(prepared) => finalize_verification_internal(prepared, geo_proof_ok, pixel_edit_proof_ok),
        Err(e) => {
            let mut r = VerificationReport::default();
            r.failures
                .push(format!("invalid prepared verification state: {e}"));
            r
        }
    };
    serde_json::to_string(&report).expect("VerificationReport serialization cannot fail")
}

/// Normalizes a certificate serial hex string for CRL matching.
pub fn normalize_serial_hex(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .to_ascii_lowercase()
        .trim_start_matches("0x")
        .chars()
        .filter(|c| *c != ':' && *c != ' ' && *c != '-')
        .collect();
    let trimmed = cleaned.trim_start_matches('0');
    if trimmed.is_empty() && !cleaned.is_empty() {
        "0".to_string()
    } else {
        trimmed.to_string()
    }
}

fn is_serial_revoked(crl: &CrlSnapshot, serial: &str) -> bool {
    let needle = normalize_serial_hex(serial);
    if needle.is_empty() {
        return false;
    }
    crl.revoked_serials_hex
        .iter()
        .any(|s| normalize_serial_hex(s) == needle)
}

fn parse_crl(crl_json: &str) -> Result<CrlSnapshot, LocusError> {
    if crl_json.trim().is_empty() {
        return Ok(CrlSnapshot::default());
    }
    serde_json::from_str::<CrlSnapshot>(crl_json)
        .map_err(|e| LocusError::InvalidInput(format!("invalid CRL JSON: {e}")))
}

/// Arbitrary-precision decimal string to lowercase hex conversion.
/// Supports RFC 5280 certificate serials up to and beyond 20 bytes (160 bits).
fn decimal_serial_to_hex(dec: &str) -> Option<String> {
    let trimmed = dec.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut digits: Vec<u8> = trimmed.bytes().map(|b| b - b'0').collect();
    let mut bytes_le: Vec<u8> = Vec::new();
    while !digits.is_empty() {
        let mut rem: u16 = 0;
        let mut next: Vec<u8> = Vec::with_capacity(digits.len());
        for d in digits {
            let cur = rem * 10 + u16::from(d);
            let q = cur / 256;
            rem = cur % 256;
            if !next.is_empty() || q != 0 {
                next.push(q as u8);
            }
        }
        bytes_le.push(rem as u8);
        digits = next;
    }
    if bytes_le.is_empty() {
        return Some("0".to_string());
    }
    bytes_le.reverse();
    let h = hex::encode(bytes_le);
    let stripped = h.trim_start_matches('0');
    if stripped.is_empty() {
        Some("0".to_string())
    } else {
        Some(stripped.to_string())
    }
}

/// Extracts all validated COSE signing certificate serials (normalized hex)
/// across every manifest in the validated manifest store.
fn collect_validated_serials_hex(reader: &Reader) -> Vec<String> {
    let mut serials = Vec::new();
    for manifest in reader.iter_manifests() {
        if let Some(raw_serial) = manifest
            .signature_info()
            .and_then(|s| s.cert_serial_number.as_deref())
        {
            if let Some(hex_serial) = decimal_serial_to_hex(raw_serial) {
                if !serials.contains(&hex_serial) {
                    serials.push(hex_serial);
                }
            }
        }
    }
    serials
}

fn manifest_has_assertion_label(manifest: &Manifest, label: &str) -> bool {
    manifest
        .assertion_references()
        .any(|r| r.url().contains(label))
}

fn collect_redacted_urls(reader: &Reader) -> Vec<String> {
    let mut urls = Vec::new();
    for manifest in reader.iter_manifests() {
        if let Some(reds) = manifest.redactions() {
            urls.extend(reds.iter().cloned());
        }
    }
    urls
}

/// Returns true if any `org.locus.raw_location` assertion in the manifest store
/// is unredacted (either missing from `redactions()` or payload still readable).
fn store_has_unredacted_raw_location(reader: &Reader) -> bool {
    let redacted_urls = collect_redacted_urls(reader);
    for manifest in reader.iter_manifests() {
        for r in manifest.assertion_references() {
            let url = r.url();
            if !url.contains(ASSERTION_RAW_LOCATION) {
                continue;
            }
            if !redacted_urls.iter().any(|u| u == &url) {
                return true;
            }
        }
        // Also fail closed if the raw payload itself is still deserializable as any value.
        if manifest
            .find_assertion::<serde_json::Value>(ASSERTION_RAW_LOCATION)
            .is_ok()
        {
            return true;
        }
    }
    false
}

fn find_commitments_strict(reader: &Reader) -> Result<CaptureCommitments, LocusError> {
    let active = reader
        .active_manifest()
        .ok_or_else(|| LocusError::InvalidManifest("missing active manifest".to_string()))?;

    let total_manifests = reader.iter_manifests().count();
    let has_parent_ingredient = active.ingredients().iter().any(|i| i.relationship() == &c2pa::Relationship::ParentOf);
    let is_derived_or_update = total_manifests > 1 || has_parent_ingredient;

    if is_derived_or_update {
        // Reject parent-claim commitment shadowing on Update/Edit manifests.
        if manifest_has_assertion_label(active, ASSERTION_CAPTURE_COMMITMENTS) {
            return Err(LocusError::InvalidManifest(
                "Update/Edit manifest attempts to shadow org.locus.capture_commitments".to_string(),
            ));
        }

        let mut found: Option<CaptureCommitments> = None;

        // First traverse validated parentOf ingredients.
        for ing in active.ingredients() {
            if ing.relationship() != &c2pa::Relationship::ParentOf {
                continue;
            }
            if let Some(label) = ing.active_manifest() {
                if let Some(parent) = reader.get_manifest(label) {
                    if manifest_has_assertion_label(parent, ASSERTION_CAPTURE_COMMITMENTS) {
                        let c = parent
                            .find_assertion::<CaptureCommitments>(ASSERTION_CAPTURE_COMMITMENTS)
                            .map_err(|e| {
                                LocusError::InvalidManifest(format!(
                                    "malformed parent capture_commitments: {e}"
                                ))
                            })?;
                        if let Some(prev) = &found {
                            if prev != &c {
                                return Err(LocusError::InvalidManifest(
                                    "conflicting org.locus.capture_commitments in parent lineage"
                                        .to_string(),
                                ));
                            }
                        } else {
                            found = Some(c);
                        }
                    }
                }
            }
        }

        if let Some(c) = found {
            return Ok(c);
        }

        // Strict lineage rule: if a parentOf ingredient exists (Edit manifest),
        // NEVER fall back to an unrestricted scan of iter_manifests().
        if has_parent_ingredient {
            return Err(LocusError::InvalidManifest(
                "missing org.locus.capture_commitments in validated parentOf lineage".to_string(),
            ));
        }

        // For C2PA Update Manifests (no parentOf ingredient), look strictly at
        // non-active ancestor manifests in the validated store.
        let active_label = active.label();
        for manifest in reader.iter_manifests() {
            if manifest.label() == active_label {
                continue;
            }
            if manifest_has_assertion_label(manifest, ASSERTION_CAPTURE_COMMITMENTS) {
                let c = manifest
                    .find_assertion::<CaptureCommitments>(ASSERTION_CAPTURE_COMMITMENTS)
                    .map_err(|e| {
                        LocusError::InvalidManifest(format!(
                            "malformed ancestor capture_commitments: {e}"
                        ))
                    })?;
                if let Some(prev) = &found {
                    if prev != &c {
                        return Err(LocusError::InvalidManifest(
                            "conflicting org.locus.capture_commitments in ancestor chain"
                                .to_string(),
                        ));
                    }
                } else {
                    found = Some(c);
                }
            }
        }

        found.ok_or_else(|| {
            LocusError::InvalidManifest(
                "missing org.locus.capture_commitments in validated parent claim".to_string(),
            )
        })
    } else {
        if !manifest_has_assertion_label(active, ASSERTION_CAPTURE_COMMITMENTS) {
            return Err(LocusError::InvalidManifest(
                "missing org.locus.capture_commitments in capture claim".to_string(),
            ));
        }
        active
            .find_assertion::<CaptureCommitments>(ASSERTION_CAPTURE_COMMITMENTS)
            .map_err(|e| {
                LocusError::InvalidManifest(format!("malformed capture_commitments: {e}"))
            })
    }
}

fn parse_u64_hex_field(s: &str) -> Result<u64, LocusError> {
    let trimmed = s.trim().trim_start_matches("0x").trim_start_matches("0X");
    u64::from_str_radix(trimmed, 16)
        .map_err(|e| LocusError::InvalidProof(format!("invalid public input field '{s}': {e}")))
}

fn parse_fr_hex(s: &str) -> Result<Fr, LocusError> {
    let trimmed = s.trim().trim_start_matches("0x").trim_start_matches("0X");
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(LocusError::InvalidProof(format!(
            "invalid hex field element '{s}'"
        )));
    }
    let padded_hex = if trimmed.len() % 2 == 1 {
        format!("0{trimmed}")
    } else {
        trimmed.to_string()
    };
    let bytes = hex::decode(&padded_hex)
        .map_err(|e| LocusError::InvalidProof(format!("invalid hex field '{s}': {e}")))?;
    if bytes.is_empty() || bytes.len() > 32 {
        return Err(LocusError::InvalidProof(format!(
            "field element byte length {} out of range (1..=32)",
            bytes.len()
        )));
    }
    let mut be32 = [0u8; 32];
    be32[32 - bytes.len()..].copy_from_slice(&bytes);
    let bi = BigInteger256::new([
        u64::from_be_bytes(be32[24..32].try_into().expect("8-byte slice")),
        u64::from_be_bytes(be32[16..24].try_into().expect("8-byte slice")),
        u64::from_be_bytes(be32[8..16].try_into().expect("8-byte slice")),
        u64::from_be_bytes(be32[0..8].try_into().expect("8-byte slice")),
    ]);
    // Reject non-canonical field elements >= BN254 Fr scalar field modulus.
    Fr::from_bigint(bi).ok_or_else(|| {
        LocusError::InvalidProof(format!(
            "non-canonical BN254 Fr element (exceeds modulus): '{s}'"
        ))
    })
}

fn validate_vk_pin(vk_hex: &str, pinned_sha256: &str, circuit: &str) -> Result<String, LocusError> {
    let vk_bytes = hex::decode(vk_hex.trim())
        .map_err(|e| LocusError::InvalidProof(format!("{circuit} invalid vk_hex: {e}")))?;
    let digest = hex::encode(Sha256::digest(&vk_bytes));
    if !digest.eq_ignore_ascii_case(pinned_sha256) {
        return Err(LocusError::InvalidProof(format!(
            "{circuit} verification key does not match pinned VK (got {digest})"
        )));
    }
    Ok(digest)
}

fn validate_geo_public_inputs(assertion: &GeoRadiusAssertion) -> Result<(), LocusError> {
    if assertion.public_inputs.len() != 38 {
        return Err(LocusError::InvalidProof(format!(
            "expected 38 geo_radius public inputs, got {}",
            assertion.public_inputs.len()
        )));
    }
    let hash_bytes = hex::decode(assertion.expected_hash_hex.trim())
        .map_err(|e| LocusError::InvalidProof(format!("invalid expected_hash_hex: {e}")))?;
    if hash_bytes.len() != 32 {
        return Err(LocusError::InvalidProof(
            "expected_hash_hex must be 32 bytes".to_string(),
        ));
    }
    for (i, b) in hash_bytes.iter().enumerate() {
        let field_val = parse_u64_hex_field(&assertion.public_inputs[i])?;
        if field_val != u64::from(*b) {
            return Err(LocusError::ProofHashMismatch(format!(
                "geo_radius public input byte {i} does not match expected_hash_hex"
            )));
        }
    }
    if parse_u64_hex_field(&assertion.public_inputs[32])? != assertion.bx0
        || parse_u64_hex_field(&assertion.public_inputs[33])? != assertion.by0
        || parse_u64_hex_field(&assertion.public_inputs[34])? != assertion.bz0
        || parse_u64_hex_field(&assertion.public_inputs[35])? != assertion.radius_m
        || parse_u64_hex_field(&assertion.public_inputs[36])? != assertion.t_min
        || parse_u64_hex_field(&assertion.public_inputs[37])? != assertion.t_max
    {
        return Err(LocusError::InvalidProof(
            "geo_radius public input parameters do not match assertion".to_string(),
        ));
    }
    Ok(())
}

fn validate_pixel_edit_public_inputs(assertion: &PixelEditAssertion) -> Result<(), LocusError> {
    if assertion.public_inputs.len() != 22 {
        return Err(LocusError::InvalidProof(format!(
            "expected 22 pixel_edit public inputs, got {}",
            assertion.public_inputs.len()
        )));
    }
    if parse_fr_hex(&assertion.public_inputs[0])? != parse_fr_hex(&assertion.orig_root)?
        || parse_fr_hex(&assertion.public_inputs[1])? != parse_fr_hex(&assertion.edit_root)?
    {
        return Err(LocusError::ProofHashMismatch(
            "pixel_edit public root inputs do not match assertion".to_string(),
        ));
    }
    for i in 0..4 {
        if parse_u64_hex_field(&assertion.public_inputs[2 + i])? != u64::from(assertion.crop_box[i])
        {
            return Err(LocusError::InvalidProof(
                "pixel_edit crop_box public input mismatch".to_string(),
            ));
        }
    }
    for i in 0..16 {
        let expected = if assertion.blur_mask[i] { 1 } else { 0 };
        if parse_u64_hex_field(&assertion.public_inputs[6 + i])? != expected {
            return Err(LocusError::InvalidProof(
                "pixel_edit blur_mask public input mismatch".to_string(),
            ));
        }
    }
    Ok(())
}

fn detect_image_mime(bytes: &[u8]) -> &'static str {
    if bytes.starts_with(&[0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]) {
        "image/png"
    } else {
        "image/jpeg"
    }
}

fn build_edit_summary(edit: &PixelEditAssertion) -> EditSummary {
    let [x1, y1, x2, y2] = edit.crop_box;
    let is_cropped = x1 != 0 || y1 != 0 || x2 != 4 || y2 != 4;
    let blurred_tile_count = edit.blur_mask.iter().filter(|b| **b).count();
    EditSummary {
        is_cropped,
        blurred_tile_count,
        crop_box: edit.crop_box,
        edit_root: edit.edit_root.clone(),
    }
}

/// Core pure-Rust Stage 1 verifier for embedded C2PA v2 manifests.
pub fn prepare_verification_internal(
    image_bytes: &[u8],
    trust_anchor_pem: &str,
    crl_json: &str,
) -> PreparedVerification {
    let mut prepared = PreparedVerification {
        image_sha256: hex::encode(Sha256::digest(image_bytes)),
        ..Default::default()
    };

    let crl = match parse_crl(crl_json) {
        Ok(c) => c,
        Err(e) => {
            prepared.report.failures.push(e.to_string());
            return prepared;
        }
    };

    let context = match build_context(trust_anchor_pem, None) {
        Ok(c) => c,
        Err(e) => {
            prepared.report.failures.push(e.to_string());
            return prepared;
        }
    };

    let mime = detect_image_mime(image_bytes);
    let mut cursor = Cursor::new(image_bytes);
    let reader = match Reader::from_shared_context(&context).with_stream(mime, &mut cursor) {
        Ok(r) => r,
        Err(e) => {
            prepared
                .report
                .failures
                .push(format!("C2PA manifest read failed: {e}"));
            return prepared;
        }
    };

    if reader.validation_state() != ValidationState::Trusted {
        prepared.report.failures.push(format!(
            "C2PA validation state is {:?}, expected Trusted",
            reader.validation_state()
        ));
        return prepared;
    }
    prepared.report.c2pa_trusted = true;

    let Some(active) = reader.active_manifest() else {
        prepared
            .report
            .failures
            .push("missing active manifest".to_string());
        return prepared;
    };

    let commitments = match find_commitments_strict(&reader) {
        Ok(c) => c,
        Err(e) => {
            prepared.report.failures.push(e.to_string());
            return prepared;
        }
    };

    let validated_serials = collect_validated_serials_hex(&reader);
    if validated_serials.is_empty() {
        prepared.report.failures.push(
            "missing validated COSE signing certificate serial number in manifest chain"
                .to_string(),
        );
        return prepared;
    }
    let active_serial = active
        .signature_info()
        .and_then(|s| s.cert_serial_number.as_deref())
        .and_then(decimal_serial_to_hex)
        .unwrap_or_else(|| validated_serials[0].clone());

    prepared.report.tsa_status = commitments.tsa_status;
    prepared.report.parent_location_hash_hex =
        Some(commitments.location_commitment_sha256.clone());
    prepared.report.parent_tile_merkle_root = Some(commitments.tile_merkle_root.clone());
    prepared.report.cert_serial_hex = Some(active_serial);
    prepared.tsa_timestamp_utc = commitments.tsa_timestamp_utc;
    prepared.device_captured_at_utc = Some(commitments.captured_at_utc);

    // Check EVERY validated signing certificate serial across the chain (active + ancestors),
    // preventing a revoked parent capture key from hiding behind an unrevoked Edit/Update signer.
    if let Some(revoked_serial) = validated_serials
        .iter()
        .find(|s| is_serial_revoked(&crl, s))
    {
        prepared.report.cert_revoked = true;
        prepared
            .report
            .failures
            .push(format!("signing certificate {revoked_serial} is revoked"));
        return prepared;
    }
    if is_serial_revoked(&crl, &commitments.cert_serial_hex) {
        prepared.report.cert_revoked = true;
        prepared.report.failures.push(format!(
            "signing certificate {} is revoked",
            commitments.cert_serial_hex
        ));
        return prepared;
    }

    // Fail-closed assertion presence check by label/URL (not typed .ok()).
    let has_geo_label = manifest_has_assertion_label(active, ASSERTION_ZK_GEO_RADIUS);
    let has_edit_label = manifest_has_assertion_label(active, ASSERTION_ZK_PIXEL_EDIT);
    let has_raw_unredacted = store_has_unredacted_raw_location(&reader);
    let has_parent_of = active
        .ingredients()
        .iter()
        .any(|i| i.relationship() == &c2pa::Relationship::ParentOf);
    // In C2PA v2, both Update and Edit manifests carry a parentOf ingredient.
    // An Edit manifest modifies pixels and therefore binds a new `c2pa.hash.data`
    // assertion (or `c2pa.hash.bmff.*` / `c2pa.edited`), whereas a metadata-only
    // Update manifest does NOT introduce a new data hash assertion.
    let has_new_pixel_hash = manifest_has_assertion_label(active, "c2pa.hash.data")
        || manifest_has_assertion_label(active, "c2pa.hash.bmff");

    // Pixel-modifying Edit manifests MUST carry a valid pixel_edit ZK proof.
    // Note: real RFC 3161 sigTst validation (verify_timestamp_trust=true) will be
    // enforced on rebase onto fix/phase-1-security when regenerated fixtures carry sigTst.
    if has_parent_of && has_new_pixel_hash && !has_edit_label {
        prepared.report.pixel_edit_proof_valid = Some(false);
        prepared.report.failures.push(
            "Edit manifest with parentOf ingredient and new pixel hash is missing required org.locus.zk.pixel_edit proof"
                .to_string(),
        );
        return prepared;
    }

    if has_geo_label {
        let geo = match active.find_assertion::<GeoRadiusAssertion>(ASSERTION_ZK_GEO_RADIUS) {
            Ok(g) => g,
            Err(e) => {
                prepared.report.geo_proof_valid = Some(false);
                prepared.report.failures.push(format!(
                    "malformed {ASSERTION_ZK_GEO_RADIUS} assertion: {e}"
                ));
                return prepared;
            }
        };

        prepared.report.privacy_mode = PrivacyMode::Radius;
        prepared.report.landmark_name = geo.landmark_name.clone();
        prepared.report.radius_m = Some(geo.radius_m);
        prepared.geo_time_window = Some(TimeWindow {
            t_min: geo.t_min,
            t_max: geo.t_max,
        });

        if has_raw_unredacted {
            prepared.report.redaction_verified = false;
            prepared.report.geo_proof_valid = Some(false);
            prepared.report.failures.push(
                "unredacted org.locus.raw_location still present alongside ZK geo proof"
                    .to_string(),
            );
            return prepared;
        }
        prepared.report.redaction_verified = true;

        if !geo
            .expected_hash_hex
            .eq_ignore_ascii_case(&commitments.location_commitment_sha256)
        {
            prepared.report.geo_proof_valid = Some(false);
            prepared.report.failures.push(format!(
                "ZK geo_radius hash mismatch: proof={} parent={}",
                geo.expected_hash_hex, commitments.location_commitment_sha256
            ));
            return prepared;
        }

        if let Err(e) = validate_geo_public_inputs(&geo) {
            prepared.report.geo_proof_valid = Some(false);
            prepared.report.failures.push(e.to_string());
            return prepared;
        }

        match validate_vk_pin(&geo.vk_hex, PINNED_GEO_RADIUS_VK_SHA256, "geo_radius") {
            Ok(vk_sha256) => {
                prepared.geo_vk_pinned_match = Some(true);
                prepared.geo_task = Some(ZkVerifyTask {
                    circuit: "geo_radius".to_string(),
                    proof_hex: geo.proof_hex,
                    public_inputs: geo.public_inputs,
                    vk_hex: geo.vk_hex,
                    vk_sha256,
                });
            }
            Err(e) => {
                prepared.geo_vk_pinned_match = Some(false);
                prepared.report.geo_proof_valid = Some(false);
                prepared.report.failures.push(e.to_string());
                return prepared;
            }
        }
    } else if has_raw_unredacted {
        prepared.report.privacy_mode = PrivacyMode::Exact;
        prepared.report.redaction_verified = true;
    } else {
        prepared.report.privacy_mode = PrivacyMode::Hidden;
        prepared.report.redaction_verified = true;
    }

    if has_edit_label {
        let edit = match active.find_assertion::<PixelEditAssertion>(ASSERTION_ZK_PIXEL_EDIT) {
            Ok(p) => p,
            Err(e) => {
                prepared.report.pixel_edit_proof_valid = Some(false);
                prepared.report.failures.push(format!(
                    "malformed {ASSERTION_ZK_PIXEL_EDIT} assertion: {e}"
                ));
                return prepared;
            }
        };

        prepared.edit_summary = Some(build_edit_summary(&edit));

        let orig_match = match (
            parse_fr_hex(&edit.orig_root),
            parse_fr_hex(&commitments.tile_merkle_root),
        ) {
            (Ok(a), Ok(b)) => a == b,
            _ => false,
        };
        if !orig_match {
            prepared.report.pixel_edit_proof_valid = Some(false);
            prepared.report.failures.push(format!(
                "ZK pixel_edit orig_root mismatch: proof={} parent={}",
                edit.orig_root, commitments.tile_merkle_root
            ));
            return prepared;
        }

        if let Err(e) = validate_pixel_edit_public_inputs(&edit) {
            prepared.report.pixel_edit_proof_valid = Some(false);
            prepared.report.failures.push(e.to_string());
            return prepared;
        }

        match compute_edited_tile_root(image_bytes, &edit.blur_mask, edit.crop_box) {
            Ok(computed) => {
                prepared.computed_edit_root = Some(computed.clone());
                let edit_match = match (parse_fr_hex(&computed), parse_fr_hex(&edit.edit_root)) {
                    (Ok(a), Ok(b)) => a == b,
                    _ => false,
                };
                if !edit_match {
                    prepared.report.pixel_edit_proof_valid = Some(false);
                    prepared.report.failures.push(format!(
                        "output image tile Merkle root mismatch: computed={computed} proof={}",
                        edit.edit_root
                    ));
                    return prepared;
                }
            }
            Err(e) => {
                prepared.report.pixel_edit_proof_valid = Some(false);
                prepared.report.failures.push(e.to_string());
                return prepared;
            }
        }

        match validate_vk_pin(&edit.vk_hex, PINNED_PIXEL_EDIT_VK_SHA256, "pixel_edit") {
            Ok(vk_sha256) => {
                prepared.pixel_edit_vk_pinned_match = Some(true);
                prepared.pixel_edit_task = Some(ZkVerifyTask {
                    circuit: "pixel_edit".to_string(),
                    proof_hex: edit.proof_hex,
                    public_inputs: edit.public_inputs,
                    vk_hex: edit.vk_hex,
                    vk_sha256,
                });
            }
            Err(e) => {
                prepared.pixel_edit_vk_pinned_match = Some(false);
                prepared.report.pixel_edit_proof_valid = Some(false);
                prepared.report.failures.push(e.to_string());
                return prepared;
            }
        }
    }

    if prepared.report.tsa_status == TsaStatus::Failed {
        prepared
            .report
            .failures
            .push("TSA status is Failed".to_string());
        return prepared;
    }

    prepared.ready_for_zk = prepared.geo_task.is_some() || prepared.pixel_edit_task.is_some();
    prepared.precheck_passed_no_zk = !prepared.ready_for_zk;
    prepared
}

/// Core pure-Rust Stage 1 verifier for detached `.locus.proof` sidecar bundles.
pub fn prepare_sidecar_verification_internal(
    image_bytes: &[u8],
    sidecar_json: &str,
    crl_json: &str,
) -> PreparedVerification {
    let img_hash = hex::encode(Sha256::digest(image_bytes));
    let mut prepared = PreparedVerification {
        mode: "sidecar".to_string(),
        image_sha256: img_hash.clone(),
        ..Default::default()
    };

    let crl = match parse_crl(crl_json) {
        Ok(c) => c,
        Err(e) => {
            prepared.report.failures.push(e.to_string());
            return prepared;
        }
    };

    let sidecar: LocusProofSidecar = match serde_json::from_str(sidecar_json) {
        Ok(s) => s,
        Err(e) => {
            prepared
                .report
                .failures
                .push(format!("invalid .locus.proof sidecar JSON: {e}"));
            return prepared;
        }
    };

    if img_hash != sidecar.original_image_sha256.to_ascii_lowercase() {
        prepared
            .report
            .failures
            .push("image SHA-256 does not match detached .locus.proof sidecar".to_string());
        return prepared;
    }

    prepared.report.tsa_status = sidecar.commitments.tsa_status;
    prepared.report.parent_location_hash_hex =
        Some(sidecar.commitments.location_commitment_sha256.clone());
    prepared.report.parent_tile_merkle_root = Some(sidecar.commitments.tile_merkle_root.clone());
    prepared.report.cert_serial_hex = Some(sidecar.commitments.cert_serial_hex.clone());
    prepared.tsa_timestamp_utc = sidecar.commitments.tsa_timestamp_utc;
    prepared.device_captured_at_utc = Some(sidecar.commitments.captured_at_utc);

    if is_serial_revoked(&crl, &sidecar.commitments.cert_serial_hex) {
        prepared.report.cert_revoked = true;
        prepared
            .report
            .failures
            .push("signing certificate in sidecar is revoked".to_string());
        return prepared;
    }

    if let Some(geo) = sidecar.geo_radius_proof {
        prepared.report.privacy_mode = PrivacyMode::Radius;
        prepared.report.landmark_name = geo.landmark_name.clone();
        prepared.report.radius_m = Some(geo.radius_m);
        prepared.report.redaction_verified = true;
        prepared.geo_time_window = Some(TimeWindow {
            t_min: geo.t_min,
            t_max: geo.t_max,
        });

        if !geo
            .expected_hash_hex
            .eq_ignore_ascii_case(&sidecar.commitments.location_commitment_sha256)
        {
            prepared.report.geo_proof_valid = Some(false);
            prepared
                .report
                .failures
                .push("sidecar geo_radius hash mismatch".to_string());
            return prepared;
        }
        if let Err(e) = validate_geo_public_inputs(&geo) {
            prepared.report.geo_proof_valid = Some(false);
            prepared.report.failures.push(e.to_string());
            return prepared;
        }
        match validate_vk_pin(&geo.vk_hex, PINNED_GEO_RADIUS_VK_SHA256, "geo_radius") {
            Ok(vk_sha256) => {
                prepared.geo_vk_pinned_match = Some(true);
                prepared.geo_task = Some(ZkVerifyTask {
                    circuit: "geo_radius".to_string(),
                    proof_hex: geo.proof_hex,
                    public_inputs: geo.public_inputs,
                    vk_hex: geo.vk_hex,
                    vk_sha256,
                });
            }
            Err(e) => {
                prepared.geo_vk_pinned_match = Some(false);
                prepared.report.geo_proof_valid = Some(false);
                prepared.report.failures.push(e.to_string());
                return prepared;
            }
        }
    }

    if let Some(edit) = sidecar.pixel_edit_proof {
        prepared.edit_summary = Some(build_edit_summary(&edit));
        let orig_match = match (
            parse_fr_hex(&edit.orig_root),
            parse_fr_hex(&sidecar.commitments.tile_merkle_root),
        ) {
            (Ok(a), Ok(b)) => a == b,
            _ => false,
        };
        if !orig_match {
            prepared.report.pixel_edit_proof_valid = Some(false);
            prepared
                .report
                .failures
                .push("sidecar pixel_edit orig_root mismatch".to_string());
            return prepared;
        }
        if let Err(e) = validate_pixel_edit_public_inputs(&edit) {
            prepared.report.pixel_edit_proof_valid = Some(false);
            prepared.report.failures.push(e.to_string());
            return prepared;
        }
        match compute_edited_tile_root(image_bytes, &edit.blur_mask, edit.crop_box) {
            Ok(computed) => {
                prepared.computed_edit_root = Some(computed.clone());
                let edit_match = match (parse_fr_hex(&computed), parse_fr_hex(&edit.edit_root)) {
                    (Ok(a), Ok(b)) => a == b,
                    _ => false,
                };
                if !edit_match {
                    prepared.report.pixel_edit_proof_valid = Some(false);
                    prepared.report.failures.push(format!(
                        "sidecar tile Merkle root mismatch: computed={computed} proof={}",
                        edit.edit_root
                    ));
                    return prepared;
                }
            }
            Err(e) => {
                prepared.report.pixel_edit_proof_valid = Some(false);
                prepared.report.failures.push(e.to_string());
                return prepared;
            }
        }
        match validate_vk_pin(&edit.vk_hex, PINNED_PIXEL_EDIT_VK_SHA256, "pixel_edit") {
            Ok(vk_sha256) => {
                prepared.pixel_edit_vk_pinned_match = Some(true);
                prepared.pixel_edit_task = Some(ZkVerifyTask {
                    circuit: "pixel_edit".to_string(),
                    proof_hex: edit.proof_hex,
                    public_inputs: edit.public_inputs,
                    vk_hex: edit.vk_hex,
                    vk_sha256,
                });
            }
            Err(e) => {
                prepared.pixel_edit_vk_pinned_match = Some(false);
                prepared.report.pixel_edit_proof_valid = Some(false);
                prepared.report.failures.push(e.to_string());
                return prepared;
            }
        }
    }

    if prepared.report.tsa_status == TsaStatus::Failed {
        prepared
            .report
            .failures
            .push("TSA status in sidecar is Failed".to_string());
        return prepared;
    }

    prepared.ready_for_zk = prepared.geo_task.is_some() || prepared.pixel_edit_task.is_some();
    prepared.precheck_passed_no_zk = !prepared.ready_for_zk;
    prepared
}

/// Core pure-Rust Stage 3 finalizer enforcing strict fail-closed verdict rules.
pub fn finalize_verification_internal(
    mut prepared: PreparedVerification,
    geo_proof_ok: Option<bool>,
    pixel_edit_proof_ok: Option<bool>,
) -> VerificationReport {
    if !prepared.report.failures.is_empty() {
        prepared.report.verdict = Verdict::Failed;
        return prepared.report;
    }

    if prepared.mode == "embedded" && !prepared.report.c2pa_trusted {
        prepared
            .report
            .failures
            .push("embedded C2PA manifest not trusted".to_string());
        prepared.report.verdict = Verdict::Failed;
        return prepared.report;
    }

    if prepared.geo_task.is_some() {
        if geo_proof_ok == Some(true) {
            prepared.report.geo_proof_valid = Some(true);
        } else {
            prepared.report.geo_proof_valid = Some(false);
            prepared
                .report
                .failures
                .push("geo_radius UltraHonk proof verification failed".to_string());
            prepared.report.verdict = Verdict::Failed;
            return prepared.report;
        }
    }

    if prepared.pixel_edit_task.is_some() {
        if pixel_edit_proof_ok == Some(true) {
            prepared.report.pixel_edit_proof_valid = Some(true);
        } else {
            prepared.report.pixel_edit_proof_valid = Some(false);
            prepared
                .report
                .failures
                .push("pixel_edit UltraHonk proof verification failed".to_string());
            prepared.report.verdict = Verdict::Failed;
            return prepared.report;
        }
    }

    if !prepared.ready_for_zk && !prepared.precheck_passed_no_zk {
        prepared.report.verdict = Verdict::Failed;
        return prepared.report;
    }

    if prepared.mode == "sidecar" {
        prepared.report.verdict = match prepared.report.tsa_status {
            TsaStatus::Failed => {
                prepared
                    .report
                    .failures
                    .push("sidecar TSA status is Failed".to_string());
                Verdict::Failed
            }
            TsaStatus::Verified | TsaStatus::PendingOffline => Verdict::Caution,
        };
        return prepared.report;
    }

    prepared.report.verdict = match prepared.report.tsa_status {
        TsaStatus::Verified => Verdict::Verified,
        TsaStatus::PendingOffline => Verdict::Caution,
        TsaStatus::Failed => {
            prepared
                .report
                .failures
                .push("TSA status is Failed".to_string());
            Verdict::Failed
        }
    };

    prepared.report
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn fixtures_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("fixtures")
            .join("adversarial")
    }

    fn read_fixture(name: &str) -> Vec<u8> {
        std::fs::read(fixtures_dir().join(name)).expect("fixture must exist")
    }

    #[test]
    fn exposes_package_version() {
        assert_eq!(verifier_version(), "0.1.0");
    }

    #[test]
    fn decimal_serial_handles_160_bit_rfc5280_serials() {
        // 2^159 + 0x123456 = 730750818665451459101842416358141509827966271488 + 1193046
        let dec = "730750818665451459101842416358141509827967464534";
        assert_eq!(
            decimal_serial_to_hex(dec).as_deref(),
            Some("8000000000000000000000000000000000123456")
        );
        assert_eq!(decimal_serial_to_hex("270544960").as_deref(), Some("10203040"));
        assert_eq!(decimal_serial_to_hex("0").as_deref(), Some("0"));
        assert_eq!(decimal_serial_to_hex("not-a-number"), None);
    }

    #[test]
    fn parse_fr_hex_rejects_non_canonical_modulus_values() {
        // BN254 Fr scalar field modulus
        let modulus = "0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001";
        let modulus_plus_one =
            "0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000002";
        let max_valid = "0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000000";
        assert!(parse_fr_hex(modulus).is_err());
        assert!(parse_fr_hex(modulus_plus_one).is_err());
        assert!(parse_fr_hex(max_valid).is_ok());
        assert!(parse_fr_hex("0x0").is_ok());
        assert!(parse_fr_hex("0x").is_err());
    }

    #[test]
    fn serial_normalization_handles_prefixes_and_colons() {
        assert_eq!(normalize_serial_hex("0x00:0A:Bc"), "abc");
        assert_eq!(normalize_serial_hex("0000"), "0");
    }

    #[test]
    fn verifies_all_eight_golden_fixtures_stage1_and_stage3() {
        let root_pem = std::fs::read_to_string(fixtures_dir().join("test_root_ca.pem")).unwrap();

        // 1. valid_exact.jpg -> VERIFIED (no ZK needed)
        let exact = read_fixture("valid_exact.jpg");
        let p = prepare_verification_internal(&exact, &root_pem, "");
        assert!(p.report.failures.is_empty(), "{:?}", p.report.failures);
        assert!(p.precheck_passed_no_zk);
        let r = finalize_verification_internal(p, None, None);
        assert_eq!(r.verdict, Verdict::Verified);
        assert_eq!(r.privacy_mode, PrivacyMode::Exact);

        // 2. valid_radius_inside.jpg -> requires geo ZK; fails closed if ZK false/None, verifies if true
        let radius = read_fixture("valid_radius_inside.jpg");
        let p = prepare_verification_internal(&radius, &root_pem, "");
        assert!(p.report.failures.is_empty(), "{:?}", p.report.failures);
        assert!(p.geo_task.is_some());
        assert_eq!(p.geo_vk_pinned_match, Some(true));
        let fail_closed = finalize_verification_internal(p.clone(), None, None);
        assert_eq!(fail_closed.verdict, Verdict::Failed);
        let ok = finalize_verification_internal(p, Some(true), None);
        assert_eq!(ok.verdict, Verdict::Verified);
        assert_eq!(ok.privacy_mode, PrivacyMode::Radius);
        assert!(ok.redaction_verified);

        // 3. valid_cropped_blurred.jpg -> requires geo + pixel_edit ZK, both pinned VKs match
        let cropped = read_fixture("valid_cropped_blurred.jpg");
        let p = prepare_verification_internal(&cropped, &root_pem, "");
        assert!(p.report.failures.is_empty(), "{:?}", p.report.failures);
        assert!(p.geo_task.is_some());
        assert!(p.pixel_edit_task.is_some());
        assert_eq!(p.geo_vk_pinned_match, Some(true));
        assert_eq!(p.pixel_edit_vk_pinned_match, Some(true));
        let fail_edit = finalize_verification_internal(p.clone(), Some(true), Some(false));
        assert_eq!(fail_edit.verdict, Verdict::Failed);
        let ok = finalize_verification_internal(p, Some(true), Some(true));
        assert_eq!(ok.verdict, Verdict::Verified);

        // 4. offline_pending_tsa.jpg -> CAUTION
        let offline = read_fixture("offline_pending_tsa.jpg");
        let p = prepare_verification_internal(&offline, &root_pem, "");
        assert!(p.report.failures.is_empty(), "{:?}", p.report.failures);
        assert!(p.geo_task.is_some());
        let ok = finalize_verification_internal(p, Some(true), None);
        assert_eq!(ok.verdict, Verdict::Caution);
        assert_eq!(ok.tsa_status, TsaStatus::PendingOffline);

        // 5. tampered_1px.jpg -> FAILED in Stage 1 (M_edit mismatch)
        let tampered = read_fixture("tampered_1px.jpg");
        let p = prepare_verification_internal(&tampered, &root_pem, "");
        assert!(!p.report.failures.is_empty());
        assert!(p
            .report
            .failures
            .iter()
            .any(|f| f.contains("tile Merkle root mismatch")));
        let r = finalize_verification_internal(p, Some(true), Some(true));
        assert_eq!(r.verdict, Verdict::Failed);

        // 6. forged_radius_outside.jpg -> caught in Stage 1 (public inputs mismatch h_out) and fails closed even if Stage 2 were forced true
        let forged = read_fixture("forged_radius_outside.jpg");
        let p = prepare_verification_internal(&forged, &root_pem, "");
        assert!(!p.report.failures.is_empty(), "forged fixture must fail Stage 1");
        let r = finalize_verification_internal(p, Some(true), None);
        assert_eq!(r.verdict, Verdict::Failed);

        // 7. unredacted_leak_check.jpg -> FAILED in Stage 1 (unredacted raw_location)
        let leaked = read_fixture("unredacted_leak_check.jpg");
        let p = prepare_verification_internal(&leaked, &root_pem, "");
        assert!(!p.report.redaction_verified);
        assert!(p.report.failures.iter().any(|f| f.contains("unredacted")));
        let r = finalize_verification_internal(p, Some(true), None);
        assert_eq!(r.verdict, Verdict::Failed);

        // 8. replayed_zk_proof.jpg -> FAILED in Stage 1 (H_a mismatch)
        let replayed = read_fixture("replayed_zk_proof.jpg");
        let p = prepare_verification_internal(&replayed, &root_pem, "");
        assert!(p.report.failures.iter().any(|f| f.contains("hash mismatch")));
        let r = finalize_verification_internal(p, Some(true), None);
        assert_eq!(r.verdict, Verdict::Failed);

        // 9. CRL revocation via normalized hex serial rejects valid fixture
        let crl = r#"{"revoked_serials_hex":["0x10:20:30:40"]}"#;
        let revoked = prepare_verification_internal(&radius, &root_pem, crl);
        assert!(revoked.report.cert_revoked);
        assert_eq!(
            finalize_verification_internal(revoked, Some(true), None).verdict,
            Verdict::Failed
        );

        // 10. Detached .locus.proof sidecar verification
        let sidecar_json =
            std::fs::read_to_string(fixtures_dir().join("valid_radius_inside.locus.proof"))
                .unwrap();
        let sp = prepare_sidecar_verification_internal(&radius, &sidecar_json, "");
        assert!(sp.report.failures.is_empty(), "{:?}", sp.report.failures);
        assert!(sp.geo_task.is_some());
        let sr = finalize_verification_internal(sp, Some(true), None);
        assert_eq!(sr.verdict, Verdict::Caution);

        // Sidecar image SHA-256 mismatch fails closed
        let bad_sp = prepare_sidecar_verification_internal(&exact, &sidecar_json, "");
        assert_eq!(
            finalize_verification_internal(bad_sp, Some(true), None).verdict,
            Verdict::Failed
        );

        // Swapped VK fails pinned digest validation fail-closed
        let mut swapped: LocusProofSidecar = serde_json::from_str(&sidecar_json).unwrap();
        if let Some(geo) = swapped.geo_radius_proof.as_mut() {
            geo.vk_hex = "deadbeef".repeat(16);
        }
        let swapped_json = serde_json::to_string(&swapped).unwrap();
        let swapped_prep = prepare_sidecar_verification_internal(&radius, &swapped_json, "");
        assert_eq!(swapped_prep.geo_vk_pinned_match, Some(false));
        assert_eq!(
            finalize_verification_internal(swapped_prep, Some(true), None).verdict,
            Verdict::Failed
        );
    }
}

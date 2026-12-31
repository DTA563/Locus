//! WebAssembly bindings exposing local, zero-telemetry, fail-closed Locus
//! verification to the browser Web Worker (`apps/web-verifier/`).
//!
//! Verification runs in three fail-closed stages, delegating all C2PA v2 trust,
//! RFC 3161 `sigTst` validation, COSE `x5chain` leaf serial CRL checks,
//! `parentOf` lineage enforcement, redaction completeness, canonical BN254 `Fr`
//! comparisons, and pinned VK enforcement directly to `locus-core` and `locus-zk`:
//! 1. `prepare_verification` (or `prepare_sidecar_verification`): runs
//!    `locus_core::verify_asset_with_tsa_anchor` / `verify_with_sidecar` with a
//!    capturing `ZkProofVerifier` that validates public inputs, checks the
//!    pinned VK, recomputes `M_edit`, and queues UltraHonk proof tasks while
//!    keeping `report.verdict == Verdict::Failed`.
//! 2. Browser Web Worker: runs single-threaded `@aztec/bb.js` UltraHonk
//!    verification inside `try/catch` (fail-closed) using locally bundled CRS
//!    assets and the pinned VK bytes.
//! 3. `finalize_verification`: combines Stage 1 and Stage 2 results fail-closed
//!    into the final `VerificationReport`.

use std::cell::RefCell;

use locus_core::{
    bn254_fr_eq, verify_asset_with_tsa_anchor, verify_with_sidecar, CrlSnapshot,
    GeoRadiusAssertion, LocusError, LocusProofSidecar, PixelEditAssertion, TsaStatus, Verdict,
    VerificationReport, ZkProofVerifier,
};
use locus_zk::{
    compute_edited_tile_root, verify_pinned_vk, GEO_RADIUS_VK_SHA256_HEX, PIXEL_EDIT_VK_SHA256_HEX,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use wasm_bindgen::prelude::*;

/// Serialized UltraHonk verification task handed to `@aztec/bb.js` in the Web Worker.
/// Always carries the pinned VK bytes and pinned SHA-256 digest from `locus-zk`.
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

/// Returns the pinned SHA-256 hex digest of the `geo_radius` UltraHonk VK from `locus-zk`.
#[wasm_bindgen]
pub fn pinned_geo_vk_sha256() -> String {
    GEO_RADIUS_VK_SHA256_HEX.to_string()
}

/// Returns the pinned SHA-256 hex digest of the `pixel_edit` UltraHonk VK from `locus-zk`.
#[wasm_bindgen]
pub fn pinned_pixel_edit_vk_sha256() -> String {
    PIXEL_EDIT_VK_SHA256_HEX.to_string()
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

fn parse_crl(crl_json: &str) -> Result<CrlSnapshot, LocusError> {
    if crl_json.trim().is_empty() {
        return Ok(CrlSnapshot::default());
    }
    serde_json::from_str::<CrlSnapshot>(crl_json)
        .map_err(|e| LocusError::InvalidInput(format!("invalid CRL JSON: {e}")))
}

fn parse_u64_hex_field(s: &str) -> Result<u64, LocusError> {
    let trimmed = s
        .trim()
        .strip_prefix("0x")
        .or_else(|| s.trim().strip_prefix("0X"))
        .unwrap_or_else(|| s.trim());
    u64::from_str_radix(trimmed, 16)
        .map_err(|e| LocusError::InvalidProof(format!("invalid public input field '{s}': {e}")))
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
    if !bn254_fr_eq(&assertion.public_inputs[0], &assertion.orig_root)?
        || !bn254_fr_eq(&assertion.public_inputs[1], &assertion.edit_root)?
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

/// Capturing `ZkProofVerifier` used strictly inside Stage 1 (`prepare_*`).
/// Validates public inputs, enforces pinned VKs from `locus-zk`, recomputes
/// `M_edit`, and records proof tasks for Stage 2 (`@aztec/bb.js`).
#[derive(Default)]
struct CaptureZkVerifier {
    geo_task: RefCell<Option<ZkVerifyTask>>,
    pixel_edit_task: RefCell<Option<ZkVerifyTask>>,
    geo_vk_pinned_match: RefCell<Option<bool>>,
    pixel_edit_vk_pinned_match: RefCell<Option<bool>>,
    geo_time_window: RefCell<Option<TimeWindow>>,
    edit_summary: RefCell<Option<EditSummary>>,
    computed_edit_root: RefCell<Option<String>>,
}

impl ZkProofVerifier for CaptureZkVerifier {
    fn verify_geo_radius(&self, assertion: &GeoRadiusAssertion) -> Result<(), LocusError> {
        *self.geo_time_window.borrow_mut() = Some(TimeWindow {
            t_min: assertion.t_min,
            t_max: assertion.t_max,
        });
        validate_geo_public_inputs(assertion)?;
        match verify_pinned_vk("geo_radius", &assertion.vk_hex) {
            Ok(pinned_vk_hex) => {
                *self.geo_vk_pinned_match.borrow_mut() = Some(true);
                *self.geo_task.borrow_mut() = Some(ZkVerifyTask {
                    circuit: "geo_radius".to_string(),
                    proof_hex: assertion.proof_hex.clone(),
                    public_inputs: assertion.public_inputs.clone(),
                    vk_hex: pinned_vk_hex.to_string(),
                    vk_sha256: GEO_RADIUS_VK_SHA256_HEX.to_string(),
                });
                Ok(())
            }
            Err(e) => {
                *self.geo_vk_pinned_match.borrow_mut() = Some(false);
                Err(e)
            }
        }
    }

    fn verify_pixel_edit(&self, assertion: &PixelEditAssertion) -> Result<(), LocusError> {
        *self.edit_summary.borrow_mut() = Some(build_edit_summary(assertion));
        validate_pixel_edit_public_inputs(assertion)?;
        match verify_pinned_vk("pixel_edit", &assertion.vk_hex) {
            Ok(pinned_vk_hex) => {
                *self.pixel_edit_vk_pinned_match.borrow_mut() = Some(true);
                *self.pixel_edit_task.borrow_mut() = Some(ZkVerifyTask {
                    circuit: "pixel_edit".to_string(),
                    proof_hex: assertion.proof_hex.clone(),
                    public_inputs: assertion.public_inputs.clone(),
                    vk_hex: pinned_vk_hex.to_string(),
                    vk_sha256: PIXEL_EDIT_VK_SHA256_HEX.to_string(),
                });
                Ok(())
            }
            Err(e) => {
                *self.pixel_edit_vk_pinned_match.borrow_mut() = Some(false);
                Err(e)
            }
        }
    }

    fn compute_image_tile_root(
        &self,
        image_bytes: &[u8],
        blur_mask: &[bool; 16],
        crop_box: [u32; 4],
    ) -> Result<String, LocusError> {
        let root = compute_edited_tile_root(image_bytes, blur_mask, crop_box)?;
        *self.computed_edit_root.borrow_mut() = Some(root.clone());
        Ok(root)
    }
}

fn finalize_stage1(
    mut prepared: PreparedVerification,
    mut report: VerificationReport,
    capture: CaptureZkVerifier,
) -> PreparedVerification {
    let geo_task = capture.geo_task.into_inner();
    let pixel_edit_task = capture.pixel_edit_task.into_inner();
    let has_tasks = geo_task.is_some() || pixel_edit_task.is_some();

    // Never expose a positive verdict before Stage 2 UltraHonk verification completes.
    let stage1_ok = report.failures.is_empty() && report.verdict != Verdict::Failed;
    if geo_task.is_some() {
        report.geo_proof_valid = None;
    }
    if pixel_edit_task.is_some() {
        report.pixel_edit_proof_valid = None;
    }
    report.verdict = Verdict::Failed;

    prepared.report = report;
    prepared.geo_vk_pinned_match = capture.geo_vk_pinned_match.into_inner();
    prepared.pixel_edit_vk_pinned_match = capture.pixel_edit_vk_pinned_match.into_inner();
    prepared.geo_time_window = capture.geo_time_window.into_inner();
    prepared.edit_summary = capture.edit_summary.into_inner();
    prepared.computed_edit_root = capture.computed_edit_root.into_inner();

    if stage1_ok {
        prepared.geo_task = geo_task;
        prepared.pixel_edit_task = pixel_edit_task;
        prepared.ready_for_zk = has_tasks;
        prepared.precheck_passed_no_zk = !has_tasks;
    } else {
        prepared.geo_task = None;
        prepared.pixel_edit_task = None;
        prepared.ready_for_zk = false;
        prepared.precheck_passed_no_zk = false;
    }

    prepared
}

/// Core pure-Rust Stage 1 verifier for embedded C2PA v2 manifests.
/// Delegates trust, RFC 3161 `sigTst`, `x5chain` leaf serial CRL, lineage,
/// redaction, and canonical `Fr` checks directly to `locus_core`.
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

    let capture = CaptureZkVerifier::default();
    let report =
        verify_asset_with_tsa_anchor(image_bytes, trust_anchor_pem, None, &crl, &capture);

    finalize_stage1(prepared, report, capture)
}

/// Core pure-Rust Stage 1 verifier for detached `.locus.proof` sidecar bundles.
pub fn prepare_sidecar_verification_internal(
    image_bytes: &[u8],
    sidecar_json: &str,
    crl_json: &str,
) -> PreparedVerification {
    let mut prepared = PreparedVerification {
        mode: "sidecar".to_string(),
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

    prepared.tsa_timestamp_utc = sidecar.commitments.tsa_timestamp_utc;
    let capture = CaptureZkVerifier::default();
    let report = verify_with_sidecar(image_bytes, &sidecar, &crl, &capture);

    finalize_stage1(prepared, report, capture)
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
    use locus_core::PrivacyMode;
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
    fn exposes_package_version_and_locus_zk_pinned_vks() {
        assert_eq!(verifier_version(), "0.1.0");
        assert_eq!(pinned_geo_vk_sha256(), GEO_RADIUS_VK_SHA256_HEX);
        assert_eq!(pinned_pixel_edit_vk_sha256(), PIXEL_EDIT_VK_SHA256_HEX);
    }

    #[test]
    fn verifies_all_eight_regenerated_golden_fixtures() {
        let root_pem = std::fs::read_to_string(fixtures_dir().join("test_root_ca.pem")).unwrap();

        // 1. valid_exact.jpg -> VERIFIED (real RFC 3161 sigTst, no ZK needed)
        let exact = read_fixture("valid_exact.jpg");
        let p = prepare_verification_internal(&exact, &root_pem, "");
        assert!(p.report.failures.is_empty(), "{:?}", p.report.failures);
        assert!(p.precheck_passed_no_zk);
        assert_eq!(p.report.verdict, Verdict::Failed); // Must stay Failed until finalize
        let r = finalize_verification_internal(p, None, None);
        assert_eq!(r.verdict, Verdict::Verified);
        assert_eq!(r.privacy_mode, PrivacyMode::Exact);
        assert_eq!(r.tsa_status, TsaStatus::Verified);

        // 2. valid_radius_inside.jpg -> requires geo ZK; fails closed if false/None
        let radius = read_fixture("valid_radius_inside.jpg");
        let p = prepare_verification_internal(&radius, &root_pem, "");
        assert!(p.report.failures.is_empty(), "{:?}", p.report.failures);
        assert!(p.geo_task.is_some());
        assert_eq!(p.geo_vk_pinned_match, Some(true));
        assert_eq!(
            finalize_verification_internal(p.clone(), None, None).verdict,
            Verdict::Failed
        );
        let ok = finalize_verification_internal(p, Some(true), None);
        assert_eq!(ok.verdict, Verdict::Verified);
        assert_eq!(ok.privacy_mode, PrivacyMode::Radius);
        assert!(ok.redaction_verified);

        // 3. valid_cropped_blurred.jpg -> requires geo + pixel_edit ZK
        let cropped = read_fixture("valid_cropped_blurred.jpg");
        let p = prepare_verification_internal(&cropped, &root_pem, "");
        assert!(p.report.failures.is_empty(), "{:?}", p.report.failures);
        assert!(p.geo_task.is_some());
        assert!(p.pixel_edit_task.is_some());
        assert_eq!(p.geo_vk_pinned_match, Some(true));
        assert_eq!(p.pixel_edit_vk_pinned_match, Some(true));
        assert_eq!(
            finalize_verification_internal(p.clone(), Some(true), Some(false)).verdict,
            Verdict::Failed
        );
        let ok = finalize_verification_internal(p, Some(true), Some(true));
        assert_eq!(ok.verdict, Verdict::Verified);

        // 4. offline_pending_tsa.jpg -> CAUTION (no sigTst, PendingOffline)
        let offline = read_fixture("offline_pending_tsa.jpg");
        let p = prepare_verification_internal(&offline, &root_pem, "");
        assert!(p.report.failures.is_empty(), "{:?}", p.report.failures);
        assert!(p.geo_task.is_some());
        let ok = finalize_verification_internal(p, Some(true), None);
        assert_eq!(ok.verdict, Verdict::Caution);
        assert_eq!(ok.tsa_status, TsaStatus::PendingOffline);

        // 5. tampered_1px.jpg -> FAILED (M_edit mismatch)
        let tampered = read_fixture("tampered_1px.jpg");
        let p = prepare_verification_internal(&tampered, &root_pem, "");
        assert!(!p.report.failures.is_empty());
        assert!(p
            .report
            .failures
            .iter()
            .any(|f| f.contains("tile Merkle root mismatch")));
        assert_eq!(
            finalize_verification_internal(p, Some(true), Some(true)).verdict,
            Verdict::Failed
        );

        // 6. forged_radius_outside.jpg -> FAILED
        let forged = read_fixture("forged_radius_outside.jpg");
        let p = prepare_verification_internal(&forged, &root_pem, "");
        assert!(!p.report.failures.is_empty());
        assert_eq!(
            finalize_verification_internal(p, Some(true), None).verdict,
            Verdict::Failed
        );

        // 7. unredacted_leak_check.jpg -> FAILED
        let leaked = read_fixture("unredacted_leak_check.jpg");
        let p = prepare_verification_internal(&leaked, &root_pem, "");
        assert!(!p.report.redaction_verified);
        assert!(p.report.failures.iter().any(|f| f.contains("unredacted")));
        assert_eq!(
            finalize_verification_internal(p, Some(true), None).verdict,
            Verdict::Failed
        );

        // 8. replayed_zk_proof.jpg -> FAILED
        let replayed = read_fixture("replayed_zk_proof.jpg");
        let p = prepare_verification_internal(&replayed, &root_pem, "");
        assert!(p.report.failures.iter().any(|f| f.contains("hash mismatch")));
        assert_eq!(
            finalize_verification_internal(p, Some(true), None).verdict,
            Verdict::Failed
        );

        // 9. CRL revocation via normalized COSE x5chain leaf serial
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
        assert_eq!(
            finalize_verification_internal(sp, Some(true), None).verdict,
            Verdict::Caution
        );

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

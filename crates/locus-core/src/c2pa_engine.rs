//! C2PA v2 `Context`-only signing, soft-redaction, and fail-closed verification.
//!
//! Governance invariant: always instantiate and pass `c2pa::Context` explicitly.
//! Never invoke legacy global configuration helpers.

use std::io::Cursor;
use std::sync::Arc;

use c2pa::{
    assertions::{c2pa_action, Action, C2paReason},
    settings::Settings,
    validation_results::ValidationState,
    Builder, BuilderIntent, CallbackSigner, Context, DigitalSourceType, Manifest, Reader,
};
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::types::{
    CaptureCommitments, CrlSnapshot, GeoRadiusAssertion, LocusError, LocusProofSidecar,
    PixelEditAssertion, PrivacyMode, RawLocationAssertion, TsaStatus, Verdict, VerificationReport,
    ASSERTION_CAPTURE_COMMITMENTS, ASSERTION_RAW_LOCATION, ASSERTION_ZK_GEO_RADIUS,
    ASSERTION_ZK_PIXEL_EDIT,
};
use crate::verifier_trait::ZkProofVerifier;

/// Constructs a thread-safe shared `c2pa::Context` pinned to `trust_anchor_pem`.
pub fn build_context(
    trust_anchor_pem: &str,
    signer: Option<CallbackSigner>,
) -> Result<Arc<Context>, LocusError> {
    let settings_json = json!({
        "version": 1,
        "verify": {
            "verify_after_reading": true,
            "verify_after_sign": true,
            "verify_trust": true,
            "verify_timestamp_trust": false,
            "ocsp_fetch": false,
            "remote_manifest_fetch": false,
            "skip_ingredient_conflict_resolution": false
        },
        "trust": {
            "anchors": [
                {
                    "trust_uri": "https://locus.dev/local-pinned-roots",
                    "trust_kind": "manifest",
                    "trust_anchors": trust_anchor_pem
                }
            ]
        },
        "builder": {
            "claim_generator_info": {
                "name": "Locus",
                "version": env!("CARGO_PKG_VERSION"),
                "operating_system": "auto"
            },
            "thumbnail": {
                "enabled": false
            }
        }
    });

    let settings = Settings::new()
        .with_json(&settings_json.to_string())
        .map_err(|e| LocusError::C2paError(format!("failed to load settings: {e}")))?;

    let mut ctx = Context::new()
        .with_settings(settings)
        .map_err(|e| LocusError::C2paError(format!("failed to build Context: {e}")))?;

    if let Some(s) = signer {
        ctx = ctx.with_signer(s);
    }

    Ok(ctx.into_shared())
}

/// Scans serialized output bytes for any forbidden raw GPS/salt strings.
pub fn assert_no_witness_leak(output_bytes: &[u8], forbidden: &[String]) -> Result<(), LocusError> {
    for needle in forbidden {
        if needle.is_empty() {
            continue;
        }
        let nb = needle.as_bytes();
        if output_bytes.windows(nb.len()).any(|w| w == nb) {
            return Err(LocusError::WitnessLeakDetected(format!(
                "raw witness token leaked into output bytes ({} bytes)",
                nb.len()
            )));
        }
    }
    Ok(())
}

/// Signs an initial capture JPEG with `org.locus.raw_location` and
/// `org.locus.capture_commitments` using C2PA v2 `BuilderIntent::Create`.
pub fn sign_initial_capture(
    context: &Arc<Context>,
    source_jpeg: &[u8],
    raw_location: &RawLocationAssertion,
    commitments: &CaptureCommitments,
) -> Result<Vec<u8>, LocusError> {
    let mut builder = Builder::from_shared_context(context);
    builder.set_intent(BuilderIntent::Create(DigitalSourceType::DigitalCapture));

    builder
        .add_assertion(ASSERTION_RAW_LOCATION, raw_location)
        .map_err(|e| LocusError::C2paError(format!("add raw_location failed: {e}")))?;
    builder
        .add_assertion(ASSERTION_CAPTURE_COMMITMENTS, commitments)
        .map_err(|e| LocusError::C2paError(format!("add capture_commitments failed: {e}")))?;

    let mut src = Cursor::new(source_jpeg);
    let mut dst = Cursor::new(Vec::new());
    builder
        .save_to_stream("image/jpeg", &mut src, &mut dst)
        .map_err(|e| LocusError::C2paError(format!("save initial capture failed: {e}")))?;
    Ok(dst.into_inner())
}

/// Creates a C2PA v2 Update Manifest that hard-redacts `org.locus.raw_location`,
/// attaches `org.locus.zk.geo_radius`, and verifies zero witness bytes survive.
pub fn redact_location_update(
    context: &Arc<Context>,
    signed_parent_jpeg: &[u8],
    raw_location: &RawLocationAssertion,
    geo_proof: &GeoRadiusAssertion,
) -> Result<Vec<u8>, LocusError> {
    let mut read_cursor = Cursor::new(signed_parent_jpeg);
    let reader = Reader::from_shared_context(context)
        .with_stream("image/jpeg", &mut read_cursor)
        .map_err(|e| LocusError::InvalidManifest(format!("parent read failed: {e}")))?;
    let active = reader
        .active_manifest()
        .ok_or_else(|| LocusError::InvalidManifest("missing parent manifest".to_string()))?;

    let raw_uri = active
        .assertion_references()
        .find(|r| r.url().contains(ASSERTION_RAW_LOCATION))
        .map(|r| r.url())
        .ok_or_else(|| {
            LocusError::InvalidManifest(format!(
                "missing {ASSERTION_RAW_LOCATION} assertion reference in parent"
            ))
        })?;

    let mut update_builder = Builder::from_shared_context(context);
    update_builder.set_intent(BuilderIntent::Update);
    update_builder.definition.redactions = Some(vec![raw_uri.clone()]);

    let redacted_action = Action::new(c2pa_action::REDACTED)
        .set_reason(C2paReason::PiiPresent)
        .set_parameter("redacted", &raw_uri)
        .map_err(|e| LocusError::C2paError(format!("set redaction parameter failed: {e}")))?;
    update_builder
        .add_action(redacted_action)
        .map_err(|e| LocusError::C2paError(format!("add redacted action failed: {e}")))?;

    update_builder
        .add_assertion(ASSERTION_ZK_GEO_RADIUS, geo_proof)
        .map_err(|e| LocusError::C2paError(format!("add zk geo assertion failed: {e}")))?;

    let mut src = Cursor::new(signed_parent_jpeg);
    let mut dst = Cursor::new(Vec::new());
    update_builder
        .save_to_stream("image/jpeg", &mut src, &mut dst)
        .map_err(|e| LocusError::C2paError(format!("save update manifest failed: {e}")))?;

    let out_bytes = dst.into_inner();
    assert_no_witness_leak(&out_bytes, &raw_location.forbidden_leaks())?;
    Ok(out_bytes)
}

/// Creates a derived C2PA v2 Edit Manifest linking a cropped/blurred JPEG back
/// to its signed parent via `parentOf`, redacting raw location, and embedding
/// `org.locus.zk.pixel_edit` (plus optional `org.locus.zk.geo_radius`).
pub fn create_edited_manifest(
    context: &Arc<Context>,
    signed_parent_jpeg: &[u8],
    edited_jpeg: &[u8],
    raw_location: &RawLocationAssertion,
    pixel_edit_proof: &PixelEditAssertion,
    geo_proof: Option<&GeoRadiusAssertion>,
) -> Result<Vec<u8>, LocusError> {
    let mut edit_builder = Builder::from_shared_context(context);
    edit_builder.set_intent(BuilderIntent::Edit);

    let mut parent_cursor = Cursor::new(signed_parent_jpeg);
    edit_builder
        .add_ingredient_from_stream(
            json!({
                "title": "original_capture.jpg",
                "relationship": "parentOf",
                "label": "parent_capture"
            })
            .to_string(),
            "image/jpeg",
            &mut parent_cursor,
        )
        .map_err(|e| LocusError::C2paError(format!("add parent ingredient failed: {e}")))?;

    // Redact raw location assertion carried inside the embedded parent manifest.
    let mut read_cursor = Cursor::new(signed_parent_jpeg);
    let reader = Reader::from_shared_context(context)
        .with_stream("image/jpeg", &mut read_cursor)
        .map_err(|e| LocusError::InvalidManifest(format!("parent read failed: {e}")))?;
    if let Some(active) = reader.active_manifest() {
        if let Some(raw_uri) = active
            .assertion_references()
            .find(|r| r.url().contains(ASSERTION_RAW_LOCATION))
            .map(|r| r.url())
        {
            edit_builder.definition.redactions = Some(vec![raw_uri]);
        }
    }

    let edited_action = Action::new(c2pa_action::EDITED)
        .set_parameter("ingredientIds", vec!["parent_capture"])
        .map_err(|e| LocusError::C2paError(format!("set edit parameter failed: {e}")))?;
    edit_builder
        .add_action(edited_action)
        .map_err(|e| LocusError::C2paError(format!("add edited action failed: {e}")))?;

    edit_builder
        .add_assertion(ASSERTION_ZK_PIXEL_EDIT, pixel_edit_proof)
        .map_err(|e| LocusError::C2paError(format!("add zk pixel_edit assertion failed: {e}")))?;

    if let Some(geo) = geo_proof {
        edit_builder
            .add_assertion(ASSERTION_ZK_GEO_RADIUS, geo)
            .map_err(|e| LocusError::C2paError(format!("add zk geo assertion failed: {e}")))?;
    }

    let mut src = Cursor::new(edited_jpeg);
    let mut dst = Cursor::new(Vec::new());
    edit_builder
        .save_to_stream("image/jpeg", &mut src, &mut dst)
        .map_err(|e| LocusError::C2paError(format!("save edited manifest failed: {e}")))?;

    let out_bytes = dst.into_inner();
    assert_no_witness_leak(&out_bytes, &raw_location.forbidden_leaks())?;
    Ok(out_bytes)
}

/// Intentionally attaches `org.locus.zk.geo_radius` WITHOUT redacting
/// `org.locus.raw_location` (for negative adversarial fixture generation only).
#[cfg(any(test, feature = "test-pki"))]
pub fn create_unredacted_leak_fixture(
    context: &Arc<Context>,
    signed_parent_jpeg: &[u8],
    geo_proof: &GeoRadiusAssertion,
) -> Result<Vec<u8>, LocusError> {
    let mut update_builder = Builder::from_shared_context(context);
    update_builder.set_intent(BuilderIntent::Update);
    update_builder
        .add_assertion(ASSERTION_ZK_GEO_RADIUS, geo_proof)
        .map_err(|e| LocusError::C2paError(format!("add leaked zk geo assertion failed: {e}")))?;

    let mut src = Cursor::new(signed_parent_jpeg);
    let mut dst = Cursor::new(Vec::new());
    update_builder
        .save_to_stream("image/jpeg", &mut src, &mut dst)
        .map_err(|e| LocusError::C2paError(format!("save unredacted fixture failed: {e}")))?;
    Ok(dst.into_inner())
}

fn find_commitments_in_chain(reader: &Reader) -> Option<CaptureCommitments> {
    let active = reader.active_manifest()?;
    if let Ok(c) = active.find_assertion::<CaptureCommitments>(ASSERTION_CAPTURE_COMMITMENTS) {
        return Some(c);
    }
    // Traverse parent ingredient manifests from the validated manifest store.
    for ing in active.ingredients() {
        if let Some(label) = ing.active_manifest() {
            if let Some(parent) = reader.get_manifest(label) {
                if let Ok(c) =
                    parent.find_assertion::<CaptureCommitments>(ASSERTION_CAPTURE_COMMITMENTS)
                {
                    return Some(c);
                }
            }
        }
    }
    // Fallback to checking older manifests inside the same validated store
    // (Update Manifests reference prior claims inside the chain).
    for manifest in reader.iter_manifests() {
        if let Ok(c) = manifest.find_assertion::<CaptureCommitments>(ASSERTION_CAPTURE_COMMITMENTS)
        {
            return Some(c);
        }
    }
    None
}

fn manifest_has_raw_location(manifest: &Manifest) -> bool {
    manifest
        .find_assertion::<RawLocationAssertion>(ASSERTION_RAW_LOCATION)
        .is_ok()
}

fn store_has_unredacted_raw_location(reader: &Reader) -> bool {
    for manifest in reader.iter_manifests() {
        if manifest_has_raw_location(manifest) {
            return true;
        }
    }
    false
}

/// Strictly fail-closed verifier checking C2PA v2 trust, CRL status,
/// soft-redaction completeness, parent-claim hash binding, and ZK proofs.
pub fn verify_asset(
    image_bytes: &[u8],
    trust_anchor_pem: &str,
    crl: &CrlSnapshot,
    zk_verifier: &dyn ZkProofVerifier,
) -> VerificationReport {
    let mut report = VerificationReport::default();

    let context = match build_context(trust_anchor_pem, None) {
        Ok(c) => c,
        Err(e) => {
            report.failures.push(e.to_string());
            return report;
        }
    };

    let mut cursor = Cursor::new(image_bytes);
    let reader = match Reader::from_shared_context(&context).with_stream("image/jpeg", &mut cursor)
    {
        Ok(r) => r,
        Err(e) => {
            report
                .failures
                .push(format!("C2PA manifest read failed: {e}"));
            return report;
        }
    };

    if reader.validation_state() != ValidationState::Trusted {
        report.failures.push(format!(
            "C2PA validation state is {:?}, expected Trusted",
            reader.validation_state()
        ));
        return report;
    }
    report.c2pa_trusted = true;

    let Some(active) = reader.active_manifest() else {
        report.failures.push("missing active manifest".to_string());
        return report;
    };

    let Some(commitments) = find_commitments_in_chain(&reader) else {
        report
            .failures
            .push("missing org.locus.capture_commitments in validated parent claim".to_string());
        return report;
    };

    report.tsa_status = commitments.tsa_status;
    report.parent_location_hash_hex = Some(commitments.location_commitment_sha256.clone());
    report.parent_tile_merkle_root = Some(commitments.tile_merkle_root.clone());
    report.cert_serial_hex = Some(commitments.cert_serial_hex.clone());

    if crl.is_revoked(&commitments.cert_serial_hex) {
        report.cert_revoked = true;
        report.failures.push(format!(
            "signing certificate {} is revoked",
            commitments.cert_serial_hex
        ));
        return report;
    }

    let geo_opt = active
        .find_assertion::<GeoRadiusAssertion>(ASSERTION_ZK_GEO_RADIUS)
        .ok();
    let pixel_edit_opt = active
        .find_assertion::<PixelEditAssertion>(ASSERTION_ZK_PIXEL_EDIT)
        .ok();
    let has_raw_anywhere = store_has_unredacted_raw_location(&reader);

    if let Some(geo) = geo_opt {
        report.privacy_mode = PrivacyMode::Radius;
        report.landmark_name = geo.landmark_name.clone();
        report.radius_m = Some(geo.radius_m);

        // Fail closed if raw location still survives alongside a redacted ZK proof.
        if has_raw_anywhere {
            report.redaction_verified = false;
            report.geo_proof_valid = Some(false);
            report.failures.push(
                "unredacted org.locus.raw_location still present alongside ZK geo proof"
                    .to_string(),
            );
            return report;
        }
        report.redaction_verified = true;

        // Bind public expected hash strictly to validated parent claim H_a.
        if geo.expected_hash_hex.to_ascii_lowercase()
            != commitments
                .location_commitment_sha256
                .to_ascii_lowercase()
        {
            report.geo_proof_valid = Some(false);
            report.failures.push(format!(
                "ZK geo_radius hash mismatch: proof={} parent={}",
                geo.expected_hash_hex, commitments.location_commitment_sha256
            ));
            return report;
        }

        match zk_verifier.verify_geo_radius(&geo) {
            Ok(()) => report.geo_proof_valid = Some(true),
            Err(e) => {
                report.geo_proof_valid = Some(false);
                report.failures.push(e.to_string());
                return report;
            }
        }
    } else if has_raw_anywhere {
        report.privacy_mode = PrivacyMode::Exact;
        report.redaction_verified = true;
    } else {
        report.privacy_mode = PrivacyMode::Hidden;
        report.redaction_verified = true;
    }

    if let Some(edit) = pixel_edit_opt {
        if edit.orig_root != commitments.tile_merkle_root {
            report.pixel_edit_proof_valid = Some(false);
            report.failures.push(format!(
                "ZK pixel_edit orig_root mismatch: proof={} parent={}",
                edit.orig_root, commitments.tile_merkle_root
            ));
            return report;
        }

        match zk_verifier.compute_image_tile_root(image_bytes, &edit.blur_mask, edit.crop_box) {
            Ok(computed_edit_root) => {
                if computed_edit_root != edit.edit_root {
                    report.pixel_edit_proof_valid = Some(false);
                    report.failures.push(format!(
                        "output image tile Merkle root mismatch: computed={computed_edit_root} proof={}",
                        edit.edit_root
                    ));
                    return report;
                }
            }
            Err(e) => {
                report.pixel_edit_proof_valid = Some(false);
                report.failures.push(e.to_string());
                return report;
            }
        }

        match zk_verifier.verify_pixel_edit(&edit) {
            Ok(()) => report.pixel_edit_proof_valid = Some(true),
            Err(e) => {
                report.pixel_edit_proof_valid = Some(false);
                report.failures.push(e.to_string());
                return report;
            }
        }
    }

    report.verdict = match report.tsa_status {
        TsaStatus::Verified => Verdict::Verified,
        TsaStatus::PendingOffline => Verdict::Caution,
        TsaStatus::Failed => {
            report.failures.push("TSA status is Failed".to_string());
            Verdict::Failed
        }
    };

    report
}

/// Verifies a stripped image paired with a detached `.locus.proof` sidecar bundle.
pub fn verify_with_sidecar(
    image_bytes: &[u8],
    sidecar: &LocusProofSidecar,
    crl: &CrlSnapshot,
    zk_verifier: &dyn ZkProofVerifier,
) -> VerificationReport {
    let mut report = VerificationReport::default();
    let img_hash = hex::encode(Sha256::digest(image_bytes));
    if img_hash != sidecar.original_image_sha256.to_ascii_lowercase() {
        report.failures.push(
            "image SHA-256 does not match detached .locus.proof sidecar".to_string(),
        );
        return report;
    }
    report.tsa_status = sidecar.commitments.tsa_status;
    report.parent_location_hash_hex =
        Some(sidecar.commitments.location_commitment_sha256.clone());
    report.parent_tile_merkle_root = Some(sidecar.commitments.tile_merkle_root.clone());
    report.cert_serial_hex = Some(sidecar.commitments.cert_serial_hex.clone());

    if crl.is_revoked(&sidecar.commitments.cert_serial_hex) {
        report.cert_revoked = true;
        report
            .failures
            .push("signing certificate in sidecar is revoked".to_string());
        return report;
    }

    if let Some(geo) = &sidecar.geo_radius_proof {
        if geo.expected_hash_hex.to_ascii_lowercase()
            != sidecar
                .commitments
                .location_commitment_sha256
                .to_ascii_lowercase()
        {
            report.geo_proof_valid = Some(false);
            report
                .failures
                .push("sidecar geo_radius hash mismatch".to_string());
            return report;
        }
        if let Err(e) = zk_verifier.verify_geo_radius(geo) {
            report.geo_proof_valid = Some(false);
            report.failures.push(e.to_string());
            return report;
        }
        report.geo_proof_valid = Some(true);
        report.privacy_mode = PrivacyMode::Radius;
        report.landmark_name = geo.landmark_name.clone();
        report.radius_m = Some(geo.radius_m);
        report.redaction_verified = true;
    }

    if let Some(edit) = &sidecar.pixel_edit_proof {
        if edit.orig_root != sidecar.commitments.tile_merkle_root {
            report.pixel_edit_proof_valid = Some(false);
            report
                .failures
                .push("sidecar pixel_edit orig_root mismatch".to_string());
            return report;
        }
        if let Err(e) = zk_verifier.verify_pixel_edit(edit) {
            report.pixel_edit_proof_valid = Some(false);
            report.failures.push(e.to_string());
            return report;
        }
        report.pixel_edit_proof_valid = Some(true);
    }

    // Without embedded C2PA signature, sidecar-only verification caps at Caution
    // unless caller also validates the embedded manifest.
    report.verdict = Verdict::Caution;
    report
}

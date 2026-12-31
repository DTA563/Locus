//! C2PA v2 `Context`-only signing, soft-redaction, and fail-closed verification.
//!
//! Governance invariant: always instantiate and pass `c2pa::Context` explicitly.
//! Never invoke legacy global configuration helpers.

use std::collections::HashSet;
use std::io::Cursor;
use std::sync::Arc;

use c2pa::{
    assertions::{c2pa_action, Action, C2paReason},
    settings::Settings,
    validation_results::ValidationState,
    Builder, BuilderIntent, CallbackSigner, Context, DigitalSourceType, Manifest, Reader,
    Relationship, Signer,
};
use serde::de::DeserializeOwned;
use serde_json::json;
use sha2::{Digest, Sha256};
use x509_parser::pem::Pem;
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::types::{
    bn254_fr_eq, normalize_cert_serial_hex, CaptureCommitments, CrlSnapshot, GeoRadiusAssertion,
    LocusError, LocusProofSidecar, PixelEditAssertion, PrivacyMode, RawLocationAssertion,
    TsaStatus, Verdict, VerificationReport, ASSERTION_CAPTURE_COMMITMENTS, ASSERTION_RAW_LOCATION,
    ASSERTION_ZK_GEO_RADIUS, ASSERTION_ZK_PIXEL_EDIT,
};
use crate::verifier_trait::ZkProofVerifier;

/// Constructs a thread-safe shared `c2pa::Context` pinned to `trust_anchor_pem`
/// and `tsa_trust_anchor_pem` (defaults to `trust_anchor_pem` when `None`),
/// with RFC 3161 timestamp trust verification enabled.
pub fn build_context_with_signer<S: Signer + Send + Sync + 'static>(
    trust_anchor_pem: &str,
    tsa_trust_anchor_pem: Option<&str>,
    signer: Option<S>,
) -> Result<Arc<Context>, LocusError> {
    let tsa_pem = tsa_trust_anchor_pem.unwrap_or(trust_anchor_pem);
    let settings_json = json!({
        "version": 1,
        "verify": {
            "verify_after_reading": true,
            "verify_after_sign": true,
            "verify_trust": true,
            "verify_timestamp_trust": true,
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
                },
                {
                    "trust_uri": "https://locus.dev/local-pinned-tsa-roots",
                    "trust_kind": "tsa",
                    "trust_anchors": tsa_pem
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

/// Constructs a thread-safe shared `c2pa::Context` pinned to `trust_anchor_pem`.
pub fn build_context(
    trust_anchor_pem: &str,
    signer: Option<CallbackSigner>,
) -> Result<Arc<Context>, LocusError> {
    build_context_with_signer(trust_anchor_pem, None, signer)
}

/// Scans serialized output bytes for any forbidden raw GPS/salt byte patterns.
pub fn assert_no_witness_leak_bytes(
    output_bytes: &[u8],
    forbidden: &[Vec<u8>],
) -> Result<(), LocusError> {
    for needle in forbidden {
        if needle.is_empty() {
            continue;
        }
        if output_bytes.windows(needle.len()).any(|w| w == needle.as_slice()) {
            return Err(LocusError::WitnessLeakDetected(format!(
                "raw witness byte pattern leaked into output bytes ({} bytes)",
                needle.len()
            )));
        }
    }
    Ok(())
}

/// Scans serialized output bytes for any forbidden raw GPS/salt ASCII strings.
pub fn assert_no_witness_leak(output_bytes: &[u8], forbidden: &[String]) -> Result<(), LocusError> {
    let raw: Vec<Vec<u8>> = forbidden.iter().map(|s| s.as_bytes().to_vec()).collect();
    assert_no_witness_leak_bytes(output_bytes, &raw)
}

fn assertion_url_matches_label(url: &str, label: &str) -> bool {
    let tail = url.rsplit('/').next().unwrap_or(url);
    tail == label || tail.starts_with(&format!("{label}__"))
}

fn matching_assertion_urls(manifest: &Manifest, label: &str) -> Vec<String> {
    manifest
        .assertion_references()
        .filter(|r| assertion_url_matches_label(&r.url(), label))
        .map(|r| r.url())
        .collect()
}

fn collect_redacted_uris(reader: &Reader) -> HashSet<String> {
    let mut redacted = HashSet::new();
    for manifest in reader.iter_manifests() {
        if let Some(uris) = manifest.redactions() {
            for uri in uris {
                redacted.insert(uri.clone());
            }
        }
    }
    redacted
}

fn manifest_has_unredacted_raw_location(manifest: &Manifest, redacted_uris: &HashSet<String>) -> bool {
    let urls = matching_assertion_urls(manifest, ASSERTION_RAW_LOCATION);
    if urls.is_empty() {
        return false;
    }
    // 1. If any matching org.locus.raw_location reference was NOT declared redacted,
    //    fail closed immediately (catches malformed unredacted assertions too).
    if urls.iter().any(|u| !redacted_uris.contains(u)) {
        return true;
    }
    // 2. Even if declared redacted, fail closed if payload data still deserializes
    //    as generic JSON/CBOR Value (catches fake redaction claims).
    manifest
        .find_assertion::<serde_json::Value>(ASSERTION_RAW_LOCATION)
        .is_ok()
}

fn store_has_unredacted_raw_location(reader: &Reader) -> bool {
    let redacted_uris = collect_redacted_uris(reader);
    reader
        .iter_manifests()
        .any(|m| manifest_has_unredacted_raw_location(m, &redacted_uris))
}

fn load_unique_assertion<T: DeserializeOwned>(
    manifest: &Manifest,
    label: &str,
) -> Result<Option<T>, LocusError> {
    let matches = matching_assertion_urls(manifest, label);
    if matches.is_empty() {
        return Ok(None);
    }
    if matches.len() > 1 {
        return Err(LocusError::InvalidManifest(format!(
            "duplicate {label} assertions found ({})",
            matches.len()
        )));
    }
    let parsed = manifest
        .find_assertion::<T>(label)
        .map_err(|e| LocusError::InvalidManifest(format!("malformed {label} assertion: {e}")))?;
    Ok(Some(parsed))
}

fn assert_redacted_output_clean(
    context: &Arc<Context>,
    out_bytes: &[u8],
    raw_location: &RawLocationAssertion,
) -> Result<(), LocusError> {
    assert_no_witness_leak_bytes(out_bytes, &raw_location.forbidden_leak_bytes())?;

    let mut check_cursor = Cursor::new(out_bytes);
    let check_reader = Reader::from_shared_context(context)
        .with_stream("image/jpeg", &mut check_cursor)
        .map_err(|e| LocusError::InvalidManifest(format!("redacted output re-parse failed: {e}")))?;
    if store_has_unredacted_raw_location(&check_reader) {
        return Err(LocusError::WitnessLeakDetected(format!(
            "{ASSERTION_RAW_LOCATION} assertion still present after redaction"
        )));
    }
    Ok(())
}

fn collect_raw_location_uris_in_chain(reader: &Reader) -> Vec<String> {
    let mut uris = Vec::new();
    let mut seen = HashSet::new();
    for manifest in reader.iter_manifests() {
        for uri in matching_assertion_urls(manifest, ASSERTION_RAW_LOCATION) {
            if seen.insert(uri.clone()) {
                uris.push(uri);
            }
        }
    }
    uris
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

/// Creates a C2PA v2 Update Manifest that hard-redacts ALL `org.locus.raw_location`
/// assertions, attaches `org.locus.zk.geo_radius`, and verifies zero witness bytes
/// and zero `org.locus.raw_location` references survive re-parsing.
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
    let raw_uris = collect_raw_location_uris_in_chain(&reader);
    if raw_uris.is_empty() {
        return Err(LocusError::InvalidManifest(format!(
            "missing {ASSERTION_RAW_LOCATION} assertion reference in parent"
        )));
    }

    let mut update_builder = Builder::from_shared_context(context);
    update_builder.set_intent(BuilderIntent::Update);
    update_builder.definition.redactions = Some(raw_uris.clone());

    for raw_uri in &raw_uris {
        let redacted_action = Action::new(c2pa_action::REDACTED)
            .set_reason(C2paReason::PiiPresent)
            .set_parameter("redacted", raw_uri)
            .map_err(|e| LocusError::C2paError(format!("set redaction parameter failed: {e}")))?;
        update_builder
            .add_action(redacted_action)
            .map_err(|e| LocusError::C2paError(format!("add redacted action failed: {e}")))?;
    }

    update_builder
        .add_assertion(ASSERTION_ZK_GEO_RADIUS, geo_proof)
        .map_err(|e| LocusError::C2paError(format!("add zk geo assertion failed: {e}")))?;

    let mut src = Cursor::new(signed_parent_jpeg);
    let mut dst = Cursor::new(Vec::new());
    update_builder
        .save_to_stream("image/jpeg", &mut src, &mut dst)
        .map_err(|e| LocusError::C2paError(format!("save update manifest failed: {e}")))?;

    let out_bytes = dst.into_inner();
    assert_redacted_output_clean(context, &out_bytes, raw_location)?;
    Ok(out_bytes)
}

/// Creates a derived C2PA v2 Edit Manifest linking a cropped/blurred JPEG back
/// to its signed parent via `parentOf`, redacting ALL raw location references,
/// and embedding `org.locus.zk.pixel_edit` (plus optional `org.locus.zk.geo_radius`).
pub fn create_edited_manifest(
    context: &Arc<Context>,
    signed_parent_jpeg: &[u8],
    edited_jpeg: &[u8],
    raw_location: &RawLocationAssertion,
    pixel_edit_proof: &PixelEditAssertion,
    geo_proof: Option<&GeoRadiusAssertion>,
) -> Result<Vec<u8>, LocusError> {
    let mut read_cursor = Cursor::new(signed_parent_jpeg);
    let reader = Reader::from_shared_context(context)
        .with_stream("image/jpeg", &mut read_cursor)
        .map_err(|e| LocusError::InvalidManifest(format!("parent read failed: {e}")))?;
    let raw_uris = collect_raw_location_uris_in_chain(&reader);
    if raw_uris.is_empty() {
        return Err(LocusError::InvalidManifest(format!(
            "missing {ASSERTION_RAW_LOCATION} assertion reference in parent for edit redaction"
        )));
    }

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

    edit_builder.definition.redactions = Some(raw_uris);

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
    assert_redacted_output_clean(context, &out_bytes, raw_location)?;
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

struct LineageInfo {
    commitments: CaptureCommitments,
    manifest_labels: Vec<String>,
    is_pixel_edit_manifest: bool,
}

fn has_parent_of_ingredients(manifest: &Manifest) -> Vec<String> {
    manifest
        .ingredients()
        .iter()
        .filter(|ing| *ing.relationship() == Relationship::ParentOf)
        .filter_map(|ing| ing.active_manifest().map(str::to_string))
        .collect()
}

fn manifest_has_data_hash_assertion(manifest: &Manifest) -> bool {
    manifest.assertion_references().any(|r| {
        let url = r.url();
        let tail = url.rsplit('/').next().unwrap_or(&url);
        tail.starts_with("c2pa.hash.data") || tail.starts_with("c2pa.hash.bmff")
    })
}

fn manifest_has_pixel_edit_action(manifest: &Manifest) -> bool {
    for label in ["c2pa.actions.v2", "c2pa.actions"] {
        if let Ok(val) = manifest.find_assertion::<serde_json::Value>(label) {
            if let Some(actions) = val.get("actions").and_then(|v| v.as_array()) {
                for action in actions {
                    if let Some(name) = action.get("action").and_then(|v| v.as_str()) {
                        if matches!(
                            name,
                            "c2pa.edited"
                                | "c2pa.cropped"
                                | "c2pa.filtered"
                                | "c2pa.drawing"
                                | "c2pa.color_adjustments"
                                | "c2pa.orientation"
                                | "c2pa.resized"
                                | "c2pa.transcoded"
                        ) {
                            return true;
                        }
                    }
                }
            }
        }
    }
    false
}

fn manifest_is_pixel_edit(manifest: &Manifest) -> bool {
    let parent_refs = manifest
        .ingredients()
        .iter()
        .any(|ing| *ing.relationship() == Relationship::ParentOf);
    if !parent_refs {
        return false;
    }
    // Update Manifests are metadata-only redactions (no c2pa.hash.data and no pixel-edit action).
    manifest_has_data_hash_assertion(manifest) || manifest_has_pixel_edit_action(manifest)
}

fn find_commitments_in_chain(reader: &Reader) -> Result<LineageInfo, LocusError> {
    let active = reader
        .active_manifest()
        .ok_or_else(|| LocusError::InvalidManifest("missing active manifest".to_string()))?;

    let active_label = active.label().map(str::to_string).unwrap_or_default();
    let parent_labels = has_parent_of_ingredients(active);
    let manifest_count = reader.iter_manifests().count();
    let is_child = !parent_labels.is_empty() || manifest_count > 1;
    let is_pixel_edit_manifest = manifest_is_pixel_edit(active);

    if !is_child {
        let comm = load_unique_assertion::<CaptureCommitments>(active, ASSERTION_CAPTURE_COMMITMENTS)?
            .ok_or_else(|| {
                LocusError::InvalidManifest(
                    "missing org.locus.capture_commitments in root capture claim".to_string(),
                )
            })?;
        return Ok(LineageInfo {
            commitments: comm,
            manifest_labels: vec![active_label],
            is_pixel_edit_manifest: false,
        });
    }

    // Active manifest is an Update or Edit manifest: forbid commitment shadowing.
    if !matching_assertion_urls(active, ASSERTION_CAPTURE_COMMITMENTS).is_empty() {
        return Err(LocusError::InvalidManifest(
            "active Update/Edit manifest shadows org.locus.capture_commitments".to_string(),
        ));
    }

    // Strictly traverse validated parentOf lineage to collect ancestor commitments.
    let mut visited = HashSet::new();
    if !active_label.is_empty() {
        visited.insert(active_label.clone());
    }
    let mut manifest_labels = vec![active_label];
    let mut queue = parent_labels;
    let mut found: Vec<(String, CaptureCommitments)> = Vec::new();

    if queue.is_empty() {
        return Err(LocusError::InvalidManifest(
            "Update/Edit manifest is missing validated parentOf ingredient reference".to_string(),
        ));
    }

    while let Some(label) = queue.pop() {
        if !visited.insert(label.clone()) {
            return Err(LocusError::InvalidManifest(format!(
                "cycle detected in parentOf manifest lineage at {label}"
            )));
        }
        let parent = reader.get_manifest(&label).ok_or_else(|| {
            LocusError::InvalidManifest(format!(
                "missing validated parent manifest '{label}' in manifest store"
            ))
        })?;
        manifest_labels.push(label.clone());

        if let Some(c) =
            load_unique_assertion::<CaptureCommitments>(parent, ASSERTION_CAPTURE_COMMITMENTS)?
        {
            found.push((label.clone(), c));
        }
        for next_parent in has_parent_of_ingredients(parent) {
            queue.push(next_parent);
        }
    }

    if found.is_empty() {
        return Err(LocusError::InvalidManifest(
            "missing org.locus.capture_commitments in validated parent lineage".to_string(),
        ));
    }
    if found.len() > 1 {
        return Err(LocusError::InvalidManifest(format!(
            "duplicate or conflicting org.locus.capture_commitments found in parent lineage ({})",
            found.len()
        )));
    }

    Ok(LineageInfo {
        commitments: found.remove(0).1,
        manifest_labels,
        is_pixel_edit_manifest,
    })
}

fn extract_leaf_serial_from_manifest(manifest: &Manifest) -> Result<String, LocusError> {
    let sig_info = manifest.signature_info().ok_or_else(|| {
        LocusError::UntrustedCertificate("missing COSE signature_info on manifest".to_string())
    })?;
    let pem_bytes = sig_info.cert_chain().as_bytes();
    let pem = Pem::iter_from_buffer(pem_bytes)
        .next()
        .ok_or_else(|| {
            LocusError::UntrustedCertificate("empty COSE x5chain certificate chain".to_string())
        })?
        .map_err(|e| {
            LocusError::UntrustedCertificate(format!("invalid PEM in COSE x5chain: {e}"))
        })?;
    let (_, cert) = X509Certificate::from_der(&pem.contents).map_err(|e| {
        LocusError::UntrustedCertificate(format!("invalid X.509 leaf certificate in x5chain: {e}"))
    })?;
    let serial = normalize_cert_serial_hex(&hex::encode(cert.raw_serial()));
    if serial.is_empty() {
        return Err(LocusError::UntrustedCertificate(
            "signing certificate has empty serial number".to_string(),
        ));
    }
    Ok(serial)
}

fn evaluate_tsa_status(
    reader: &Reader,
    active: &Manifest,
    claimed_tsa_status: TsaStatus,
) -> (TsaStatus, Option<String>) {
    let mut ts_failure: Option<String> = None;
    let mut ts_trusted = false;
    let mut ts_validated = false;

    if let Some(vr) = reader.validation_results() {
        let active_vr = vr.active_manifest();
        if let Some(m) = active_vr {
            for f in m.failure() {
                if f.code().starts_with("timeStamp.") {
                    ts_failure = Some(format!(
                        "RFC 3161 timestamp validation failed ({}): {}",
                        f.code(),
                        f.explanation().unwrap_or("untrusted or invalid timestamp")
                    ));
                    break;
                }
            }
            for s in m.success() {
                if s.code() == "timeStamp.trusted" {
                    ts_trusted = true;
                }
                if s.code() == "timeStamp.validated" {
                    ts_validated = true;
                }
            }
        }
    }

    if let Some(msg) = ts_failure {
        return (TsaStatus::Failed, Some(msg));
    }

    let sig_time = active.signature_info().and_then(|s| s.time.clone());
    if sig_time.is_some() && ts_validated && ts_trusted {
        return (TsaStatus::Verified, None);
    }

    if sig_time.is_some() {
        return (
            TsaStatus::Failed,
            Some("RFC 3161 timestamp present but not cryptographically trusted".to_string()),
        );
    }

    // No RFC 3161 timestamp present on the active manifest.
    match claimed_tsa_status {
        TsaStatus::PendingOffline => (TsaStatus::PendingOffline, None),
        TsaStatus::Verified => (
            TsaStatus::Failed,
            Some(
                "forged TSA status: commitments claim Verified without a validated RFC 3161 sigTst token"
                    .to_string(),
            ),
        ),
        TsaStatus::Failed => (
            TsaStatus::Failed,
            Some("TSA status is Failed and no valid RFC 3161 timestamp is present".to_string()),
        ),
    }
}

/// Strictly fail-closed verifier checking C2PA v2 trust, CRL status across the
/// validated signing chain, real RFC 3161 timestamp trust, soft-redaction
/// completeness, parent-claim hash binding, and ZK proofs.
pub fn verify_asset_with_tsa_anchor(
    image_bytes: &[u8],
    trust_anchor_pem: &str,
    tsa_trust_anchor_pem: Option<&str>,
    crl: &CrlSnapshot,
    zk_verifier: &dyn ZkProofVerifier,
) -> VerificationReport {
    let mut report = VerificationReport::default();

    let context = match build_context_with_signer::<CallbackSigner>(
        trust_anchor_pem,
        tsa_trust_anchor_pem,
        None,
    ) {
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

    let lineage = match find_commitments_in_chain(&reader) {
        Ok(l) => l,
        Err(e) => {
            report.failures.push(e.to_string());
            return report;
        }
    };
    let commitments = lineage.commitments;

    report.parent_location_hash_hex = Some(commitments.location_commitment_sha256.clone());
    report.parent_tile_merkle_root = Some(commitments.tile_merkle_root.clone());

    // Extract actual validated leaf certificate serials from COSE x5chain across lineage.
    let mut active_serial: Option<String> = None;
    for (idx, label) in lineage.manifest_labels.iter().enumerate() {
        let Some(manifest) = (if idx == 0 {
            Some(active)
        } else {
            reader.get_manifest(label)
        }) else {
            report
                .failures
                .push(format!("missing manifest '{label}' during CRL check"));
            return report;
        };
        let serial = match extract_leaf_serial_from_manifest(manifest) {
            Ok(s) => s,
            Err(e) => {
                report.failures.push(e.to_string());
                return report;
            }
        };
        if idx == 0 {
            active_serial = Some(serial.clone());
            report.cert_serial_hex = Some(serial.clone());
        }
        if crl.is_revoked(&serial) {
            report.cert_revoked = true;
            report.failures.push(format!(
                "signing certificate {serial} on manifest '{label}' is revoked"
            ));
            return report;
        }
    }
    if active_serial.is_none() {
        report
            .failures
            .push("failed to extract active signing certificate serial".to_string());
        return report;
    }

    // Fail-closed assertion parsing (detect by assertion URL/label, never .ok()).
    let geo_opt = match load_unique_assertion::<GeoRadiusAssertion>(active, ASSERTION_ZK_GEO_RADIUS)
    {
        Ok(g) => g,
        Err(e) => {
            report.geo_proof_valid = Some(false);
            report.failures.push(e.to_string());
            return report;
        }
    };
    let pixel_edit_opt =
        match load_unique_assertion::<PixelEditAssertion>(active, ASSERTION_ZK_PIXEL_EDIT) {
            Ok(p) => p,
            Err(e) => {
                report.pixel_edit_proof_valid = Some(false);
                report.failures.push(e.to_string());
                return report;
            }
        };

    // Require a valid pixel_edit proof on any pixel-modifying parentOf Edit manifest.
    if lineage.is_pixel_edit_manifest && pixel_edit_opt.is_none() {
        report.pixel_edit_proof_valid = Some(false);
        report.failures.push(
            "parentOf Edit manifest is missing required org.locus.zk.pixel_edit proof".to_string(),
        );
        return report;
    }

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
        if !geo
            .expected_hash_hex
            .eq_ignore_ascii_case(&commitments.location_commitment_sha256)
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
        match bn254_fr_eq(&edit.orig_root, &commitments.tile_merkle_root) {
            Ok(true) => {}
            Ok(false) => {
                report.pixel_edit_proof_valid = Some(false);
                report.failures.push(format!(
                    "ZK pixel_edit orig_root mismatch: proof={} parent={}",
                    edit.orig_root, commitments.tile_merkle_root
                ));
                return report;
            }
            Err(e) => {
                report.pixel_edit_proof_valid = Some(false);
                report.failures.push(e.to_string());
                return report;
            }
        }

        match zk_verifier.compute_image_tile_root(image_bytes, &edit.blur_mask, edit.crop_box) {
            Ok(computed_edit_root) => match bn254_fr_eq(&computed_edit_root, &edit.edit_root) {
                Ok(true) => {}
                Ok(false) => {
                    report.pixel_edit_proof_valid = Some(false);
                    report.failures.push(format!(
                        "output image tile Merkle root mismatch: computed={computed_edit_root} proof={}",
                        edit.edit_root
                    ));
                    return report;
                }
                Err(e) => {
                    report.pixel_edit_proof_valid = Some(false);
                    report.failures.push(e.to_string());
                    return report;
                }
            },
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

    let (tsa_status, tsa_err) = evaluate_tsa_status(&reader, active, commitments.tsa_status);
    report.tsa_status = tsa_status;
    if let Some(msg) = tsa_err {
        report.failures.push(msg);
    }

    report.verdict = match report.tsa_status {
        TsaStatus::Verified => Verdict::Verified,
        TsaStatus::PendingOffline => Verdict::Caution,
        TsaStatus::Failed => Verdict::Failed,
    };

    report
}

/// Strictly fail-closed verifier using `trust_anchor_pem` for both manifest and TSA trust.
pub fn verify_asset(
    image_bytes: &[u8],
    trust_anchor_pem: &str,
    crl: &CrlSnapshot,
    zk_verifier: &dyn ZkProofVerifier,
) -> VerificationReport {
    verify_asset_with_tsa_anchor(image_bytes, trust_anchor_pem, None, crl, zk_verifier)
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
    report.cert_serial_hex = Some(normalize_cert_serial_hex(&sidecar.commitments.cert_serial_hex));

    if crl.is_revoked(&sidecar.commitments.cert_serial_hex) {
        report.cert_revoked = true;
        report
            .failures
            .push("signing certificate in sidecar is revoked".to_string());
        return report;
    }

    if let Some(geo) = &sidecar.geo_radius_proof {
        if !geo
            .expected_hash_hex
            .eq_ignore_ascii_case(&sidecar.commitments.location_commitment_sha256)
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
        match bn254_fr_eq(&edit.orig_root, &sidecar.commitments.tile_merkle_root) {
            Ok(true) => {}
            Ok(false) => {
                report.pixel_edit_proof_valid = Some(false);
                report
                    .failures
                    .push("sidecar pixel_edit orig_root mismatch".to_string());
                return report;
            }
            Err(e) => {
                report.pixel_edit_proof_valid = Some(false);
                report.failures.push(e.to_string());
                return report;
            }
        }
        match zk_verifier.compute_image_tile_root(image_bytes, &edit.blur_mask, edit.crop_box) {
            Ok(computed_edit_root) => match bn254_fr_eq(&computed_edit_root, &edit.edit_root) {
                Ok(true) => {}
                Ok(false) => {
                    report.pixel_edit_proof_valid = Some(false);
                    report.failures.push(format!(
                        "sidecar image tile Merkle root mismatch: computed={computed_edit_root} proof={}",
                        edit.edit_root
                    ));
                    return report;
                }
                Err(e) => {
                    report.pixel_edit_proof_valid = Some(false);
                    report.failures.push(e.to_string());
                    return report;
                }
            },
            Err(e) => {
                report.pixel_edit_proof_valid = Some(false);
                report.failures.push(e.to_string());
                return report;
            }
        }
        if let Err(e) = zk_verifier.verify_pixel_edit(edit) {
            report.pixel_edit_proof_valid = Some(false);
            report.failures.push(e.to_string());
            return report;
        }
        report.pixel_edit_proof_valid = Some(true);
    }

    if sidecar.commitments.tsa_status == TsaStatus::Failed {
        report
            .failures
            .push("sidecar TSA status is Failed".to_string());
        report.verdict = Verdict::Failed;
        return report;
    }

    // Without embedded C2PA signature, sidecar-only verification caps at Caution.
    report.verdict = Verdict::Caution;
    report
}

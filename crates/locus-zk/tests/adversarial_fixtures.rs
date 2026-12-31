//! End-to-end verification of all 8 golden adversarial fixtures plus negative
//! security cases against `locus-core` (C2PA v2 `Context`) and `locus-zk` (real UltraHonk proofs).

use std::io::Cursor;
use std::path::PathBuf;

use locus_core::{
    assert_no_witness_leak_bytes, build_context, build_context_with_signer,
    redact_location_update, sign_initial_capture, verify_asset, verify_with_sidecar,
    CaptureCommitments, CrlSnapshot, GeoRadiusAssertion, LocusProofSidecar, RawLocationAssertion,
    TestPki, TsaStatus, Verdict, ZkProofVerifier, ASSERTION_CAPTURE_COMMITMENTS,
    ASSERTION_ZK_GEO_RADIUS,
};
use locus_zk::{pinned_vk_hex, NodeBbVerifier};

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("fixtures")
        .join("adversarial")
}

fn sample_raw_location() -> RawLocationAssertion {
    RawLocationAssertion {
        raw_lat_microdeg: 9_098_123,
        raw_lon_microdeg: 7_402_987,
        bx: 16_353_000,
        by: 10_832_000,
        bz: 11_003_000,
        captured_at_utc: 1_798_671_600,
        salt_hex: "07".repeat(32),
        raw_marker: "LOCUS_SECRET_GPS_PHOTO_A".to_string(),
    }
}

#[test]
fn verifies_all_eight_golden_adversarial_fixtures() {
    let dir = fixtures_dir();
    let root_pem = std::fs::read_to_string(dir.join("test_root_ca.pem")).expect("read root CA");
    let crl = CrlSnapshot::default();
    let verifier = NodeBbVerifier::default();

    let cases = [
        ("valid_exact.jpg", Verdict::Verified),
        ("valid_radius_inside.jpg", Verdict::Verified),
        ("valid_cropped_blurred.jpg", Verdict::Verified),
        ("offline_pending_tsa.jpg", Verdict::Caution),
        ("tampered_1px.jpg", Verdict::Failed),
        ("forged_radius_outside.jpg", Verdict::Failed),
        ("unredacted_leak_check.jpg", Verdict::Failed),
        ("replayed_zk_proof.jpg", Verdict::Failed),
    ];

    for (file, expected) in cases {
        let bytes = std::fs::read(dir.join(file)).unwrap_or_else(|e| panic!("read {file}: {e}"));
        let report = verify_asset(&bytes, &root_pem, &crl, &verifier);
        assert_eq!(
            report.verdict, expected,
            "fixture {file} verdict mismatch: {report:?}"
        );
    }

    // Export leak test: redacted fixtures must contain zero raw GPS, CBOR ints, salt, or captured_at_utc.
    let raw_a = sample_raw_location();
    for file in ["valid_radius_inside.jpg", "valid_cropped_blurred.jpg"] {
        let redacted_bytes = std::fs::read(dir.join(file)).unwrap();
        assert_no_witness_leak_bytes(&redacted_bytes, &raw_a.forbidden_leak_bytes())
            .unwrap_or_else(|e| panic!("{file} leaked raw witness bytes: {e}"));
    }

    // Revoked-cert negative test (normalized CRL serial format).
    let valid_radius = std::fs::read(dir.join("valid_radius_inside.jpg")).unwrap();
    let revoked_crl = CrlSnapshot {
        revoked_serials_hex: vec!["0x10:20:30:40".to_string()],
    };
    let revoked = verify_asset(&valid_radius, &root_pem, &revoked_crl, &verifier);
    assert_eq!(revoked.verdict, Verdict::Failed);
    assert!(revoked.cert_revoked);

    // Detached sidecar verification check + TSA Failed check.
    let sidecar_json =
        std::fs::read_to_string(dir.join("valid_radius_inside.locus.proof")).unwrap();
    let sidecar: LocusProofSidecar = serde_json::from_str(&sidecar_json).unwrap();
    let sidecar_report = verify_with_sidecar(&valid_radius, &sidecar, &crl, &verifier);
    assert_eq!(sidecar_report.verdict, Verdict::Caution);
    assert_eq!(sidecar_report.geo_proof_valid, Some(true));

    let mut failed_tsa_sidecar = sidecar.clone();
    failed_tsa_sidecar.commitments.tsa_status = TsaStatus::Failed;
    let failed_tsa_report =
        verify_with_sidecar(&valid_radius, &failed_tsa_sidecar, &crl, &verifier);
    assert_eq!(failed_tsa_report.verdict, Verdict::Failed);

    // Swapped VK negative test via real NodeBbVerifier.
    let mut swapped_geo = sidecar.geo_radius_proof.clone().unwrap();
    swapped_geo.vk_hex = pinned_vk_hex("pixel_edit").unwrap().to_string();
    assert!(verifier.verify_geo_radius(&swapped_geo).is_err());

    // Malformed ZK assertion, shadowed commitment, and forged TSA negative tests.
    let pki = TestPki::generate(&[0x55, 0x66]).unwrap();
    let tsa_ctx =
        build_context_with_signer(&pki.root_ca_pem, None, Some(pki.build_signer_with_tsa().unwrap()))
            .unwrap();
    let offline_ctx = build_context(&pki.root_ca_pem, Some(pki.build_signer().unwrap())).unwrap();
    let img = locus_zk::encode_jpeg_q100(&locus_zk::generate_deterministic_photo(3)).unwrap();
    let comm = CaptureCommitments {
        location_commitment_sha256: sidecar.commitments.location_commitment_sha256.clone(),
        tile_merkle_root: sidecar.commitments.tile_merkle_root.clone(),
        tsa_status: TsaStatus::Verified,
        tsa_timestamp_utc: Some(1_798_671_612),
        cert_serial_hex: pki.leaf_serial_hex.clone(),
    };
    let initial = sign_initial_capture(&tsa_ctx, &img, &raw_a, &comm).unwrap();

    // Swapped VK embedded inside a signed C2PA Update manifest.
    let swapped_embedded =
        redact_location_update(&tsa_ctx, &initial, &raw_a, &swapped_geo).unwrap();
    let swapped_report = verify_asset(&swapped_embedded, &pki.root_ca_pem, &crl, &verifier);
    assert_eq!(swapped_report.verdict, Verdict::Failed);

    // Malformed ZK assertion.
    let mut mal_builder = c2pa::Builder::from_shared_context(&tsa_ctx);
    mal_builder.set_intent(c2pa::BuilderIntent::Update);
    mal_builder
        .add_assertion(ASSERTION_ZK_GEO_RADIUS, &serde_json::json!({"corrupt": 1}))
        .unwrap();
    let mut src = Cursor::new(&initial);
    let mut dst = Cursor::new(Vec::new());
    mal_builder
        .save_to_stream("image/jpeg", &mut src, &mut dst)
        .unwrap();
    let mal_report = verify_asset(&dst.into_inner(), &pki.root_ca_pem, &crl, &verifier);
    assert_eq!(mal_report.verdict, Verdict::Failed);

    // Shadowed commitment.
    let mut sh_builder = c2pa::Builder::from_shared_context(&tsa_ctx);
    sh_builder.set_intent(c2pa::BuilderIntent::Update);
    sh_builder
        .add_assertion(
            ASSERTION_CAPTURE_COMMITMENTS,
            &CaptureCommitments {
                location_commitment_sha256: "ff".repeat(32),
                ..comm.clone()
            },
        )
        .unwrap();
    let mut src = Cursor::new(&initial);
    let mut dst = Cursor::new(Vec::new());
    sh_builder
        .save_to_stream("image/jpeg", &mut src, &mut dst)
        .unwrap();
    let sh_report = verify_asset(&dst.into_inner(), &pki.root_ca_pem, &crl, &verifier);
    assert_eq!(sh_report.verdict, Verdict::Failed);

    // Forged TSA Verified without sigTst.
    let forged_tsa = sign_initial_capture(&offline_ctx, &img, &raw_a, &comm).unwrap();
    let forged_report = verify_asset(&forged_tsa, &pki.root_ca_pem, &crl, &verifier);
    assert_eq!(forged_report.verdict, Verdict::Failed);
    let _ = GeoRadiusAssertion::clone(&swapped_geo);
}

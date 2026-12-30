//! End-to-end verification of all 8 golden adversarial fixtures against
//! `locus-core` (C2PA v2 `Context`) and `locus-zk` (real UltraHonk proofs).

use std::path::PathBuf;

use locus_core::{
    assert_no_witness_leak, verify_asset, verify_with_sidecar, CrlSnapshot, LocusProofSidecar,
    Verdict,
};
use locus_zk::NodeBbVerifier;

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("fixtures")
        .join("adversarial")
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

    // Export leak test: redacted fixture must contain zero raw GPS/salt tokens.
    let redacted_bytes = std::fs::read(dir.join("valid_radius_inside.jpg")).unwrap();
    let forbidden = vec![
        "9098123".to_string(),
        "7402987".to_string(),
        "07".repeat(32),
        "LOCUS_SECRET_GPS_PHOTO_A".to_string(),
    ];
    assert_no_witness_leak(&redacted_bytes, &forbidden)
        .expect("redacted fixture must have zero leaked raw witness bytes");

    // Detached sidecar verification check.
    let sidecar_json =
        std::fs::read_to_string(dir.join("valid_radius_inside.locus.proof")).unwrap();
    let sidecar: LocusProofSidecar = serde_json::from_str(&sidecar_json).unwrap();
    let sidecar_report = verify_with_sidecar(&redacted_bytes, &sidecar, &crl, &verifier);
    assert_eq!(sidecar_report.verdict, Verdict::Caution);
    assert_eq!(sidecar_report.geo_proof_valid, Some(true));
}

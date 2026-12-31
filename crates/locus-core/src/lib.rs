//! Shared provenance types, fail-closed verdicts, and C2PA v2 `Context` engine for Locus.

pub mod c2pa_engine;
#[cfg(any(test, feature = "test-pki"))]
pub mod pki;
pub mod types;
pub mod verifier_trait;

pub use c2pa_engine::{
    assert_no_witness_leak, assert_no_witness_leak_bytes, build_context,
    build_context_with_signer, create_edited_manifest, redact_location_update,
    sign_initial_capture, verify_asset, verify_asset_with_tsa_anchor, verify_with_sidecar,
};
#[cfg(any(test, feature = "test-pki"))]
pub use pki::{LocalTsaSigner, TestPki};
pub use types::{
    bn254_fr_eq, normalize_cert_serial_hex, parse_bn254_fr_hex, CaptureCommitments, CrlSnapshot,
    GeoRadiusAssertion, LocusError, LocusProofSidecar, PixelEditAssertion, PrivacyMode,
    RawLocationAssertion, TsaStatus, Verdict, VerificationReport, ASSERTION_CAPTURE_COMMITMENTS,
    ASSERTION_RAW_LOCATION, ASSERTION_ZK_GEO_RADIUS, ASSERTION_ZK_PIXEL_EDIT, BN254_FR_MODULUS_BE,
};
pub use verifier_trait::{RejectAllZkVerifier, ZkProofVerifier};

#[cfg(test)]
mod tests {
    use super::*;
    use image::{ImageBuffer, Rgb};
    use std::io::Cursor;

    struct AcceptTestZkVerifier;
    impl ZkProofVerifier for AcceptTestZkVerifier {
        fn verify_geo_radius(&self, _assertion: &GeoRadiusAssertion) -> Result<(), LocusError> {
            Ok(())
        }
        fn verify_pixel_edit(&self, _assertion: &PixelEditAssertion) -> Result<(), LocusError> {
            Ok(())
        }
        fn compute_image_tile_root(
            &self,
            _image_bytes: &[u8],
            _blur_mask: &[bool; 16],
            _crop_box: [u32; 4],
        ) -> Result<String, LocusError> {
            Ok("0xeditroot".to_string())
        }
    }

    fn make_test_jpeg() -> Vec<u8> {
        let img: ImageBuffer<Rgb<u8>, Vec<u8>> = ImageBuffer::from_fn(64, 64, |_, _| Rgb([128, 128, 128]));
        let mut buf = Cursor::new(Vec::new());
        img.write_to(&mut buf, image::ImageFormat::Jpeg).unwrap();
        buf.into_inner()
    }

    fn sample_raw_location() -> RawLocationAssertion {
        RawLocationAssertion {
            raw_lat_microdeg: 9_098_123,
            raw_lon_microdeg: 7_402_987,
            bx: 16_352_999,
            by: 10_831_234,
            bz: 11_001_567,
            captured_at_utc: 1_798_671_600,
            salt_hex: "07".repeat(32),
            raw_marker: "LOCUS_SECRET_RAW_GPS_MARKER".to_string(),
        }
    }

    fn sample_commitments(serial_hex: &str, tsa_status: TsaStatus) -> CaptureCommitments {
        CaptureCommitments {
            location_commitment_sha256: "aa".repeat(32),
            tile_merkle_root: "0x0abc".to_string(),
            tsa_status,
            tsa_timestamp_utc: if tsa_status == TsaStatus::Verified {
                Some(1_798_671_610)
            } else {
                None
            },
            cert_serial_hex: serial_hex.to_string(),
        }
    }

    fn sample_geo_assertion(expected_hash: &str) -> GeoRadiusAssertion {
        GeoRadiusAssertion {
            expected_hash_hex: expected_hash.to_string(),
            bx0: 16_350_000,
            by0: 10_830_000,
            bz0: 11_000_000,
            radius_m: 5_000,
            t_min: 1_798_670_000,
            t_max: 1_798_675_000,
            landmark_name: Some("Gwarinpa, Abuja".to_string()),
            proof_hex: "00".to_string(),
            public_inputs: vec![],
            vk_hex: "00".to_string(),
        }
    }

    #[test]
    fn default_verdict_is_fail_closed() {
        assert_eq!(Verdict::default(), Verdict::Failed);
        assert_eq!(VerificationReport::default().verdict, Verdict::Failed);
    }

    #[test]
    fn default_privacy_mode_is_radius() {
        assert_eq!(PrivacyMode::default(), PrivacyMode::Radius);
    }

    #[test]
    fn initial_capture_and_update_redaction_verify_with_zero_leak() {
        let pki = TestPki::generate(&[0x01, 0x02, 0x03]).unwrap();
        let signer = pki.build_signer_with_tsa().unwrap();
        let ctx = build_context_with_signer(&pki.root_ca_pem, None, Some(signer)).unwrap();
        let jpg = make_test_jpeg();
        let raw = sample_raw_location();
        // Deliberately report a fake serial in commitments to prove CRL uses COSE x5chain.
        let comm = sample_commitments("deadbeef", TsaStatus::Verified);

        let initial = sign_initial_capture(&ctx, &jpg, &raw, &comm).unwrap();
        let exact_report = verify_asset(
            &initial,
            &pki.root_ca_pem,
            &CrlSnapshot::default(),
            &RejectAllZkVerifier,
        );
        assert_eq!(exact_report.verdict, Verdict::Verified, "{exact_report:?}");
        assert_eq!(exact_report.privacy_mode, PrivacyMode::Exact);
        assert_eq!(exact_report.tsa_status, TsaStatus::Verified);
        assert_eq!(
            exact_report.cert_serial_hex.as_deref(),
            Some("10203")
        );

        let geo = sample_geo_assertion(&comm.location_commitment_sha256);
        let redacted = redact_location_update(&ctx, &initial, &raw, &geo).unwrap();
        assert_no_witness_leak_bytes(&redacted, &raw.forbidden_leak_bytes()).unwrap();

        let redacted_report = verify_asset(
            &redacted,
            &pki.root_ca_pem,
            &CrlSnapshot::default(),
            &AcceptTestZkVerifier,
        );
        assert_eq!(
            redacted_report.verdict,
            Verdict::Verified,
            "{redacted_report:?}"
        );
        assert_eq!(redacted_report.privacy_mode, PrivacyMode::Radius);
        assert!(redacted_report.redaction_verified);

        // Fail-closed: rejecting ZK backend must fail verification.
        let fail_closed = verify_asset(
            &redacted,
            &pki.root_ca_pem,
            &CrlSnapshot::default(),
            &RejectAllZkVerifier,
        );
        assert_eq!(fail_closed.verdict, Verdict::Failed);

        // Fail-closed: normalized CRL revocation catches real x5chain serial even with fake commitment serial.
        let crl = CrlSnapshot {
            revoked_serials_hex: vec!["0x00:01:02:03".to_string()],
        };
        let revoked = verify_asset(&redacted, &pki.root_ca_pem, &crl, &AcceptTestZkVerifier);
        assert_eq!(revoked.verdict, Verdict::Failed);
        assert!(revoked.cert_revoked);
    }

    #[test]
    fn replayed_proof_hash_mismatch_and_unredacted_leak_fail_closed() {
        let pki = TestPki::generate(&[0x04, 0x05]).unwrap();
        let signer = pki.build_signer_with_tsa().unwrap();
        let ctx = build_context_with_signer(&pki.root_ca_pem, None, Some(signer)).unwrap();
        let jpg = make_test_jpeg();
        let raw = sample_raw_location();
        let comm = sample_commitments(&pki.leaf_serial_hex, TsaStatus::Verified);

        let initial = sign_initial_capture(&ctx, &jpg, &raw, &comm).unwrap();

        // Replay: ZK proof commits to wrong H_a.
        let wrong_geo = sample_geo_assertion(&"bb".repeat(32));
        let replayed = redact_location_update(&ctx, &initial, &raw, &wrong_geo).unwrap();
        let report = verify_asset(
            &replayed,
            &pki.root_ca_pem,
            &CrlSnapshot::default(),
            &AcceptTestZkVerifier,
        );
        assert_eq!(report.verdict, Verdict::Failed);
        assert!(report
            .failures
            .iter()
            .any(|f| f.contains("hash mismatch")));

        // Unredacted leak: org.locus.raw_location still survives alongside ZK proof.
        let good_geo = sample_geo_assertion(&comm.location_commitment_sha256);
        let leaked = c2pa_engine::create_unredacted_leak_fixture(&ctx, &initial, &good_geo).unwrap();
        let leak_report = verify_asset(
            &leaked,
            &pki.root_ca_pem,
            &CrlSnapshot::default(),
            &AcceptTestZkVerifier,
        );
        assert_eq!(leak_report.verdict, Verdict::Failed);
        assert!(!leak_report.redaction_verified);
    }

    #[test]
    fn forged_tsa_without_sigtst_fails_and_offline_pending_is_caution() {
        let pki = TestPki::generate(&[0x06, 0x07]).unwrap();
        let signer = pki.build_signer().unwrap(); // No TSA!
        let ctx = build_context(&pki.root_ca_pem, Some(signer)).unwrap();
        let jpg = make_test_jpeg();
        let raw = sample_raw_location();

        // Forged Verified without sigTst must fail closed.
        let forged_comm = sample_commitments(&pki.leaf_serial_hex, TsaStatus::Verified);
        let forged = sign_initial_capture(&ctx, &jpg, &raw, &forged_comm).unwrap();
        let forged_report = verify_asset(
            &forged,
            &pki.root_ca_pem,
            &CrlSnapshot::default(),
            &RejectAllZkVerifier,
        );
        assert_eq!(forged_report.verdict, Verdict::Failed, "{forged_report:?}");
        assert_eq!(forged_report.tsa_status, TsaStatus::Failed);

        // Honest PendingOffline without sigTst yields Caution.
        let offline_comm = sample_commitments(&pki.leaf_serial_hex, TsaStatus::PendingOffline);
        let offline = sign_initial_capture(&ctx, &jpg, &raw, &offline_comm).unwrap();
        let offline_report = verify_asset(
            &offline,
            &pki.root_ca_pem,
            &CrlSnapshot::default(),
            &RejectAllZkVerifier,
        );
        assert_eq!(offline_report.verdict, Verdict::Caution, "{offline_report:?}");
        assert_eq!(offline_report.tsa_status, TsaStatus::PendingOffline);
    }

    #[test]
    fn canonical_fr_and_cbor_leak_scanner() {
        assert!(bn254_fr_eq("0x00ab", "0xAB").unwrap());
        assert!(bn254_fr_eq("0x0", "0x0000").unwrap());
        assert!(!bn254_fr_eq("0x01", "0x02").unwrap());
        assert!(parse_bn254_fr_hex(
            "0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001"
        )
        .is_err());

        let raw = sample_raw_location();
        let leaks = raw.forbidden_leak_bytes();
        // Raw 32-byte decoded salt is detected.
        let salt_bytes = hex::decode(&raw.salt_hex).unwrap();
        assert!(assert_no_witness_leak_bytes(&salt_bytes, &leaks).is_err());
        // CBOR uint32 encoding of captured_at_utc is detected.
        let mut cbor_ts = vec![0x1a];
        cbor_ts.extend_from_slice(&(raw.captured_at_utc as u32).to_be_bytes());
        assert!(assert_no_witness_leak_bytes(&cbor_ts, &leaks).is_err());
    }

    #[test]
    fn shadowed_commitment_malformed_zk_and_missing_pixel_edit_fail_closed() {
        let pki = TestPki::generate(&[0x08, 0x09]).unwrap();
        let signer = pki.build_signer_with_tsa().unwrap();
        let ctx = build_context_with_signer(&pki.root_ca_pem, None, Some(signer)).unwrap();
        let jpg = make_test_jpeg();
        let raw = sample_raw_location();
        let comm = sample_commitments(&pki.leaf_serial_hex, TsaStatus::Verified);
        let initial = sign_initial_capture(&ctx, &jpg, &raw, &comm).unwrap();

        // 1. Update manifest attempting to shadow org.locus.capture_commitments.
        let mut shadow_builder = c2pa::Builder::from_shared_context(&ctx);
        shadow_builder.set_intent(c2pa::BuilderIntent::Update);
        let evil_comm = CaptureCommitments {
            location_commitment_sha256: "cc".repeat(32),
            ..comm.clone()
        };
        shadow_builder
            .add_assertion(ASSERTION_CAPTURE_COMMITMENTS, &evil_comm)
            .unwrap();
        let mut src = Cursor::new(&initial);
        let mut dst = Cursor::new(Vec::new());
        shadow_builder
            .save_to_stream("image/jpeg", &mut src, &mut dst)
            .unwrap();
        let shadow_report = verify_asset(
            &dst.into_inner(),
            &pki.root_ca_pem,
            &CrlSnapshot::default(),
            &AcceptTestZkVerifier,
        );
        assert_eq!(shadow_report.verdict, Verdict::Failed, "{shadow_report:?}");
        assert!(shadow_report
            .failures
            .iter()
            .any(|f| f.contains("shadows")));

        // 2. Malformed org.locus.zk.geo_radius assertion must fail closed.
        let mut bad_zk_builder = c2pa::Builder::from_shared_context(&ctx);
        bad_zk_builder.set_intent(c2pa::BuilderIntent::Update);
        bad_zk_builder
            .add_assertion(ASSERTION_ZK_GEO_RADIUS, &serde_json::json!({"bad": true}))
            .unwrap();
        let mut src = Cursor::new(&initial);
        let mut dst = Cursor::new(Vec::new());
        bad_zk_builder
            .save_to_stream("image/jpeg", &mut src, &mut dst)
            .unwrap();
        let bad_zk_report = verify_asset(
            &dst.into_inner(),
            &pki.root_ca_pem,
            &CrlSnapshot::default(),
            &AcceptTestZkVerifier,
        );
        assert_eq!(bad_zk_report.verdict, Verdict::Failed, "{bad_zk_report:?}");
        assert_eq!(bad_zk_report.geo_proof_valid, Some(false));

        // 3. parentOf Edit manifest missing pixel_edit proof must fail closed.
        let mut edit_builder = c2pa::Builder::from_shared_context(&ctx);
        edit_builder.set_intent(c2pa::BuilderIntent::Edit);
        let mut parent_cursor = Cursor::new(&initial);
        edit_builder
            .add_ingredient_from_stream(
                serde_json::json!({
                    "title": "parent.jpg",
                    "relationship": "parentOf",
                    "label": "parent"
                })
                .to_string(),
                "image/jpeg",
                &mut parent_cursor,
            )
            .unwrap();
        let mut src = Cursor::new(&jpg);
        let mut dst = Cursor::new(Vec::new());
        edit_builder
            .save_to_stream("image/jpeg", &mut src, &mut dst)
            .unwrap();
        let no_edit_report = verify_asset(
            &dst.into_inner(),
            &pki.root_ca_pem,
            &CrlSnapshot::default(),
            &AcceptTestZkVerifier,
        );
        assert_eq!(no_edit_report.verdict, Verdict::Failed, "{no_edit_report:?}");
        assert!(no_edit_report
            .failures
            .iter()
            .any(|f| f.contains("pixel_edit")));
    }
}

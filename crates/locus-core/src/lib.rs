//! Shared provenance types, fail-closed verdicts, and C2PA v2 `Context` engine for Locus.

pub mod c2pa_engine;
#[cfg(any(test, feature = "test-pki"))]
pub mod pki;
pub mod types;
pub mod verifier_trait;

pub use c2pa_engine::{
    assert_no_witness_leak, build_context, create_edited_manifest, redact_location_update,
    sign_initial_capture, verify_asset, verify_with_sidecar,
};
#[cfg(any(test, feature = "test-pki"))]
pub use pki::TestPki;
pub use types::{
    CaptureCommitments, CrlSnapshot, GeoRadiusAssertion, LocusError, LocusProofSidecar,
    PixelEditAssertion, PrivacyMode, RawLocationAssertion, TsaStatus, Verdict, VerificationReport,
    ASSERTION_CAPTURE_COMMITMENTS, ASSERTION_RAW_LOCATION, ASSERTION_ZK_GEO_RADIUS,
    ASSERTION_ZK_PIXEL_EDIT,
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
            bx: 16_354_999,
            by: 10_830_000,
            bz: 11_000_000,
            captured_at_utc: 1_798_671_600,
            salt_hex: "07".repeat(32),
            raw_marker: "LOCUS_SECRET_RAW_GPS_MARKER".to_string(),
        }
    }

    fn sample_commitments(serial_hex: &str, tsa_status: TsaStatus) -> CaptureCommitments {
        CaptureCommitments {
            location_commitment_sha256: "aa".repeat(32),
            tile_merkle_root: "0xorigroot".to_string(),
            tsa_status,
            tsa_timestamp_utc: if tsa_status == TsaStatus::Verified {
                Some(1_798_671_610)
            } else {
                None
            },
            captured_at_utc: 1_798_671_600,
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
        let signer = pki.build_signer().unwrap();
        let ctx = build_context(&pki.root_ca_pem, Some(signer)).unwrap();
        let jpg = make_test_jpeg();
        let raw = sample_raw_location();
        let comm = sample_commitments(&pki.leaf_serial_hex, TsaStatus::Verified);

        let initial = sign_initial_capture(&ctx, &jpg, &raw, &comm).unwrap();
        let exact_report = verify_asset(
            &initial,
            &pki.root_ca_pem,
            &CrlSnapshot::default(),
            &RejectAllZkVerifier,
        );
        assert_eq!(exact_report.verdict, Verdict::Verified, "{exact_report:?}");
        assert_eq!(exact_report.privacy_mode, PrivacyMode::Exact);

        let geo = sample_geo_assertion(&comm.location_commitment_sha256);
        let redacted = redact_location_update(&ctx, &initial, &raw, &geo).unwrap();
        assert_no_witness_leak(&redacted, &raw.forbidden_leaks()).unwrap();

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

        // Fail-closed: CRL revocation must fail verification.
        let crl = CrlSnapshot {
            revoked_serials_hex: vec![pki.leaf_serial_hex.clone()],
        };
        let revoked = verify_asset(&redacted, &pki.root_ca_pem, &crl, &AcceptTestZkVerifier);
        assert_eq!(revoked.verdict, Verdict::Failed);
        assert!(revoked.cert_revoked);
    }

    #[test]
    fn replayed_proof_hash_mismatch_and_unredacted_leak_fail_closed() {
        let pki = TestPki::generate(&[0x04, 0x05]).unwrap();
        let signer = pki.build_signer().unwrap();
        let ctx = build_context(&pki.root_ca_pem, Some(signer)).unwrap();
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
}

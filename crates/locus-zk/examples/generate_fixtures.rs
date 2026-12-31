//! Generates all 8 golden adversarial fixtures (plus `test_root_ca.pem` and
//! `valid_radius_inside.locus.proof`) into `fixtures/adversarial/`.
//!
//! Run with:
//! `cargo run --example generate_fixtures -p locus-zk`

use std::path::PathBuf;

use locus_core::{
    build_context, build_context_with_signer, c2pa_engine::create_unredacted_leak_fixture,
    create_edited_manifest, redact_location_update, sign_initial_capture, CaptureCommitments,
    GeoRadiusAssertion, LocusProofSidecar, PixelEditAssertion, RawLocationAssertion, TestPki,
    TsaStatus,
};
use locus_zk::{
    apply_crop_and_blur, commit_original_image, decode_rgb, encode_jpeg_q100, fr_to_hex,
    generate_deterministic_photo, prove_circuit, EcefPoint, LocationWitness, NUM_TILES,
};
use sha2::{Digest, Sha256};

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("fixtures")
        .join("adversarial")
}

fn make_raw_location(point: EcefPoint, t: u64, salt: [u8; 32], marker: &str) -> RawLocationAssertion {
    let b = point.to_biased().expect("valid ECEF bounds");
    RawLocationAssertion {
        raw_lat_microdeg: 9_098_123,
        raw_lon_microdeg: 7_402_987,
        bx: b.bx,
        by: b.by,
        bz: b.bz,
        captured_at_utc: t,
        salt_hex: hex::encode(salt),
        raw_marker: marker.to_string(),
    }
}

fn main() {
    let out_dir = fixtures_dir();
    std::fs::create_dir_all(&out_dir).expect("create fixtures/adversarial");

    let pki = TestPki::generate(&[0x10, 0x20, 0x30, 0x40]).expect("generate test PKI");
    let tsa_signer = pki.build_signer_with_tsa().expect("build TSA signer");
    let ctx = build_context_with_signer(&pki.root_ca_pem, None, Some(tsa_signer))
        .expect("build c2pa Context with TSA");
    let offline_signer = pki.build_signer().expect("build offline signer");
    let offline_ctx =
        build_context(&pki.root_ca_pem, Some(offline_signer)).expect("build offline c2pa Context");

    std::fs::write(out_dir.join("test_root_ca.pem"), &pki.root_ca_pem)
        .expect("write test_root_ca.pem");

    let landmark = EcefPoint {
        x: 6_350_000,
        y: 830_000,
        z: 1_000_000,
    };
    let inside_point = EcefPoint {
        x: 6_353_000,
        y: 832_000,
        z: 1_003_000,
    };
    let outside_point = EcefPoint {
        x: 6_355_001,
        y: 831_111,
        z: 1_002_222,
    };
    let t_cap = 1_798_671_600u64;
    let t_min = 1_798_670_000u64;
    let t_max = 1_798_675_000u64;
    let radius_m = 5_000u64;

    // Deterministic Photo A (round-trips through quality-100 JPEG with 0 pixel drift).
    let photo_a_img = generate_deterministic_photo(1);
    let photo_a_jpg = encode_jpeg_q100(&photo_a_img).expect("encode photo A");
    let photo_a_decoded = decode_rgb(&photo_a_jpg).expect("decode photo A");
    let grid_a = commit_original_image(&photo_a_decoded).expect("commit photo A tiles");

    let salt_a = [7u8; 32];
    let witness_a = LocationWitness {
        point: inside_point,
        captured_at_utc: t_cap,
        salt: salt_a,
    };
    let h_a = witness_a.commitment_sha256_hex().expect("hash A_raw A");
    let raw_a = make_raw_location(inside_point, t_cap, salt_a, "LOCUS_SECRET_GPS_PHOTO_A");
    let comm_a = CaptureCommitments {
        location_commitment_sha256: h_a.clone(),
        tile_merkle_root: fr_to_hex(grid_a.root),
        tsa_status: TsaStatus::Verified,
        tsa_timestamp_utc: Some(t_cap + 12),
        cert_serial_hex: pki.leaf_serial_hex.clone(),
    };

    // 1. valid_exact.jpg
    let valid_exact = sign_initial_capture(&ctx, &photo_a_jpg, &raw_a, &comm_a)
        .expect("sign valid_exact.jpg");
    std::fs::write(out_dir.join("valid_exact.jpg"), &valid_exact).unwrap();
    println!("wrote valid_exact.jpg ({} bytes)", valid_exact.len());

    // Prove geo_radius for Photo A (4,999 m <= 5,000 m).
    let geo_input_a = witness_a
        .to_circuit_input(landmark, radius_m, t_min, t_max)
        .expect("geo input A");
    let geo_artifact_a = prove_circuit("geo_radius", &geo_input_a).expect("prove geo_radius A");
    let landmark_b = landmark.to_biased().expect("biased landmark");
    let geo_assertion_a = GeoRadiusAssertion {
        expected_hash_hex: h_a.clone(),
        bx0: landmark_b.bx,
        by0: landmark_b.by,
        bz0: landmark_b.bz,
        radius_m,
        t_min,
        t_max,
        landmark_name: Some("Gwarinpa, Abuja".to_string()),
        proof_hex: geo_artifact_a.proof_hex.clone(),
        public_inputs: geo_artifact_a.public_inputs.clone(),
        vk_hex: geo_artifact_a.vk_hex.clone(),
    };

    // 2. valid_radius_inside.jpg + detached .locus.proof sidecar
    let valid_radius_inside = redact_location_update(&ctx, &valid_exact, &raw_a, &geo_assertion_a)
        .expect("redact valid_radius_inside.jpg");
    std::fs::write(
        out_dir.join("valid_radius_inside.jpg"),
        &valid_radius_inside,
    )
    .unwrap();
    println!(
        "wrote valid_radius_inside.jpg ({} bytes)",
        valid_radius_inside.len()
    );

    let sidecar = LocusProofSidecar {
        version: 1,
        original_image_sha256: hex::encode(Sha256::digest(&valid_radius_inside)),
        commitments: comm_a.clone(),
        geo_radius_proof: Some(geo_assertion_a.clone()),
        pixel_edit_proof: None,
    };
    std::fs::write(
        out_dir.join("valid_radius_inside.locus.proof"),
        serde_json::to_string_pretty(&sidecar).unwrap(),
    )
    .unwrap();
    println!("wrote valid_radius_inside.locus.proof");

    // 3. valid_cropped_blurred.jpg (crop [1,1,3,3], blur output slot 1).
    let crop_box = [1u32, 1, 3, 3];
    let mut blur_mask = [false; NUM_TILES];
    blur_mask[1] = true;
    let (edited_img, edit_root, pixel_input) =
        apply_crop_and_blur(&photo_a_decoded, &grid_a, crop_box, &blur_mask)
            .expect("apply crop and blur");
    let edited_jpg = encode_jpeg_q100(&edited_img).expect("encode edited jpeg");
    let pixel_artifact = prove_circuit("pixel_edit", &pixel_input).expect("prove pixel_edit");
    let pixel_assertion = PixelEditAssertion {
        orig_root: fr_to_hex(grid_a.root),
        edit_root: fr_to_hex(edit_root),
        crop_box,
        blur_mask,
        proof_hex: pixel_artifact.proof_hex,
        public_inputs: pixel_artifact.public_inputs,
        vk_hex: pixel_artifact.vk_hex,
    };
    let valid_cropped_blurred = create_edited_manifest(
        &ctx,
        &valid_exact,
        &edited_jpg,
        &raw_a,
        &pixel_assertion,
        Some(&geo_assertion_a),
    )
    .expect("create valid_cropped_blurred.jpg");
    std::fs::write(
        out_dir.join("valid_cropped_blurred.jpg"),
        &valid_cropped_blurred,
    )
    .unwrap();
    println!(
        "wrote valid_cropped_blurred.jpg ({} bytes)",
        valid_cropped_blurred.len()
    );

    // 4. offline_pending_tsa.jpg (signed without sigTst using offline_ctx)
    let comm_offline = CaptureCommitments {
        tsa_status: TsaStatus::PendingOffline,
        tsa_timestamp_utc: None,
        ..comm_a.clone()
    };
    let offline_initial = sign_initial_capture(&offline_ctx, &photo_a_jpg, &raw_a, &comm_offline)
        .expect("sign offline");
    let offline_pending =
        redact_location_update(&offline_ctx, &offline_initial, &raw_a, &geo_assertion_a)
            .expect("redact offline_pending_tsa.jpg");
    std::fs::write(out_dir.join("offline_pending_tsa.jpg"), &offline_pending).unwrap();
    println!(
        "wrote offline_pending_tsa.jpg ({} bytes)",
        offline_pending.len()
    );

    // 5. tampered_1px.jpg (flip 1 pixel in unblurred tile outside blur mask).
    let mut tampered_img = decode_rgb(&edited_jpg).expect("decode edited");
    let p = tampered_img.get_pixel_mut(2, 2);
    p.0 = if p.0[0] > 128 {
        [0, 0, 0]
    } else {
        [255, 255, 255]
    };
    let tampered_jpg = encode_jpeg_q100(&tampered_img).expect("encode tampered");
    let tampered_manifest = create_edited_manifest(
        &ctx,
        &valid_exact,
        &tampered_jpg,
        &raw_a,
        &pixel_assertion,
        Some(&geo_assertion_a),
    )
    .expect("create tampered_1px.jpg");
    std::fs::write(out_dir.join("tampered_1px.jpg"), &tampered_manifest).unwrap();
    println!("wrote tampered_1px.jpg ({} bytes)", tampered_manifest.len());

    // 6. forged_radius_outside.jpg (5,001 m > 5,000 m with corrupted proof bytes).
    let salt_out = [19u8; 32];
    let witness_out = LocationWitness {
        point: outside_point,
        captured_at_utc: t_cap,
        salt: salt_out,
    };
    let h_out = witness_out.commitment_sha256_hex().expect("hash outside");
    let raw_out = make_raw_location(outside_point, t_cap, salt_out, "LOCUS_SECRET_GPS_OUTSIDE");
    let comm_out = CaptureCommitments {
        location_commitment_sha256: h_out.clone(),
        ..comm_a.clone()
    };
    let outside_initial =
        sign_initial_capture(&ctx, &photo_a_jpg, &raw_out, &comm_out).expect("sign outside");
    let mut forged_bytes = hex::decode(&geo_artifact_a.proof_hex).unwrap();
    forged_bytes[16] ^= 0xff;
    let forged_geo = GeoRadiusAssertion {
        expected_hash_hex: h_out,
        proof_hex: hex::encode(forged_bytes),
        ..geo_assertion_a.clone()
    };
    let forged_outside = redact_location_update(&ctx, &outside_initial, &raw_out, &forged_geo)
        .expect("redact forged_radius_outside.jpg");
    std::fs::write(out_dir.join("forged_radius_outside.jpg"), &forged_outside).unwrap();
    println!(
        "wrote forged_radius_outside.jpg ({} bytes)",
        forged_outside.len()
    );

    // 7. unredacted_leak_check.jpg (raw GPS deliberately kept alongside ZK proof).
    let unredacted_leak = create_unredacted_leak_fixture(&ctx, &valid_exact, &geo_assertion_a)
        .expect("create unredacted_leak_check.jpg");
    std::fs::write(out_dir.join("unredacted_leak_check.jpg"), &unredacted_leak).unwrap();
    println!(
        "wrote unredacted_leak_check.jpg ({} bytes)",
        unredacted_leak.len()
    );

    // 8. replayed_zk_proof.jpg (valid Photo A ZK proof transplanted onto Photo B).
    let photo_b_img = generate_deterministic_photo(2);
    let photo_b_jpg = encode_jpeg_q100(&photo_b_img).expect("encode photo B");
    let grid_b = commit_original_image(&decode_rgb(&photo_b_jpg).unwrap()).expect("commit B");
    let salt_b = [42u8; 32];
    let witness_b = LocationWitness {
        point: inside_point,
        captured_at_utc: t_cap,
        salt: salt_b,
    };
    let h_b = witness_b.commitment_sha256_hex().expect("hash B");
    let raw_b = make_raw_location(inside_point, t_cap, salt_b, "LOCUS_SECRET_GPS_PHOTO_B");
    let comm_b = CaptureCommitments {
        location_commitment_sha256: h_b,
        tile_merkle_root: fr_to_hex(grid_b.root),
        ..comm_a.clone()
    };
    let initial_b = sign_initial_capture(&ctx, &photo_b_jpg, &raw_b, &comm_b).expect("sign B");
    let replayed = redact_location_update(&ctx, &initial_b, &raw_b, &geo_assertion_a)
        .expect("redact replayed_zk_proof.jpg");
    std::fs::write(out_dir.join("replayed_zk_proof.jpg"), &replayed).unwrap();
    println!("wrote replayed_zk_proof.jpg ({} bytes)", replayed.len());

    println!("Generated all 8 golden adversarial fixtures in {}", out_dir.display());
}

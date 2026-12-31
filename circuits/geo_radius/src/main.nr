// Locus geo_radius circuit (integer arithmetic only, zero floating point).
//
// Proves:
// 1. Canonical 64-byte encoding A_raw = [bx_be(8), by_be(8), bz_be(8), t_be(8), salt(32)]
//    hashes under FIPS 180-4 SHA-256 to public expected_hash (H_a from parent C2PA claim).
// 2. Integer ECEF Euclidean chord distance squared <= radius_m^2.
// 3. Timestamp t lies within [t_min, t_max].
//
// Coordinates are biased unsigned meters: biased = ecef_m + 10_000_000,
// mapping Earth surface coordinates (-6.4M..+6.4M) into 3.6M..16.4M.

global MAX_BIASED_COORD: u64 = 20_000_000;
global MAX_RADIUS_M: u64 = 20_000_000;

global SHA256_IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

fn u64_to_be_bytes(v: u64) -> [u8; 8] {
    [
        ((v >> 56) & 0xff) as u8,
        ((v >> 48) & 0xff) as u8,
        ((v >> 40) & 0xff) as u8,
        ((v >> 32) & 0xff) as u8,
        ((v >> 24) & 0xff) as u8,
        ((v >> 16) & 0xff) as u8,
        ((v >> 8) & 0xff) as u8,
        (v & 0xff) as u8,
    ]
}

fn sha256_64(msg: [u8; 64]) -> [u8; 32] {
    let mut block1: [u32; 16] = [0; 16];
    for i in 0..16 {
        let base = i * 4;
        block1[i] = ((msg[base] as u32) << 24)
            | ((msg[base + 1] as u32) << 16)
            | ((msg[base + 2] as u32) << 8)
            | (msg[base + 3] as u32);
    }

    let state1 = std::hash::sha256_compression(block1, SHA256_IV);

    // FIPS 180-4 padding block for an exact 64-byte (512-bit) message.
    let mut block2: [u32; 16] = [0; 16];
    block2[0] = 0x80000000;
    block2[15] = 512;

    let state2 = std::hash::sha256_compression(block2, state1);

    let mut out: [u8; 32] = [0; 32];
    for i in 0..8 {
        let w = state2[i];
        out[i * 4] = ((w >> 24) & 0xff) as u8;
        out[i * 4 + 1] = ((w >> 16) & 0xff) as u8;
        out[i * 4 + 2] = ((w >> 8) & 0xff) as u8;
        out[i * 4 + 3] = (w & 0xff) as u8;
    }
    out
}

fn encode_a_raw(bx: u64, by: u64, bz: u64, t: u64, salt: [u8; 32]) -> [u8; 64] {
    let mut raw: [u8; 64] = [0; 64];
    let bx_b = u64_to_be_bytes(bx);
    let by_b = u64_to_be_bytes(by);
    let bz_b = u64_to_be_bytes(bz);
    let t_b = u64_to_be_bytes(t);

    for i in 0..8 {
        raw[i] = bx_b[i];
        raw[8 + i] = by_b[i];
        raw[16 + i] = bz_b[i];
        raw[24 + i] = t_b[i];
    }
    for i in 0..32 {
        raw[32 + i] = salt[i];
    }
    raw
}

fn abs_diff(a: u64, b: u64) -> u64 {
    if a >= b {
        a - b
    } else {
        b - a
    }
}

fn main(
    bx: u64,
    by: u64,
    bz: u64,
    t: u64,
    salt: [u8; 32],
    expected_hash: pub [u8; 32],
    bx0: pub u64,
    by0: pub u64,
    bz0: pub u64,
    radius_m: pub u64,
    t_min: pub u64,
    t_max: pub u64,
) {
    // Overflow-safe bounds checks.
    assert(bx <= MAX_BIASED_COORD);
    assert(by <= MAX_BIASED_COORD);
    assert(bz <= MAX_BIASED_COORD);
    assert(bx0 <= MAX_BIASED_COORD);
    assert(by0 <= MAX_BIASED_COORD);
    assert(bz0 <= MAX_BIASED_COORD);
    assert(radius_m <= MAX_RADIUS_M);

    // 1. Bind private location/time witness to signed parent claim hash H_a.
    let a_raw = encode_a_raw(bx, by, bz, t, salt);
    let digest = sha256_64(a_raw);
    assert(digest == expected_hash);

    // 2. Integer ECEF squared Euclidean chord distance check.
    let dx = abs_diff(bx, bx0) as u128;
    let dy = abs_diff(by, by0) as u128;
    let dz = abs_diff(bz, bz0) as u128;
    let dist_sq = dx * dx + dy * dy + dz * dz;
    let r = radius_m as u128;
    assert(dist_sq <= r * r);

    // 3. Time window check.
    assert(t >= t_min);
    assert(t <= t_max);
}

#[test]
fn test_inside_radius_and_window() {
    let bx = 16_354_999;
    let by = 10_830_000;
    let bz = 11_000_000;
    let t = 1_798_671_600;
    let salt: [u8; 32] = [7; 32];
    let expected = sha256_64(encode_a_raw(bx, by, bz, t, salt));
    main(
        bx,
        by,
        bz,
        t,
        salt,
        expected,
        16_350_000,
        10_830_000,
        11_000_000,
        5_000,
        1_798_670_000,
        1_798_675_000,
    );
}

#[test]
fn test_exact_boundary_passes() {
    let bx = 16_355_000;
    let by = 10_830_000;
    let bz = 11_000_000;
    let t = 1_798_670_000;
    let salt: [u8; 32] = [9; 32];
    let expected = sha256_64(encode_a_raw(bx, by, bz, t, salt));
    main(
        bx,
        by,
        bz,
        t,
        salt,
        expected,
        16_350_000,
        10_830_000,
        11_000_000,
        5_000,
        1_798_670_000,
        1_798_675_000,
    );
}

#[test(should_fail)]
fn test_outside_radius_fails() {
    let bx = 16_355_001;
    let by = 10_830_000;
    let bz = 11_000_000;
    let t = 1_798_671_600;
    let salt: [u8; 32] = [7; 32];
    let expected = sha256_64(encode_a_raw(bx, by, bz, t, salt));
    main(
        bx,
        by,
        bz,
        t,
        salt,
        expected,
        16_350_000,
        10_830_000,
        11_000_000,
        5_000,
        1_798_670_000,
        1_798_675_000,
    );
}

#[test(should_fail)]
fn test_mismatched_hash_fails() {
    let bx = 16_350_000;
    let by = 10_830_000;
    let bz = 11_000_000;
    let t = 1_798_671_600;
    let salt: [u8; 32] = [7; 32];
    let mut wrong_hash = sha256_64(encode_a_raw(bx, by, bz, t, salt));
    wrong_hash[0] ^= 0x01;
    main(
        bx,
        by,
        bz,
        t,
        salt,
        wrong_hash,
        16_350_000,
        10_830_000,
        11_000_000,
        5_000,
        1_798_670_000,
        1_798_675_000,
    );
}

#[test(should_fail)]
fn test_timestamp_before_window_fails() {
    let bx = 16_350_000;
    let by = 10_830_000;
    let bz = 11_000_000;
    let t = 1_798_669_999;
    let salt: [u8; 32] = [7; 32];
    let expected = sha256_64(encode_a_raw(bx, by, bz, t, salt));
    main(
        bx,
        by,
        bz,
        t,
        salt,
        expected,
        16_350_000,
        10_830_000,
        11_000_000,
        5_000,
        1_798_670_000,
        1_798_675_000,
    );
}

#[test(should_fail)]
fn test_timestamp_after_window_fails() {
    let bx = 16_350_000;
    let by = 10_830_000;
    let bz = 11_000_000;
    let t = 1_798_675_001;
    let salt: [u8; 32] = [7; 32];
    let expected = sha256_64(encode_a_raw(bx, by, bz, t, salt));
    main(
        bx,
        by,
        bz,
        t,
        salt,
        expected,
        16_350_000,
        10_830_000,
        11_000_000,
        5_000,
        1_798_670_000,
        1_798_675_000,
    );
}

#[test(should_fail)]
fn test_bx_above_max_fails() {
    let bx = MAX_BIASED_COORD + 1;
    let by = 10_830_000;
    let bz = 11_000_000;
    let t = 1_798_671_600;
    let salt: [u8; 32] = [7; 32];
    let expected = sha256_64(encode_a_raw(bx, by, bz, t, salt));
    main(
        bx,
        by,
        bz,
        t,
        salt,
        expected,
        16_350_000,
        10_830_000,
        11_000_000,
        5_000_000,
        1_798_670_000,
        1_798_675_000,
    );
}

#[test(should_fail)]
fn test_by_above_max_fails() {
    let bx = 16_350_000;
    let by = MAX_BIASED_COORD + 1;
    let bz = 11_000_000;
    let t = 1_798_671_600;
    let salt: [u8; 32] = [7; 32];
    let expected = sha256_64(encode_a_raw(bx, by, bz, t, salt));
    main(
        bx,
        by,
        bz,
        t,
        salt,
        expected,
        16_350_000,
        10_830_000,
        11_000_000,
        15_000_000,
        1_798_670_000,
        1_798_675_000,
    );
}

#[test(should_fail)]
fn test_bz_above_max_fails() {
    let bx = 16_350_000;
    let by = 10_830_000;
    let bz = MAX_BIASED_COORD + 1;
    let t = 1_798_671_600;
    let salt: [u8; 32] = [7; 32];
    let expected = sha256_64(encode_a_raw(bx, by, bz, t, salt));
    main(
        bx,
        by,
        bz,
        t,
        salt,
        expected,
        16_350_000,
        10_830_000,
        11_000_000,
        15_000_000,
        1_798_670_000,
        1_798_675_000,
    );
}

#[test(should_fail)]
fn test_bx0_above_max_fails() {
    let bx = 16_350_000;
    let by = 10_830_000;
    let bz = 11_000_000;
    let t = 1_798_671_600;
    let salt: [u8; 32] = [7; 32];
    let expected = sha256_64(encode_a_raw(bx, by, bz, t, salt));
    main(
        bx,
        by,
        bz,
        t,
        salt,
        expected,
        MAX_BIASED_COORD + 1,
        10_830_000,
        11_000_000,
        5_000_000,
        1_798_670_000,
        1_798_675_000,
    );
}

#[test(should_fail)]
fn test_radius_above_max_fails() {
    let bx = 16_350_000;
    let by = 10_830_000;
    let bz = 11_000_000;
    let t = 1_798_671_600;
    let salt: [u8; 32] = [7; 32];
    let expected = sha256_64(encode_a_raw(bx, by, bz, t, salt));
    main(
        bx,
        by,
        bz,
        t,
        salt,
        expected,
        16_350_000,
        10_830_000,
        11_000_000,
        MAX_RADIUS_M + 1,
        1_798_670_000,
        1_798_675_000,
    );
}

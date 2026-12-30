// Locus geo_radius circuit scaffold (integer arithmetic only, zero floating point).
//
// TODO (circuit phase): bind private serialized C2PA assertion bytes A_raw
// to public SHA-256 hash H_a from the hardware-signed parent claim.

fn main(
    x: i64,
    y: i64,
    z: i64,
    t: u64,
    x0: pub i64,
    y0: pub i64,
    z0: pub i64,
    radius_sq: pub u128,
    t_min: pub u64,
    t_max: pub u64,
) {
    let dx = (x as i128) - (x0 as i128);
    let dy = (y as i128) - (y0 as i128);
    let dz = (z as i128) - (z0 as i128);

    let dist_sq = (dx * dx + dy * dy + dz * dz) as u128;
    assert(dist_sq <= radius_sq);
    assert(t >= t_min);
    assert(t <= t_max);
}

#[test]
fn test_inside_radius_and_window() {
    main(
        6354999,
        830000,
        1000000,
        1798671600,
        6350000,
        830000,
        1000000,
        25000000,
        1798670000,
        1798675000,
    );
}

#[test(should_fail)]
fn test_outside_radius_fails() {
    main(
        6355001,
        830000,
        1000000,
        1798671600,
        6350000,
        830000,
        1000000,
        25000000,
        1798670000,
        1798675000,
    );
}

#[test(should_fail)]
fn test_timestamp_outside_window_fails() {
    main(
        6350000,
        830000,
        1000000,
        1798675001,
        6350000,
        830000,
        1000000,
        25000000,
        1798670000,
        1798675000,
    );
}

// Locus pixel_edit circuit (integer arithmetic only, zero floating point).
//
// Proves that a cropped and/or region-blurred 4x4 grid of 64x64 pixel tiles
// (256x256 image) derives deterministically from the signed original tile
// Merkle root M_orig locked in the parent C2PA claim.
//
// Domain separation for Poseidon2 (t=4 permutation, lane 0 output):
// - Unblurred tile leaf: poseidon2_hash4(tile_digest, rgb_packed, 1, 0)
// - Internal Merkle node: poseidon2_hash4(left, right, 2, 0)
// - Blurred tile leaf: poseidon2_hash4(0, rgb_packed, 3, 0)
//   where rgb_packed = r * 65536 + g * 256 + b (integer floor-mean RGB).

fn poseidon2_hash4(a: Field, b: Field, c: Field, d: Field) -> Field {
    std::hash::poseidon2_permutation([a, b, c, d])[0]
}

fn pack_rgb(rgb: [u32; 3]) -> Field {
    assert(rgb[0] <= 255);
    assert(rgb[1] <= 255);
    assert(rgb[2] <= 255);
    (rgb[0] as Field) * 65536 + (rgb[1] as Field) * 256 + (rgb[2] as Field)
}

fn orig_tile_leaf(tile_digest: Field, rgb_packed: Field) -> Field {
    poseidon2_hash4(tile_digest, rgb_packed, 1, 0)
}

fn blurred_tile_leaf(rgb_packed: Field) -> Field {
    poseidon2_hash4(0, rgb_packed, 3, 0)
}

fn merkle_hash(left: Field, right: Field) -> Field {
    poseidon2_hash4(left, right, 2, 0)
}

fn merkle_root_16(leaves: [Field; 16]) -> Field {
    let mut l1: [Field; 8] = [0; 8];
    for i in 0..8 {
        l1[i] = merkle_hash(leaves[i * 2], leaves[i * 2 + 1]);
    }
    let mut l2: [Field; 4] = [0; 4];
    for i in 0..4 {
        l2[i] = merkle_hash(l1[i * 2], l1[i * 2 + 1]);
    }
    let mut l3: [Field; 2] = [0; 2];
    for i in 0..2 {
        l3[i] = merkle_hash(l2[i * 2], l2[i * 2 + 1]);
    }
    merkle_hash(l3[0], l3[1])
}

fn main(
    orig_leaves: [Field; 16],
    orig_tile_digests: [Field; 16],
    orig_avg_rgb: [[u32; 3]; 16],
    orig_root: pub Field,
    edit_root: pub Field,
    crop_x1: pub u32,
    crop_y1: pub u32,
    crop_x2: pub u32,
    crop_y2: pub u32,
    blur_mask: pub [bool; 16],
) {
    // 1. Validate every original leaf binds its digest and floor-mean RGB.
    let mut orig_rgb_packed: [Field; 16] = [0; 16];
    for i in 0..16 {
        let rgb_packed = pack_rgb(orig_avg_rgb[i]);
        orig_rgb_packed[i] = rgb_packed;
        assert(orig_leaves[i] == orig_tile_leaf(orig_tile_digests[i], rgb_packed));
    }

    // 2. Verify original tile Merkle root matches signed parent claim M_orig.
    let computed_orig_root = merkle_root_16(orig_leaves);
    assert(computed_orig_root == orig_root);

    // 3. Validate crop bounding box (inclusive start, exclusive end).
    assert(crop_x1 < crop_x2);
    assert(crop_x2 <= 4);
    assert(crop_y1 < crop_y2);
    assert(crop_y2 <= 4);

    let crop_w = crop_x2 - crop_x1;
    let crop_h = crop_y2 - crop_y1;

    // 4. Reconstruct edited output leaves deterministically.
    let mut edit_leaves: [Field; 16] = [0; 16];
    for oy in 0..4 {
        for ox in 0..4 {
            let slot = oy * 4 + ox;
            if (ox < crop_w) & (oy < crop_h) {
                let src_idx = (crop_y1 + oy) * 4 + (crop_x1 + ox);
                if blur_mask[slot] {
                    edit_leaves[slot] = blurred_tile_leaf(orig_rgb_packed[src_idx]);
                } else {
                    edit_leaves[slot] = orig_leaves[src_idx];
                }
            } else {
                assert(!blur_mask[slot]);
                edit_leaves[slot] = 0;
            }
        }
    }

    // 5. Verify output tile Merkle root matches public M_edit.
    let computed_edit_root = merkle_root_16(edit_leaves);
    assert(computed_edit_root == edit_root);
}

fn build_fixture() -> ([Field; 16], [Field; 16], [[u32; 3]; 16], Field) {
    let mut digests: [Field; 16] = [0; 16];
    let mut avg_rgb: [[u32; 3]; 16] = [[0; 3]; 16];
    let mut leaves: [Field; 16] = [0; 16];
    for i in 0..16 {
        digests[i] = (i as Field) + 100;
        let v = (i * 16) as u32;
        avg_rgb[i] = [v, v, v];
        let packed = pack_rgb(avg_rgb[i]);
        leaves[i] = orig_tile_leaf(digests[i], packed);
    }
    let root = merkle_root_16(leaves);
    (leaves, digests, avg_rgb, root)
}

#[test]
fn test_valid_crop_and_blur() {
    let (leaves, digests, avg_rgb, orig_root) = build_fixture();
    // Crop [1..3, 1..3] -> 2x2 output tiles: src indices 5, 6, 9, 10.
    // Blur output slot 1 (src_idx = 6).
    let mut blur_mask: [bool; 16] = [false; 16];
    blur_mask[1] = true;

    let mut edit_leaves: [Field; 16] = [0; 16];
    edit_leaves[0] = leaves[5];
    edit_leaves[1] = blurred_tile_leaf(pack_rgb(avg_rgb[6]));
    edit_leaves[4] = leaves[9];
    edit_leaves[5] = leaves[10];
    let edit_root = merkle_root_16(edit_leaves);

    main(leaves, digests, avg_rgb, orig_root, edit_root, 1, 1, 3, 3, blur_mask);
}

#[test(should_fail)]
fn test_tampered_unblurred_tile_fails() {
    let (leaves, digests, avg_rgb, orig_root) = build_fixture();
    let blur_mask: [bool; 16] = [false; 16];

    let mut edit_leaves: [Field; 16] = [0; 16];
    edit_leaves[0] = leaves[5] + 1;
    edit_leaves[1] = leaves[6];
    edit_leaves[4] = leaves[9];
    edit_leaves[5] = leaves[10];
    let edit_root = merkle_root_16(edit_leaves);

    main(leaves, digests, avg_rgb, orig_root, edit_root, 1, 1, 3, 3, blur_mask);
}

#[test(should_fail)]
fn test_wrong_orig_root_fails() {
    let (leaves, digests, avg_rgb, orig_root) = build_fixture();
    let blur_mask: [bool; 16] = [false; 16];

    let mut edit_leaves: [Field; 16] = [0; 16];
    edit_leaves[0] = leaves[5];
    edit_leaves[1] = leaves[6];
    edit_leaves[4] = leaves[9];
    edit_leaves[5] = leaves[10];
    let edit_root = merkle_root_16(edit_leaves);

    main(leaves, digests, avg_rgb, orig_root + 1, edit_root, 1, 1, 3, 3, blur_mask);
}

#[test(should_fail)]
fn test_wrong_blur_avg_rgb_fails() {
    let (leaves, digests, avg_rgb, orig_root) = build_fixture();
    let mut blur_mask: [bool; 16] = [false; 16];
    blur_mask[1] = true;

    let mut edit_leaves: [Field; 16] = [0; 16];
    edit_leaves[0] = leaves[5];
    edit_leaves[1] = blurred_tile_leaf(pack_rgb([255, 255, 255]));
    edit_leaves[4] = leaves[9];
    edit_leaves[5] = leaves[10];
    let edit_root = merkle_root_16(edit_leaves);

    main(leaves, digests, avg_rgb, orig_root, edit_root, 1, 1, 3, 3, blur_mask);
}

#[test(should_fail)]
fn test_blur_mask_outside_crop_fails() {
    let (leaves, digests, avg_rgb, orig_root) = build_fixture();
    // Crop [1..3, 1..3] produces a 2x2 output grid; slot 2 (ox=2, oy=0) is outside crop.
    let mut blur_mask: [bool; 16] = [false; 16];
    blur_mask[2] = true;

    let mut edit_leaves: [Field; 16] = [0; 16];
    edit_leaves[0] = leaves[5];
    edit_leaves[1] = leaves[6];
    edit_leaves[4] = leaves[9];
    edit_leaves[5] = leaves[10];
    let edit_root = merkle_root_16(edit_leaves);

    main(leaves, digests, avg_rgb, orig_root, edit_root, 1, 1, 3, 3, blur_mask);
}

#[test(should_fail)]
fn test_invalid_crop_empty_bounds_fails() {
    let (leaves, digests, avg_rgb, orig_root) = build_fixture();
    let blur_mask: [bool; 16] = [false; 16];
    let edit_root = merkle_root_16([0; 16]);

    main(leaves, digests, avg_rgb, orig_root, edit_root, 2, 1, 2, 3, blur_mask);
}

#[test(should_fail)]
fn test_invalid_crop_out_of_bounds_fails() {
    let (leaves, digests, avg_rgb, orig_root) = build_fixture();
    let blur_mask: [bool; 16] = [false; 16];
    let edit_root = merkle_root_16([0; 16]);

    main(leaves, digests, avg_rgb, orig_root, edit_root, 1, 1, 5, 3, blur_mask);
}

#[test(should_fail)]
fn test_rgb_channel_above_255_fails() {
    let _ = pack_rgb([256, 0, 0]);
}

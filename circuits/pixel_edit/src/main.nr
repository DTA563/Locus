// Locus pixel_edit circuit scaffold (integer arithmetic only, zero floating point).
//
// TODO (circuit phase): replace placeholder equality check with tiled 64x64
// Poseidon Merkle inclusion paths, crop bounds, and valid blur downsampling.

fn main(orig_root: Field, edit_root: pub Field) {
    assert(orig_root == edit_root);
}

#[test]
fn test_matching_root_passes() {
    main(42, 42);
}

#[test(should_fail)]
fn test_mismatched_root_fails() {
    main(42, 43);
}

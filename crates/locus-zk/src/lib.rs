//! Fixed-point integer geometry, SHA-256 commitments, BN254 Poseidon2 tile
//! Merkle trees, and Noir/Barretenberg witness/verifier bridges for Locus.

pub mod commitment;
pub mod ecef;
pub mod poseidon2;
pub mod poseidon2_constants;
pub mod tiles;
pub mod verifier;
pub mod vk;

pub use commitment::{GeoRadiusWitnessInput, LocationWitness};
pub use ecef::{
    is_within_radius, wgs84_microdeg_to_ecef, BiasedEcefPoint, EcefPoint, ECEF_OFFSET_M,
    MAX_BIASED_COORD_M,
};
pub use poseidon2::{
    blurred_tile_leaf, fr_to_hex, merkle_hash, merkle_root_16, orig_tile_leaf, pack_rgb,
    poseidon2_hash4, poseidon2_permutation,
};
pub use tiles::{
    apply_crop_and_blur, commit_original_image, compute_edited_tile_root, decode_rgb,
    encode_jpeg_q100, generate_deterministic_photo, OriginalTileGrid, PixelEditWitnessInput,
    GRID_H, GRID_W, IMAGE_SIZE, NUM_TILES, TILE_SIZE,
};
pub use verifier::{prove_circuit, NodeBbVerifier, ProofArtifact};
pub use vk::{
    pinned_vk_hex, pinned_vk_sha256_hex, verify_pinned_vk, GEO_RADIUS_VK_SHA256_HEX,
    PINNED_VKS_JSON, PIXEL_EDIT_VK_SHA256_HEX,
};

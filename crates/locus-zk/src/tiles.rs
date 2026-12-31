//! 4x4 grid of 64x64 pixel tiles (256x256 images) with BN254 Poseidon2 Merkle commitments.

use std::io::Cursor;

use ark_bn254::Fr;
use ark_ff::PrimeField;
use image::{codecs::jpeg::JpegEncoder, ImageBuffer, Rgb, RgbImage};
use locus_core::LocusError;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::poseidon2::{blurred_tile_leaf, fr_to_hex, merkle_root_16, orig_tile_leaf, pack_rgb};

pub const GRID_W: u32 = 4;
pub const GRID_H: u32 = 4;
pub const TILE_SIZE: u32 = 64;
pub const IMAGE_SIZE: u32 = GRID_W * TILE_SIZE; // 256
pub const NUM_TILES: usize = (GRID_W * GRID_H) as usize; // 16

/// Commitment data computed from an original 256x256 image.
#[derive(Debug, Clone)]
pub struct OriginalTileGrid {
    pub tile_digests: [Fr; NUM_TILES],
    pub avg_rgb: [[u32; 3]; NUM_TILES],
    pub leaves: [Fr; NUM_TILES],
    pub root: Fr,
}

/// JSON-serializable input matching `circuits/pixel_edit/src/main.nr`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PixelEditWitnessInput {
    pub orig_leaves: Vec<String>,
    pub orig_tile_digests: Vec<String>,
    pub orig_avg_rgb: Vec<[u32; 3]>,
    pub orig_root: String,
    pub edit_root: String,
    pub crop_x1: u32,
    pub crop_y1: u32,
    pub crop_x2: u32,
    pub crop_y2: u32,
    pub blur_mask: Vec<bool>,
}

/// Encodes an `RgbImage` as quality-100 baseline JPEG bytes.
pub fn encode_jpeg_q100(img: &RgbImage) -> Result<Vec<u8>, LocusError> {
    let mut out = Cursor::new(Vec::new());
    let mut encoder = JpegEncoder::new_with_quality(&mut out, 100);
    encoder
        .encode_image(img)
        .map_err(|e| LocusError::InvalidInput(format!("JPEG encode failed: {e}")))?;
    Ok(out.into_inner())
}

/// Decodes JPEG/PNG bytes into an RGB8 buffer.
pub fn decode_rgb(bytes: &[u8]) -> Result<RgbImage, LocusError> {
    image::load_from_memory(bytes)
        .map(|dyn_img| dyn_img.to_rgb8())
        .map_err(|e| LocusError::InvalidInput(format!("image decode failed: {e}")))
}

/// Generates a deterministic 256x256 grayscale 8x8-aligned synthetic photo that
/// round-trips through quality-100 JPEG encoding with zero pixel drift.
pub fn generate_deterministic_photo(seed: u8) -> RgbImage {
    let palette: [u8; 5] = [0, 64, 128, 192, 255];
    ImageBuffer::from_fn(IMAGE_SIZE, IMAGE_SIZE, |x, y| {
        let tx = x / TILE_SIZE;
        let ty = y / TILE_SIZE;
        let bx = (x / 16) % 4;
        let by = (y / 16) % 4;
        let idx = ((tx * 3 + ty * 5 + bx + by * 2 + u32::from(seed)) as usize) % palette.len();
        let v = palette[idx];
        Rgb([v, v, v])
    })
}

fn tile_digest_and_avg(img: &RgbImage, tx: u32, ty: u32) -> (Fr, [u32; 3]) {
    let mut hasher = Sha256::new();
    let mut sr: u64 = 0;
    let mut sg: u64 = 0;
    let mut sb: u64 = 0;
    let count = u64::from(TILE_SIZE * TILE_SIZE);

    for py in 0..TILE_SIZE {
        for px in 0..TILE_SIZE {
            let p = img.get_pixel(tx * TILE_SIZE + px, ty * TILE_SIZE + py);
            hasher.update(p.0);
            sr += u64::from(p.0[0]);
            sg += u64::from(p.0[1]);
            sb += u64::from(p.0[2]);
        }
    }
    let full = hasher.finalize();
    // Truncate to 31 bytes so digest always fits canonically inside BN254 Fr.
    let digest = Fr::from_be_bytes_mod_order(&full[..31]);
    let avg = [(sr / count) as u32, (sg / count) as u32, (sb / count) as u32];
    (digest, avg)
}

/// Computes the 4x4 tile Merkle commitment (`M_orig`) over a 256x256 RGB image.
pub fn commit_original_image(img: &RgbImage) -> Result<OriginalTileGrid, LocusError> {
    if img.width() != IMAGE_SIZE || img.height() != IMAGE_SIZE {
        return Err(LocusError::InvalidInput(format!(
            "expected {IMAGE_SIZE}x{IMAGE_SIZE} image, got {}x{}",
            img.width(),
            img.height()
        )));
    }
    let mut tile_digests = [Fr::from(0u64); NUM_TILES];
    let mut avg_rgb = [[0u32; 3]; NUM_TILES];
    let mut leaves = [Fr::from(0u64); NUM_TILES];

    for ty in 0..GRID_H {
        for tx in 0..GRID_W {
            let idx = (ty * GRID_W + tx) as usize;
            let (digest, avg) = tile_digest_and_avg(img, tx, ty);
            tile_digests[idx] = digest;
            avg_rgb[idx] = avg;
            leaves[idx] = orig_tile_leaf(digest, pack_rgb(avg));
        }
    }
    let root = merkle_root_16(&leaves);
    Ok(OriginalTileGrid {
        tile_digests,
        avg_rgb,
        leaves,
        root,
    })
}

/// Applies deterministic tile-aligned crop and solid-average blur redaction.
pub fn apply_crop_and_blur(
    orig_img: &RgbImage,
    orig_grid: &OriginalTileGrid,
    crop_box: [u32; 4],
    blur_mask: &[bool; NUM_TILES],
) -> Result<(RgbImage, Fr, PixelEditWitnessInput), LocusError> {
    let [crop_x1, crop_y1, crop_x2, crop_y2] = crop_box;
    if crop_x1 >= crop_x2 || crop_x2 > GRID_W || crop_y1 >= crop_y2 || crop_y2 > GRID_H {
        return Err(LocusError::InvalidInput(format!(
            "invalid crop box: {crop_box:?}"
        )));
    }

    let crop_w = crop_x2 - crop_x1;
    let crop_h = crop_y2 - crop_y1;
    let mut out = RgbImage::new(crop_w * TILE_SIZE, crop_h * TILE_SIZE);
    let mut edit_leaves = [Fr::from(0u64); NUM_TILES];

    for oy in 0..GRID_H {
        for ox in 0..GRID_W {
            let slot = (oy * GRID_W + ox) as usize;
            if ox < crop_w && oy < crop_h {
                let src_tx = crop_x1 + ox;
                let src_ty = crop_y1 + oy;
                let src_idx = (src_ty * GRID_W + src_tx) as usize;
                if blur_mask[slot] {
                    let avg = orig_grid.avg_rgb[src_idx];
                    let fill = Rgb([avg[0] as u8, avg[1] as u8, avg[2] as u8]);
                    for py in 0..TILE_SIZE {
                        for px in 0..TILE_SIZE {
                            out.put_pixel(ox * TILE_SIZE + px, oy * TILE_SIZE + py, fill);
                        }
                    }
                    edit_leaves[slot] = blurred_tile_leaf(pack_rgb(avg));
                } else {
                    for py in 0..TILE_SIZE {
                        for px in 0..TILE_SIZE {
                            let p =
                                orig_img.get_pixel(src_tx * TILE_SIZE + px, src_ty * TILE_SIZE + py);
                            out.put_pixel(ox * TILE_SIZE + px, oy * TILE_SIZE + py, *p);
                        }
                    }
                    edit_leaves[slot] = orig_grid.leaves[src_idx];
                }
            } else if blur_mask[slot] {
                return Err(LocusError::InvalidInput(format!(
                    "blur_mask set outside crop box at slot {slot}"
                )));
            }
        }
    }

    let edit_root = merkle_root_16(&edit_leaves);
    let witness = PixelEditWitnessInput {
        orig_leaves: orig_grid.leaves.iter().copied().map(fr_to_hex).collect(),
        orig_tile_digests: orig_grid
            .tile_digests
            .iter()
            .copied()
            .map(fr_to_hex)
            .collect(),
        orig_avg_rgb: orig_grid.avg_rgb.to_vec(),
        orig_root: fr_to_hex(orig_grid.root),
        edit_root: fr_to_hex(edit_root),
        crop_x1,
        crop_y1,
        crop_x2,
        crop_y2,
        blur_mask: blur_mask.to_vec(),
    };

    Ok((out, edit_root, witness))
}

/// Recomputes `M_edit` directly from decoded pixels of a candidate edited image.
/// Used by verifiers to fail closed if even one unblurred pixel was tampered.
pub fn compute_edited_tile_root(
    image_bytes: &[u8],
    blur_mask: &[bool; NUM_TILES],
    crop_box: [u32; 4],
) -> Result<String, LocusError> {
    let [crop_x1, crop_y1, crop_x2, crop_y2] = crop_box;
    if crop_x1 >= crop_x2 || crop_x2 > GRID_W || crop_y1 >= crop_y2 || crop_y2 > GRID_H {
        return Err(LocusError::InvalidInput(format!(
            "invalid crop box: {crop_box:?}"
        )));
    }
    let crop_w = crop_x2 - crop_x1;
    let crop_h = crop_y2 - crop_y1;

    let img = decode_rgb(image_bytes)?;
    if img.width() != crop_w * TILE_SIZE || img.height() != crop_h * TILE_SIZE {
        return Err(LocusError::InvalidInput(format!(
            "edited image dimensions {}x{} do not match crop box {}x{}",
            img.width(),
            img.height(),
            crop_w * TILE_SIZE,
            crop_h * TILE_SIZE
        )));
    }

    let mut leaves = [Fr::from(0u64); NUM_TILES];
    for oy in 0..crop_h {
        for ox in 0..crop_w {
            let slot = (oy * GRID_W + ox) as usize;
            let (digest, avg) = tile_digest_and_avg(&img, ox, oy);
            if blur_mask[slot] {
                leaves[slot] = blurred_tile_leaf(pack_rgb(avg));
            } else {
                leaves[slot] = orig_tile_leaf(digest, pack_rgb(avg));
            }
        }
    }
    Ok(fr_to_hex(merkle_root_16(&leaves)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quality_100_grayscale_jpeg_round_trips_with_zero_drift() {
        let orig = generate_deterministic_photo(1);
        let jpg = encode_jpeg_q100(&orig).unwrap();
        let decoded = decode_rgb(&jpg).unwrap();
        assert_eq!(orig.as_raw(), decoded.as_raw(), "JPEG drift detected");

        let grid = commit_original_image(&decoded).unwrap();
        let mut blur_mask = [false; NUM_TILES];
        blur_mask[1] = true;
        let (edited, edit_root, _witness) =
            apply_crop_and_blur(&decoded, &grid, [1, 1, 3, 3], &blur_mask).unwrap();
        let edited_jpg = encode_jpeg_q100(&edited).unwrap();
        let recomputed = compute_edited_tile_root(&edited_jpg, &blur_mask, [1, 1, 3, 3]).unwrap();
        assert_eq!(recomputed, fr_to_hex(edit_root));

        // Flip 1 pixel in unblurred tile (slot 0) and confirm root mismatch.
        let mut tampered = decode_rgb(&edited_jpg).unwrap();
        let p = tampered.get_pixel_mut(2, 2);
        p.0 = if p.0[0] > 128 { [0, 0, 0] } else { [255, 255, 255] };
        let tampered_jpg = encode_jpeg_q100(&tampered).unwrap();
        let tampered_root =
            compute_edited_tile_root(&tampered_jpg, &blur_mask, [1, 1, 3, 3]).unwrap();
        assert_ne!(tampered_root, fr_to_hex(edit_root));
    }
}

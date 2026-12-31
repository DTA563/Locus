//! Pinned UltraHonk verification keys compiled from `circuits/`.
//!
//! Single source of truth mirrored from `circuits/scripts/pinned-vks.json`.
//! Exported so `locus-wasm` and `web-verifier` reuse the exact same pinned keys.

use std::sync::OnceLock;

use locus_core::LocusError;
use serde::Deserialize;

/// Embedded JSON snapshot of pinned UltraHonk verification keys.
pub const PINNED_VKS_JSON: &str = include_str!("../../../circuits/scripts/pinned-vks.json");

/// Pinned SHA-256 hex digest of the raw `geo_radius` VK bytes.
pub const GEO_RADIUS_VK_SHA256_HEX: &str =
    "0aad1c101f3c31a7f5ad56865b60fdd1fdf8d5d272cf7e698e20b6f9d7d63feb";

/// Pinned SHA-256 hex digest of the raw `pixel_edit` VK bytes.
pub const PIXEL_EDIT_VK_SHA256_HEX: &str =
    "9a0a754a69540ec672c75f245295a58eb6d35d9054a4187676b36f1a0ab4fd3f";

#[derive(Deserialize)]
struct PinnedVkEntry {
    vk_hex: String,
    #[cfg_attr(not(test), allow(dead_code))]
    vk_sha256_hex: String,
}

#[derive(Deserialize)]
struct PinnedVksFile {
    geo_radius: PinnedVkEntry,
    pixel_edit: PinnedVkEntry,
}

fn parsed_vks() -> &'static PinnedVksFile {
    static VKS: OnceLock<PinnedVksFile> = OnceLock::new();
    VKS.get_or_init(|| serde_json::from_str(PINNED_VKS_JSON).expect("valid pinned-vks.json"))
}

fn normalize_hex(s: &str) -> Result<String, LocusError> {
    let trimmed = s.trim();
    let stripped = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if stripped.is_empty()
        || !stripped.len().is_multiple_of(2)
        || !stripped.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(LocusError::InvalidProof(
            "malformed verification key hex".to_string(),
        ));
    }
    Ok(stripped.to_ascii_lowercase())
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Returns the pinned UltraHonk VK hex for a known Locus circuit.
pub fn pinned_vk_hex(circuit: &str) -> Result<&'static str, LocusError> {
    let vks = parsed_vks();
    match circuit {
        "geo_radius" => Ok(vks.geo_radius.vk_hex.as_str()),
        "pixel_edit" => Ok(vks.pixel_edit.vk_hex.as_str()),
        other => Err(LocusError::InvalidProof(format!(
            "unknown circuit for pinned VK: {other}"
        ))),
    }
}

/// Returns the pinned SHA-256 hex digest of the raw VK bytes for a known circuit.
pub fn pinned_vk_sha256_hex(circuit: &str) -> Result<&'static str, LocusError> {
    match circuit {
        "geo_radius" => Ok(GEO_RADIUS_VK_SHA256_HEX),
        "pixel_edit" => Ok(PIXEL_EDIT_VK_SHA256_HEX),
        other => Err(LocusError::InvalidProof(format!(
            "unknown circuit for pinned VK: {other}"
        ))),
    }
}

/// Validates that `supplied_vk_hex` matches the pinned VK for `circuit`.
/// Returns the pinned VK hex literal on success so callers never pass
/// attacker-supplied VK bytes into Barretenberg.
pub fn verify_pinned_vk(circuit: &str, supplied_vk_hex: &str) -> Result<&'static str, LocusError> {
    let pinned = pinned_vk_hex(circuit)?;
    let supplied = normalize_hex(supplied_vk_hex)?;
    if !ct_eq(pinned.as_bytes(), supplied.as_bytes()) {
        return Err(LocusError::InvalidProof(format!(
            "verification key does not match pinned VK for {circuit}"
        )));
    }
    Ok(pinned)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    #[test]
    fn pinned_vk_digests_match_bytes() {
        let vks = parsed_vks();
        assert_eq!(vks.geo_radius.vk_sha256_hex, GEO_RADIUS_VK_SHA256_HEX);
        assert_eq!(vks.pixel_edit.vk_sha256_hex, PIXEL_EDIT_VK_SHA256_HEX);

        let geo_bytes = hex::decode(&vks.geo_radius.vk_hex).unwrap();
        assert_eq!(
            hex::encode(Sha256::digest(&geo_bytes)),
            GEO_RADIUS_VK_SHA256_HEX
        );
        let pixel_bytes = hex::decode(&vks.pixel_edit.vk_hex).unwrap();
        assert_eq!(
            hex::encode(Sha256::digest(&pixel_bytes)),
            PIXEL_EDIT_VK_SHA256_HEX
        );
    }

    #[test]
    fn rejects_swapped_and_tampered_vks() {
        let geo_vk = pinned_vk_hex("geo_radius").unwrap();
        let pixel_vk = pinned_vk_hex("pixel_edit").unwrap();
        assert!(verify_pinned_vk("geo_radius", geo_vk).is_ok());
        assert!(verify_pinned_vk("pixel_edit", pixel_vk).is_ok());
        assert!(verify_pinned_vk("geo_radius", pixel_vk).is_err());
        assert!(verify_pinned_vk("pixel_edit", geo_vk).is_err());

        let mut bad = geo_vk.to_string();
        bad.replace_range(0..2, if &bad[0..2] == "00" { "01" } else { "00" });
        assert!(verify_pinned_vk("geo_radius", &bad).is_err());
        assert!(verify_pinned_vk("evil", geo_vk).is_err());
    }
}

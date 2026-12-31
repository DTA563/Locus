//! Verifier trait decoupling `locus-core` from concrete Noir/Barretenberg backends.

use crate::types::{GeoRadiusAssertion, LocusError, PixelEditAssertion};

/// Trait implemented by native (`locus-zk`) and WASM (`locus-wasm`) ZK verifiers.
pub trait ZkProofVerifier {
    /// Cryptographically verifies a `geo_radius` proof and confirms its public
    /// inputs match the assertion fields.
    fn verify_geo_radius(&self, assertion: &GeoRadiusAssertion) -> Result<(), LocusError>;

    /// Cryptographically verifies a `pixel_edit` proof and confirms its public
    /// inputs match the assertion fields.
    fn verify_pixel_edit(&self, assertion: &PixelEditAssertion) -> Result<(), LocusError>;

    /// Recomputes the BN254 Poseidon2 tile Merkle root `M_edit` directly from
    /// decoded pixels of the candidate output image using `crop_box` and `blur_mask`.
    fn compute_image_tile_root(
        &self,
        image_bytes: &[u8],
        blur_mask: &[bool; 16],
        crop_box: [u32; 4],
    ) -> Result<String, LocusError>;
}

/// Fail-closed default verifier that rejects every ZK proof when no backend is wired.
#[derive(Debug, Default, Clone, Copy)]
pub struct RejectAllZkVerifier;

impl ZkProofVerifier for RejectAllZkVerifier {
    fn verify_geo_radius(&self, _assertion: &GeoRadiusAssertion) -> Result<(), LocusError> {
        Err(LocusError::InvalidProof(
            "no ZK verifier backend configured (fail-closed)".to_string(),
        ))
    }

    fn verify_pixel_edit(&self, _assertion: &PixelEditAssertion) -> Result<(), LocusError> {
        Err(LocusError::InvalidProof(
            "no ZK verifier backend configured (fail-closed)".to_string(),
        ))
    }

    fn compute_image_tile_root(
        &self,
        _image_bytes: &[u8],
        _blur_mask: &[bool; 16],
        _crop_box: [u32; 4],
    ) -> Result<String, LocusError> {
        Err(LocusError::InvalidProof(
            "no tile Merkle backend configured (fail-closed)".to_string(),
        ))
    }
}

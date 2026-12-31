//! Canonical 64-byte location/time commitment (`A_raw` -> `H_a`) and witness JSON builder.

use locus_core::LocusError;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::ecef::{BiasedEcefPoint, EcefPoint};

/// Private location/time witness committed inside the initial C2PA claim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocationWitness {
    pub point: EcefPoint,
    pub captured_at_utc: u64,
    pub salt: [u8; 32],
}

impl LocationWitness {
    /// Encodes `[bx_be(8), by_be(8), bz_be(8), t_be(8), salt(32)]` matching
    /// `encode_a_raw` inside `circuits/geo_radius/src/main.nr` bit-for-bit.
    pub fn encode_a_raw(&self) -> Result<[u8; 64], LocusError> {
        let biased = self.point.to_biased()?;
        let mut raw = [0u8; 64];
        raw[0..8].copy_from_slice(&biased.bx.to_be_bytes());
        raw[8..16].copy_from_slice(&biased.by.to_be_bytes());
        raw[16..24].copy_from_slice(&biased.bz.to_be_bytes());
        raw[24..32].copy_from_slice(&self.captured_at_utc.to_be_bytes());
        raw[32..64].copy_from_slice(&self.salt);
        Ok(raw)
    }

    /// Computes FIPS 180-4 SHA-256 commitment `H_a` matching the `geo_radius` circuit.
    pub fn commitment_sha256(&self) -> Result<[u8; 32], LocusError> {
        let raw = self.encode_a_raw()?;
        let digest = Sha256::digest(raw);
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        Ok(out)
    }

    pub fn commitment_sha256_hex(&self) -> Result<String, LocusError> {
        Ok(hex::encode(self.commitment_sha256()?))
    }

    /// Builds JSON input object matching `circuits/geo_radius/src/main.nr`.
    pub fn to_circuit_input(
        &self,
        landmark: EcefPoint,
        radius_m: u64,
        t_min: u64,
        t_max: u64,
    ) -> Result<GeoRadiusWitnessInput, LocusError> {
        let p = self.point.to_biased()?;
        let l: BiasedEcefPoint = landmark.to_biased()?;
        let expected_hash = self.commitment_sha256()?;
        Ok(GeoRadiusWitnessInput {
            bx: p.bx.to_string(),
            by: p.by.to_string(),
            bz: p.bz.to_string(),
            t: self.captured_at_utc.to_string(),
            salt: self.salt.to_vec(),
            expected_hash: expected_hash.to_vec(),
            bx0: l.bx.to_string(),
            by0: l.by.to_string(),
            bz0: l.bz.to_string(),
            radius_m: radius_m.to_string(),
            t_min: t_min.to_string(),
            t_max: t_max.to_string(),
        })
    }
}

/// JSON-serializable input matching `circuits/geo_radius/src/main.nr` parameter names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeoRadiusWitnessInput {
    pub bx: String,
    pub by: String,
    pub bz: String,
    pub t: String,
    pub salt: Vec<u8>,
    pub expected_hash: Vec<u8>,
    pub bx0: String,
    pub by0: String,
    pub bz0: String,
    pub radius_m: String,
    pub t_min: String,
    pub t_max: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_encoding_length_and_hash_are_deterministic() {
        let w = LocationWitness {
            point: EcefPoint {
                x: 6_354_999,
                y: 830_000,
                z: 1_000_000,
            },
            captured_at_utc: 1_798_671_600,
            salt: [7u8; 32],
        };
        let raw = w.encode_a_raw().unwrap();
        assert_eq!(raw.len(), 64);
        assert_eq!(&raw[0..8], &16_354_999u64.to_be_bytes());
        assert_eq!(&raw[32..64], &[7u8; 32]);
        let h1 = w.commitment_sha256_hex().unwrap();
        let h2 = w.commitment_sha256_hex().unwrap();
        assert_eq!(h1, h2);
        assert_eq!(h1.len(), 64);
    }
}

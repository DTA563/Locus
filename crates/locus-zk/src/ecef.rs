//! Fixed-point integer WGS84-to-ECEF conversion and overflow-safe radius checks.
//!
//! All coordinates enter Noir circuits as biased unsigned integer meters:
//! `biased = ecef_m + ECEF_OFFSET_M`, keeping Earth coordinates strictly positive.

use locus_core::LocusError;
use serde::{Deserialize, Serialize};

/// Offset added to signed ECEF meters before entering the `geo_radius` circuit.
pub const ECEF_OFFSET_M: i64 = 10_000_000;
/// Maximum valid biased coordinate accepted by `geo_radius`.
pub const MAX_BIASED_COORD_M: u64 = 20_000_000;

/// Earth-Centered, Earth-Fixed (ECEF) point in signed integer meters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EcefPoint {
    pub x: i64,
    pub y: i64,
    pub z: i64,
}

/// Biased unsigned ECEF coordinates matching `circuits/geo_radius/src/main.nr`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BiasedEcefPoint {
    pub bx: u64,
    pub by: u64,
    pub bz: u64,
}

impl EcefPoint {
    /// Converts signed ECEF meters into biased unsigned meters validated to fit
    /// within the circuit bounds (`0..=20_000_000`).
    pub fn to_biased(self) -> Result<BiasedEcefPoint, LocusError> {
        let map_axis = |v: i64, name: &str| -> Result<u64, LocusError> {
            let biased = v
                .checked_add(ECEF_OFFSET_M)
                .ok_or_else(|| LocusError::InvalidInput(format!("{name} bias overflow")))?;
            if biased < 0 {
                return Err(LocusError::InvalidInput(format!(
                    "{name} out of supported range: {v}"
                )));
            }
            let u = biased as u64;
            if u > MAX_BIASED_COORD_M {
                return Err(LocusError::InvalidInput(format!(
                    "{name} exceeds MAX_BIASED_COORD_M: {u}"
                )));
            }
            Ok(u)
        };
        Ok(BiasedEcefPoint {
            bx: map_axis(self.x, "x")?,
            by: map_axis(self.y, "y")?,
            bz: map_axis(self.z, "z")?,
        })
    }
}

/// Converts WGS84 coordinates (microdegrees + altitude meters) to integer ECEF
/// meters. Floating-point trigonometry runs ONLY here in Rust, never inside Noir.
pub fn wgs84_microdeg_to_ecef(lat_microdeg: i64, lon_microdeg: i64, alt_m: i64) -> EcefPoint {
    const A: f64 = 6_378_137.0;
    const E2: f64 = 6.694_379_990_141_316e-3;

    let lat = (lat_microdeg as f64 / 1_000_000.0).to_radians();
    let lon = (lon_microdeg as f64 / 1_000_000.0).to_radians();
    let h = alt_m as f64;

    let sin_lat = lat.sin();
    let cos_lat = lat.cos();
    let sin_lon = lon.sin();
    let cos_lon = lon.cos();

    let n = A / (1.0 - E2 * sin_lat * sin_lat).sqrt();
    let x = ((n + h) * cos_lat * cos_lon).round() as i64;
    let y = ((n + h) * cos_lat * sin_lon).round() as i64;
    let z = ((n * (1.0 - E2) + h) * sin_lat).round() as i64;
    EcefPoint { x, y, z }
}

/// Checks whether `point` lies within `radius_m` meters of `landmark`
/// using exact overflow-safe integer squared Euclidean chord distance.
pub fn is_within_radius(
    point: EcefPoint,
    landmark: EcefPoint,
    radius_m: u64,
) -> Result<bool, LocusError> {
    let dx = i128::from(point.x) - i128::from(landmark.x);
    let dy = i128::from(point.y) - i128::from(landmark.y);
    let dz = i128::from(point.z) - i128::from(landmark.z);

    let dx2 = dx
        .checked_mul(dx)
        .ok_or_else(|| LocusError::InvalidInput("dx^2 overflow".to_string()))?;
    let dy2 = dy
        .checked_mul(dy)
        .ok_or_else(|| LocusError::InvalidInput("dy^2 overflow".to_string()))?;
    let dz2 = dz
        .checked_mul(dz)
        .ok_or_else(|| LocusError::InvalidInput("dz^2 overflow".to_string()))?;

    let dist_sq = dx2
        .checked_add(dy2)
        .and_then(|sum| sum.checked_add(dz2))
        .ok_or_else(|| LocusError::InvalidInput("distance squared overflow".to_string()))?;

    let r = i128::from(radius_m);
    let r_sq = r
        .checked_mul(r)
        .ok_or_else(|| LocusError::InvalidInput("radius^2 overflow".to_string()))?;

    Ok(dist_sq <= r_sq)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inside_radius_passes() {
        let landmark = EcefPoint {
            x: 6_350_000,
            y: 830_000,
            z: 1_000_000,
        };
        let point = EcefPoint {
            x: 6_354_999,
            y: 830_000,
            z: 1_000_000,
        };
        assert_eq!(is_within_radius(point, landmark, 5_000), Ok(true));
    }

    #[test]
    fn exact_radius_boundary_passes() {
        let landmark = EcefPoint {
            x: 6_350_000,
            y: 830_000,
            z: 1_000_000,
        };
        let point = EcefPoint {
            x: 6_355_000,
            y: 830_000,
            z: 1_000_000,
        };
        assert_eq!(is_within_radius(point, landmark, 5_000), Ok(true));
    }

    #[test]
    fn outside_radius_fails() {
        let landmark = EcefPoint {
            x: 6_350_000,
            y: 830_000,
            z: 1_000_000,
        };
        let point = EcefPoint {
            x: 6_355_001,
            y: 830_000,
            z: 1_000_000,
        };
        assert_eq!(is_within_radius(point, landmark, 5_000), Ok(false));
    }

    #[test]
    fn wgs84_abuja_maps_into_valid_biased_bounds() {
        // Gwarinpa, Abuja (~9.108N, 7.400E)
        let ecef = wgs84_microdeg_to_ecef(9_108_000, 7_400_000, 480);
        let biased = ecef.to_biased().unwrap();
        assert!(biased.bx <= MAX_BIASED_COORD_M);
        assert!(biased.by <= MAX_BIASED_COORD_M);
        assert!(biased.bz <= MAX_BIASED_COORD_M);
        assert!(ecef.x > 6_200_000 && ecef.x < 6_300_000);
    }
}

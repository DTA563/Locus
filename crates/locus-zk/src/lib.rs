//! Fixed-point integer geometry and ZK witness utilities for Locus.
//!
//! All coordinates are represented as integer ECEF meters to avoid
//! floating-point drift and match Noir circuit constraints exactly.

use locus_core::LocusError;

/// Earth-Centered, Earth-Fixed (ECEF) point in integer meters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EcefPoint {
    pub x: i64,
    pub y: i64,
    pub z: i64,
}

/// Checks whether `point` lies within `radius_m` meters of `landmark`
/// using exact overflow-safe integer squared Euclidean chord distance.
///
/// Zero floating-point arithmetic is used.
pub fn is_within_radius(point: EcefPoint, landmark: EcefPoint, radius_m: u64) -> Result<bool, LocusError> {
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
        let landmark = EcefPoint { x: 6_350_000, y: 830_000, z: 1_000_000 };
        let point = EcefPoint { x: 6_354_999, y: 830_000, z: 1_000_000 };
        assert_eq!(is_within_radius(point, landmark, 5_000), Ok(true));
    }

    #[test]
    fn exact_radius_boundary_passes() {
        let landmark = EcefPoint { x: 6_350_000, y: 830_000, z: 1_000_000 };
        let point = EcefPoint { x: 6_355_000, y: 830_000, z: 1_000_000 };
        assert_eq!(is_within_radius(point, landmark, 5_000), Ok(true));
    }

    #[test]
    fn outside_radius_fails() {
        let landmark = EcefPoint { x: 6_350_000, y: 830_000, z: 1_000_000 };
        let point = EcefPoint { x: 6_355_001, y: 830_000, z: 1_000_000 };
        assert_eq!(is_within_radius(point, landmark, 5_000), Ok(false));
    }
}

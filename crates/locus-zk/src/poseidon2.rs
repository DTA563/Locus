//! Pure-Rust BN254 Poseidon2 (`t = 4`) matching Noir v1.1.0's
//! `std::hash::poseidon2_permutation` bit-for-bit.

use ark_bn254::Fr;
use ark_ff::{BigInteger, PrimeField};

use crate::poseidon2_constants::{field_from_hex, POSEIDON2_CONFIG};

#[inline]
fn sbox_single(x: Fr) -> Fr {
    let s = x * x;
    s * s * x
}

fn sbox(state: &mut [Fr; 4]) {
    for elem in state.iter_mut() {
        *elem = sbox_single(*elem);
    }
}

fn add_round_constants(state: &mut [Fr; 4], round: usize) {
    let rc = &POSEIDON2_CONFIG.round_constant[round];
    for i in 0..4 {
        state[i] += rc[i];
    }
}

fn matrix_multiplication_4x4(input: &mut [Fr; 4]) {
    let t0 = input[0] + input[1];
    let t1 = input[2] + input[3];
    let mut t2 = input[1] + input[1];
    t2 += t1;
    let mut t3 = input[3] + input[3];
    t3 += t0;
    let mut t4 = t1 + t1;
    t4 += t4;
    t4 += t3;
    let mut t5 = t0 + t0;
    t5 += t5;
    t5 += t2;
    let t6 = t3 + t5;
    let t7 = t2 + t4;
    input[0] = t6;
    input[1] = t5;
    input[2] = t7;
    input[3] = t4;
}

fn internal_m_multiplication(input: &mut [Fr; 4]) {
    let sum = input[0] + input[1] + input[2] + input[3];
    for (val, diag) in input
        .iter_mut()
        .zip(POSEIDON2_CONFIG.internal_matrix_diagonal.iter())
    {
        *val = *val * *diag + sum;
    }
}

/// Computes the BN254 `t = 4` Poseidon2 permutation matching Noir v1.1.0.
pub fn poseidon2_permutation(inputs: [Fr; 4]) -> [Fr; 4] {
    let mut state = inputs;
    matrix_multiplication_4x4(&mut state);

    let rf_first = (POSEIDON2_CONFIG.rounds_f / 2) as usize;
    for r in 0..rf_first {
        add_round_constants(&mut state, r);
        sbox(&mut state);
        matrix_multiplication_4x4(&mut state);
    }

    let p_end = rf_first + POSEIDON2_CONFIG.rounds_p as usize;
    for r in rf_first..p_end {
        state[0] += POSEIDON2_CONFIG.round_constant[r][0];
        state[0] = sbox_single(state[0]);
        internal_m_multiplication(&mut state);
    }

    let num_rounds = (POSEIDON2_CONFIG.rounds_f + POSEIDON2_CONFIG.rounds_p) as usize;
    for r in p_end..num_rounds {
        add_round_constants(&mut state, r);
        sbox(&mut state);
        matrix_multiplication_4x4(&mut state);
    }
    state
}

/// Domain-separated 4-input Poseidon2 hash returning state lane 0.
pub fn poseidon2_hash4(a: Fr, b: Fr, c: Fr, d: Fr) -> Fr {
    poseidon2_permutation([a, b, c, d])[0]
}

/// Formats a BN254 `Fr` element as `0x`-prefixed 64-char lowercase hex matching Noir.
pub fn fr_to_hex(f: Fr) -> String {
    format!("0x{}", hex::encode(f.into_bigint().to_bytes_be()))
}

pub fn pack_rgb(rgb: [u32; 3]) -> Fr {
    Fr::from(rgb[0]) * Fr::from(65_536u64) + Fr::from(rgb[1]) * Fr::from(256u64) + Fr::from(rgb[2])
}

/// Unblurred tile leaf (`domain = 1`). Matches `circuits/pixel_edit/src/main.nr`.
pub fn orig_tile_leaf(tile_digest: Fr, rgb_packed: Fr) -> Fr {
    poseidon2_hash4(tile_digest, rgb_packed, Fr::from(1u64), Fr::from(0u64))
}

/// Blurred tile leaf (`domain = 3`). Matches `circuits/pixel_edit/src/main.nr`.
pub fn blurred_tile_leaf(rgb_packed: Fr) -> Fr {
    poseidon2_hash4(Fr::from(0u64), rgb_packed, Fr::from(3u64), Fr::from(0u64))
}

/// Internal binary Merkle node hash (`domain = 2`).
pub fn merkle_hash(left: Fr, right: Fr) -> Fr {
    poseidon2_hash4(left, right, Fr::from(2u64), Fr::from(0u64))
}

/// Computes the 16-leaf binary Poseidon2 Merkle root matching `circuits/pixel_edit`.
pub fn merkle_root_16(leaves: &[Fr; 16]) -> Fr {
    let mut l1 = [Fr::from(0u64); 8];
    for (slot, [left, right]) in l1.iter_mut().zip(leaves.as_chunks::<2>().0.iter()) {
        *slot = merkle_hash(*left, *right);
    }
    let mut l2 = [Fr::from(0u64); 4];
    for (slot, [left, right]) in l2.iter_mut().zip(l1.as_chunks::<2>().0.iter()) {
        *slot = merkle_hash(*left, *right);
    }
    let mut l3 = [Fr::from(0u64); 2];
    for (slot, [left, right]) in l3.iter_mut().zip(l2.as_chunks::<2>().0.iter()) {
        *slot = merkle_hash(*left, *right);
    }
    merkle_hash(l3[0], l3[1])
}

/// Helper re-export for tests constructing `Fr` from hex strings.
pub fn fr_from_hex_str(s: &str) -> Fr {
    field_from_hex(s.trim_start_matches("0x"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_noir_v1_1_golden_vector_1234() {
        let out = poseidon2_permutation([
            Fr::from(1u64),
            Fr::from(2u64),
            Fr::from(3u64),
            Fr::from(4u64),
        ]);
        let got: Vec<String> = out.into_iter().map(fr_to_hex).collect();
        let expected = vec![
            "0x224785a48a72c75e2cbb698143e71d5d41bd89a2b9a7185871e39a54ce5785b1",
            "0x225bb800db22c4f4b09ace45cb484d42b0dd7dfe8708ee26aacde6f2c1fb2cb8",
            "0x1180f4260e60b4264c987b503075ea8374b53ed06c5145f8c21c2aadb5087d21",
            "0x16c877b5b9c04d873218804ccbf65d0eeb12db447f66c9ca26fec380055df7e9",
        ];
        assert_eq!(got, expected);
    }

    #[test]
    fn matches_noir_v1_1_zero_vector() {
        let out = poseidon2_permutation([Fr::from(0u64); 4]);
        let expected = [
            "18DFB8DC9B82229CFF974EFEFC8DF78B1CE96D9D844236B496785C698BC6732E",
            "095C230D1D37A246E8D2D5A63B165FE0FADE040D442F61E25F0590E5FB76F839",
            "0BB9545846E1AFA4FA3C97414A60A20FC4949F537A68CCECA34C5CE71E28AA59",
            "18A4F34C9C6F99335FF7638B82AEED9018026618358873C982BBDDE265B2ED6D",
        ]
        .map(fr_from_hex_str);
        assert_eq!(out, expected);
    }
}

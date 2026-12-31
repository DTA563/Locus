//! Noir/Barretenberg UltraHonk prover and verifier bridge (`circuits/scripts/prove-verify.mjs`).
//!
//! All witness inputs and proof artifacts travel strictly over stdin/stdout pipes
//! so zero private witness bytes are ever written to temporary files on disk.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use locus_core::{bn254_fr_eq, GeoRadiusAssertion, LocusError, PixelEditAssertion, ZkProofVerifier};
use serde::{Deserialize, Serialize};

use crate::tiles::compute_edited_tile_root;
use crate::vk::verify_pinned_vk;

/// Proof artifact emitted by `circuits/scripts/prove-verify.mjs prove`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofArtifact {
    pub proof_hex: String,
    pub public_inputs: Vec<String>,
    pub vk_hex: String,
}

fn default_script_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("circuits")
        .join("scripts")
        .join("prove-verify.mjs")
}

/// Runs `node circuits/scripts/prove-verify.mjs prove <circuit>` over stdin/stdout.
pub fn prove_circuit<T: Serialize>(circuit: &str, input: &T) -> Result<ProofArtifact, LocusError> {
    let script = default_script_path();
    let json = serde_json::to_string(input)
        .map_err(|e| LocusError::InvalidInput(format!("serialize witness failed: {e}")))?;

    let mut child = Command::new("node")
        .arg(&script)
        .arg("prove")
        .arg(circuit)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| LocusError::InvalidProof(format!("failed to spawn node: {e}")))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(json.as_bytes())
            .map_err(|e| LocusError::InvalidProof(format!("failed to write witness to stdin: {e}")))?;
    } else {
        return Err(LocusError::InvalidProof(
            "failed to open prover stdin pipe".to_string(),
        ));
    }

    let output = child
        .wait_with_output()
        .map_err(|e| LocusError::InvalidProof(format!("failed waiting for prover: {e}")))?;

    if !output.status.success() {
        return Err(LocusError::InvalidProof(format!(
            "prover exited with status {} for {circuit}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }

    serde_json::from_slice(&output.stdout)
        .map_err(|e| LocusError::InvalidProof(format!("parse proof artifact failed: {e}")))
}

/// Verifier implementation backed by Node.js `@aztec/bb.js` UltraHonk WASM.
#[derive(Debug, Clone)]
pub struct NodeBbVerifier {
    script_path: PathBuf,
}

impl Default for NodeBbVerifier {
    fn default() -> Self {
        Self {
            script_path: default_script_path(),
        }
    }
}

impl NodeBbVerifier {
    pub fn new(script_path: impl AsRef<Path>) -> Self {
        Self {
            script_path: script_path.as_ref().to_path_buf(),
        }
    }

    fn verify_artifact(&self, circuit: &str, artifact: &ProofArtifact) -> Result<(), LocusError> {
        // Always enforce and substitute the pinned VK before spawning Barretenberg.
        let pinned_vk = verify_pinned_vk(circuit, &artifact.vk_hex)?;
        let pinned_artifact = ProofArtifact {
            proof_hex: artifact.proof_hex.clone(),
            public_inputs: artifact.public_inputs.clone(),
            vk_hex: pinned_vk.to_string(),
        };
        let json = serde_json::to_string(&pinned_artifact)
            .map_err(|e| LocusError::InvalidProof(format!("serialize artifact failed: {e}")))?;

        let mut child = Command::new("node")
            .arg(&self.script_path)
            .arg("verify")
            .arg(circuit)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| LocusError::InvalidProof(format!("failed to spawn node: {e}")))?;

        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(json.as_bytes()).map_err(|e| {
                LocusError::InvalidProof(format!("failed to write proof to stdin: {e}"))
            })?;
        } else {
            return Err(LocusError::InvalidProof(
                "failed to open verifier stdin pipe".to_string(),
            ));
        }

        let output = child
            .wait_with_output()
            .map_err(|e| LocusError::InvalidProof(format!("failed waiting for verifier: {e}")))?;

        if !output.status.success() {
            return Err(LocusError::InvalidProof(format!(
                "{circuit} UltraHonk verification failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }
        Ok(())
    }
}

fn parse_u64_hex_field(s: &str) -> Result<u64, LocusError> {
    let trimmed = s.trim().trim_start_matches("0x");
    u64::from_str_radix(trimmed, 16)
        .map_err(|e| LocusError::InvalidProof(format!("invalid public input field '{s}': {e}")))
}

impl ZkProofVerifier for NodeBbVerifier {
    fn verify_geo_radius(&self, assertion: &GeoRadiusAssertion) -> Result<(), LocusError> {
        // Check public inputs match assertion fields before verifying proof.
        // Order in circuits/geo_radius/src/main.nr:
        // [expected_hash(32), bx0, by0, bz0, radius_m, t_min, t_max] = 38 fields.
        if assertion.public_inputs.len() != 38 {
            return Err(LocusError::InvalidProof(format!(
                "expected 38 geo_radius public inputs, got {}",
                assertion.public_inputs.len()
            )));
        }
        let hash_bytes = hex::decode(&assertion.expected_hash_hex)
            .map_err(|e| LocusError::InvalidProof(format!("invalid expected_hash_hex: {e}")))?;
        if hash_bytes.len() != 32 {
            return Err(LocusError::InvalidProof(
                "expected_hash_hex must be 32 bytes".to_string(),
            ));
        }
        for (i, b) in hash_bytes.iter().enumerate() {
            let field_val = parse_u64_hex_field(&assertion.public_inputs[i])?;
            if field_val != u64::from(*b) {
                return Err(LocusError::ProofHashMismatch(format!(
                    "public input byte {i} does not match assertion expected_hash_hex"
                )));
            }
        }
        if parse_u64_hex_field(&assertion.public_inputs[32])? != assertion.bx0
            || parse_u64_hex_field(&assertion.public_inputs[33])? != assertion.by0
            || parse_u64_hex_field(&assertion.public_inputs[34])? != assertion.bz0
            || parse_u64_hex_field(&assertion.public_inputs[35])? != assertion.radius_m
            || parse_u64_hex_field(&assertion.public_inputs[36])? != assertion.t_min
            || parse_u64_hex_field(&assertion.public_inputs[37])? != assertion.t_max
        {
            return Err(LocusError::InvalidProof(
                "geo_radius public input parameters do not match assertion".to_string(),
            ));
        }

        self.verify_artifact(
            "geo_radius",
            &ProofArtifact {
                proof_hex: assertion.proof_hex.clone(),
                public_inputs: assertion.public_inputs.clone(),
                vk_hex: assertion.vk_hex.clone(),
            },
        )
    }

    fn verify_pixel_edit(&self, assertion: &PixelEditAssertion) -> Result<(), LocusError> {
        // Order in circuits/pixel_edit/src/main.nr:
        // [orig_root, edit_root, crop_x1, crop_y1, crop_x2, crop_y2, blur_mask(16)] = 22 fields.
        if assertion.public_inputs.len() != 22 {
            return Err(LocusError::InvalidProof(format!(
                "expected 22 pixel_edit public inputs, got {}",
                assertion.public_inputs.len()
            )));
        }
        if !bn254_fr_eq(&assertion.public_inputs[0], &assertion.orig_root)?
            || !bn254_fr_eq(&assertion.public_inputs[1], &assertion.edit_root)?
        {
            return Err(LocusError::ProofHashMismatch(
                "pixel_edit public root inputs do not match assertion".to_string(),
            ));
        }
        for i in 0..4 {
            if parse_u64_hex_field(&assertion.public_inputs[2 + i])?
                != u64::from(assertion.crop_box[i])
            {
                return Err(LocusError::InvalidProof(
                    "pixel_edit crop_box mismatch".to_string(),
                ));
            }
        }
        for i in 0..16 {
            let expected = if assertion.blur_mask[i] { 1 } else { 0 };
            if parse_u64_hex_field(&assertion.public_inputs[6 + i])? != expected {
                return Err(LocusError::InvalidProof(
                    "pixel_edit blur_mask mismatch".to_string(),
                ));
            }
        }

        self.verify_artifact(
            "pixel_edit",
            &ProofArtifact {
                proof_hex: assertion.proof_hex.clone(),
                public_inputs: assertion.public_inputs.clone(),
                vk_hex: assertion.vk_hex.clone(),
            },
        )
    }

    fn compute_image_tile_root(
        &self,
        image_bytes: &[u8],
        blur_mask: &[bool; 16],
        crop_box: [u32; 4],
    ) -> Result<String, LocusError> {
        compute_edited_tile_root(image_bytes, blur_mask, crop_box)
    }
}

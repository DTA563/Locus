//! Android Key Attestation (OID 1.3.6.1.4.1.11129.2.1.17) and Play Integrity verifier.

use std::str::FromStr;

use async_trait::async_trait;
use base64::engine::general_purpose::{STANDARD as BASE64_STD, URL_SAFE_NO_PAD};
use base64::Engine;
use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
use serde::Deserialize;
use subtle::ConstantTimeEq;
use time::OffsetDateTime;
use x509_parser::oid_registry::Oid;
use x509_parser::prelude::FromDer;
use x509_parser::prelude::X509Certificate;

use crate::attest::{
    der_to_u64, extract_and_bind_p256_spki, read_der_element, verify_x509_chain_to_pinned_roots,
    VerifiedAttestation,
};
use crate::error::ApiError;
use crate::types::{AndroidAttestationPayload, Platform};

/// Android Key Attestation extension OID: `1.3.6.1.4.1.11129.2.1.17`.
pub const ANDROID_KEY_ATTESTATION_OID: &str = "1.3.6.1.4.1.11129.2.1.17";

/// Security level enum values in Android `KeyDescription`.
pub const SECURITY_LEVEL_SOFTWARE: u64 = 0;
pub const SECURITY_LEVEL_TEE: u64 = 1;
pub const SECURITY_LEVEL_STRONGBOX: u64 = 2;

/// Verified boot state enum values in Android `RootOfTrust`.
pub const VERIFIED_BOOT_VERIFIED: u64 = 0;

/// Android KeyMint/Keymaster `KeyOrigin::GENERATED` enum value (`0`).
/// Imported, derived, or unknown keys MUST be rejected.
pub const KEY_ORIGIN_GENERATED: u64 = 0;

/// Context-specific tag for `origin` in `AuthorizationList`.
const TAG_ORIGIN: u64 = 702;

/// Context-specific tag for `rootOfTrust` in `AuthorizationList`.
const TAG_ROOT_OF_TRUST: u64 = 704;

/// Decoded Play Integrity verdict claims verified off-device.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlayIntegrityClaims {
    pub request_details: RequestDetails,
    pub app_integrity: AppIntegrity,
    pub device_integrity: DeviceIntegrity,
    #[serde(default)]
    pub environment_details: Option<EnvironmentDetails>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RequestDetails {
    pub request_package_name: String,
    pub nonce: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppIntegrity {
    pub app_recognition_verdict: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceIntegrity {
    pub device_recognition_verdict: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnvironmentDetails {
    #[serde(default)]
    pub mock_location_detected: Option<bool>,
}

/// Pluggable off-device Play Integrity token verifier.
#[async_trait]
pub trait PlayIntegrityVerifier: Send + Sync {
    async fn verify_token(
        &self,
        token: &str,
        expected_package_name: &str,
        expected_nonce: &[u8],
    ) -> Result<(), ApiError>;
}

/// Verifies compact ES256 JWS Play Integrity tokens signed by a pinned P-256 public key.
///
/// Enforces:
/// - valid JWS structure with `alg == "ES256"`
/// - valid ECDSA P-256 signature over `header_b64.payload_b64`
/// - `requestDetails.requestPackageName == expected_package_name`
/// - `requestDetails.nonce == base64url(expected_nonce)`
/// - `appIntegrity.appRecognitionVerdict == "PLAY_RECOGNIZED"`
/// - `deviceIntegrity.deviceRecognitionVerdict` contains `MEETS_STRONG_INTEGRITY` or `MEETS_DEVICE_INTEGRITY`
/// - `environmentDetails.mockLocationDetected != true`
#[derive(Clone)]
pub struct Es256PlayIntegrityVerifier {
    verifying_key: VerifyingKey,
}

impl Es256PlayIntegrityVerifier {
    pub fn new(verifying_key: VerifyingKey) -> Self {
        Self { verifying_key }
    }
}

#[async_trait]
impl PlayIntegrityVerifier for Es256PlayIntegrityVerifier {
    async fn verify_token(
        &self,
        token: &str,
        expected_package_name: &str,
        expected_nonce: &[u8],
    ) -> Result<(), ApiError> {
        if token.trim().is_empty() {
            return Err(ApiError::AttestationRejected(
                "missing Play Integrity token".to_string(),
            ));
        }
        let mut parts = token.trim().split('.');
        let (Some(header_b64), Some(payload_b64), Some(sig_b64), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(ApiError::AttestationRejected(
                "malformed Play Integrity JWS".to_string(),
            ));
        };

        let header_bytes = URL_SAFE_NO_PAD.decode(header_b64).map_err(|_| {
            ApiError::AttestationRejected("invalid Play Integrity JWS header".to_string())
        })?;
        #[derive(Deserialize)]
        struct JwsHeader {
            alg: String,
        }
        let header: JwsHeader = serde_json::from_slice(&header_bytes).map_err(|_| {
            ApiError::AttestationRejected("invalid Play Integrity JWS header JSON".to_string())
        })?;
        if header.alg != "ES256" {
            return Err(ApiError::AttestationRejected(
                "unsupported Play Integrity JWS algorithm".to_string(),
            ));
        }

        let sig_bytes = URL_SAFE_NO_PAD.decode(sig_b64).map_err(|_| {
            ApiError::AttestationRejected("invalid Play Integrity JWS signature encoding".to_string())
        })?;
        let signature = Signature::from_slice(&sig_bytes).map_err(|_| {
            ApiError::AttestationRejected("invalid Play Integrity JWS signature".to_string())
        })?;
        let signing_input = format!("{header_b64}.{payload_b64}");
        self.verifying_key
            .verify(signing_input.as_bytes(), &signature)
            .map_err(|_| {
                ApiError::AttestationRejected(
                    "Play Integrity JWS signature verification failed".to_string(),
                )
            })?;

        let payload_bytes = URL_SAFE_NO_PAD.decode(payload_b64).map_err(|_| {
            ApiError::AttestationRejected("invalid Play Integrity JWS payload".to_string())
        })?;
        let claims: PlayIntegrityClaims = serde_json::from_slice(&payload_bytes).map_err(|_| {
            ApiError::AttestationRejected("invalid Play Integrity payload JSON".to_string())
        })?;

        if claims.request_details.request_package_name != expected_package_name {
            return Err(ApiError::AttestationRejected(
                "Play Integrity package name mismatch".to_string(),
            ));
        }

        let expected_nonce_b64 = URL_SAFE_NO_PAD.encode(expected_nonce);
        if claims.request_details.nonce.len() != expected_nonce_b64.len()
            || claims
                .request_details
                .nonce
                .as_bytes()
                .ct_eq(expected_nonce_b64.as_bytes())
                .unwrap_u8()
                != 1
        {
            return Err(ApiError::AttestationRejected(
                "Play Integrity nonce mismatch".to_string(),
            ));
        }

        if claims.app_integrity.app_recognition_verdict != "PLAY_RECOGNIZED" {
            return Err(ApiError::AttestationRejected(
                "Play Integrity app recognition verdict rejected".to_string(),
            ));
        }

        let device_ok = claims
            .device_integrity
            .device_recognition_verdict
            .iter()
            .any(|v| v == "MEETS_STRONG_INTEGRITY" || v == "MEETS_DEVICE_INTEGRITY");
        if !device_ok {
            return Err(ApiError::AttestationRejected(
                "Play Integrity device verdict does not meet hardware integrity".to_string(),
            ));
        }

        // Note: native Google Play Integrity omits mockLocationDetected; on-device
        // Location.isMock() / CLLocationSourceInformation.isSimulatedBySoftware checks
        // remain mandatory alongside server-side verdict enforcement.
        if claims
            .environment_details
            .as_ref()
            .and_then(|e| e.mock_location_detected)
            .unwrap_or(false)
        {
            return Err(ApiError::AttestationRejected(
                "mock location detected in Play Integrity verdict".to_string(),
            ));
        }

        Ok(())
    }
}

/// Parsed fields of interest from Android `KeyDescription`.
#[derive(Debug, Clone)]
pub struct ParsedKeyDescription {
    pub attestation_security_level: u64,
    pub keymaster_security_level: u64,
    pub attestation_challenge: Vec<u8>,
    pub key_origin: u64,
    pub device_locked: bool,
    pub verified_boot_state: u64,
}

/// Parses the Android Key Attestation ASN.1 extension (`1.3.6.1.4.1.11129.2.1.17`).
pub fn parse_key_description(ext_der: &[u8]) -> Result<ParsedKeyDescription, ApiError> {
    let seq = read_der_element(ext_der)?;
    if seq.class != 0 || !seq.constructed || seq.tag_number != 16 {
        return Err(ApiError::AttestationRejected(
            "Android KeyDescription must be a SEQUENCE".to_string(),
        ));
    }
    if !seq.rest.is_empty() {
        return Err(ApiError::AttestationRejected(
            "trailing bytes after Android KeyDescription".to_string(),
        ));
    }

    let _attestation_version = read_der_element(seq.value)?;
    let att_sec = read_der_element(_attestation_version.rest)?;
    if att_sec.class != 0 || att_sec.tag_number != 10 {
        return Err(ApiError::AttestationRejected(
            "attestationSecurityLevel must be ENUMERATED".to_string(),
        ));
    }
    let attestation_security_level = der_to_u64(att_sec.value)?;

    let _keymaster_version = read_der_element(att_sec.rest)?;
    let km_sec = read_der_element(_keymaster_version.rest)?;
    if km_sec.class != 0 || km_sec.tag_number != 10 {
        return Err(ApiError::AttestationRejected(
            "keymasterSecurityLevel must be ENUMERATED".to_string(),
        ));
    }
    let keymaster_security_level = der_to_u64(km_sec.value)?;

    let challenge = read_der_element(km_sec.rest)?;
    if challenge.class != 0 || challenge.tag_number != 4 {
        return Err(ApiError::AttestationRejected(
            "attestationChallenge must be OCTET STRING".to_string(),
        ));
    }
    let attestation_challenge = challenge.value.to_vec();

    let unique_id = read_der_element(challenge.rest)?;
    if unique_id.class != 0 || unique_id.tag_number != 4 {
        return Err(ApiError::AttestationRejected(
            "uniqueId must be OCTET STRING".to_string(),
        ));
    }

    let software_enforced = read_der_element(unique_id.rest)?;
    if software_enforced.class != 0 || !software_enforced.constructed || software_enforced.tag_number != 16 {
        return Err(ApiError::AttestationRejected(
            "softwareEnforced must be SEQUENCE".to_string(),
        ));
    }

    let tee_enforced = read_der_element(software_enforced.rest)?;
    if tee_enforced.class != 0 || !tee_enforced.constructed || tee_enforced.tag_number != 16 {
        return Err(ApiError::AttestationRejected(
            "teeEnforced must be SEQUENCE".to_string(),
        ));
    }
    if !tee_enforced.rest.is_empty() {
        return Err(ApiError::AttestationRejected(
            "unexpected trailing fields in KeyDescription".to_string(),
        ));
    }

    // origin [702] and rootOfTrust [704] MUST come from teeEnforced (never softwareEnforced),
    // and duplicate entries MUST be rejected.
    let (key_origin, device_locked, verified_boot_state) =
        parse_tee_enforced_auth_list(tee_enforced.value)?;

    Ok(ParsedKeyDescription {
        attestation_security_level,
        keymaster_security_level,
        attestation_challenge,
        key_origin,
        device_locked,
        verified_boot_state,
    })
}

fn parse_tee_enforced_auth_list(mut cursor: &[u8]) -> Result<(u64, bool, u64), ApiError> {
    let mut origin: Option<u64> = None;
    let mut root_of_trust: Option<(bool, u64)> = None;

    while !cursor.is_empty() {
        let elem = read_der_element(cursor)?;
        cursor = elem.rest;
        if elem.class == 2 && elem.constructed && elem.tag_number == TAG_ORIGIN {
            if origin.is_some() {
                return Err(ApiError::AttestationRejected(
                    "duplicate origin [702] tag in teeEnforced".to_string(),
                ));
            }
            let int_elem = read_der_element(elem.value)?;
            if int_elem.class != 0 || int_elem.tag_number != 2 || !int_elem.rest.is_empty() {
                return Err(ApiError::AttestationRejected(
                    "origin [702] must be an INTEGER".to_string(),
                ));
            }
            origin = Some(der_to_u64(int_elem.value)?);
        } else if elem.class == 2 && elem.constructed && elem.tag_number == TAG_ROOT_OF_TRUST {
            if root_of_trust.is_some() {
                return Err(ApiError::AttestationRejected(
                    "duplicate rootOfTrust [704] tag in teeEnforced".to_string(),
                ));
            }
            let rot = read_der_element(elem.value)?;
            if rot.class != 0 || !rot.constructed || rot.tag_number != 16 || !rot.rest.is_empty() {
                return Err(ApiError::AttestationRejected(
                    "rootOfTrust must be a SEQUENCE".to_string(),
                ));
            }
            let boot_key = read_der_element(rot.value)?;
            if boot_key.class != 0 || boot_key.tag_number != 4 {
                return Err(ApiError::AttestationRejected(
                    "verifiedBootKey must be OCTET STRING".to_string(),
                ));
            }
            let locked = read_der_element(boot_key.rest)?;
            if locked.class != 0 || locked.tag_number != 1 || locked.value.len() != 1 {
                return Err(ApiError::AttestationRejected(
                    "deviceLocked must be a 1-byte BOOLEAN".to_string(),
                ));
            }
            let device_locked = locked.value[0] != 0;

            let boot_state = read_der_element(locked.rest)?;
            if boot_state.class != 0 || boot_state.tag_number != 10 {
                return Err(ApiError::AttestationRejected(
                    "verifiedBootState must be ENUMERATED".to_string(),
                ));
            }
            let verified_boot_state = der_to_u64(boot_state.value)?;
            root_of_trust = Some((device_locked, verified_boot_state));
        }
    }

    let key_origin = origin.ok_or_else(|| {
        ApiError::AttestationRejected("origin [702] missing from teeEnforced".to_string())
    })?;
    let (device_locked, verified_boot_state) = root_of_trust.ok_or_else(|| {
        ApiError::AttestationRejected("rootOfTrust [704] missing from teeEnforced".to_string())
    })?;
    Ok((key_origin, device_locked, verified_boot_state))
}

/// Strictly verifies an Android Key Attestation enrollment payload off-device.
pub async fn verify_android_attestation(
    payload: &AndroidAttestationPayload,
    expected_nonce: &[u8],
    pinned_google_roots_der: &[Vec<u8>],
    expected_package_name: &str,
    play_integrity_verifier: &dyn PlayIntegrityVerifier,
    now_utc: OffsetDateTime,
) -> Result<VerifiedAttestation, ApiError> {
    if payload.location_is_mock.unwrap_or(false) {
        return Err(ApiError::AttestationRejected(
            "mock location flag rejected".to_string(),
        ));
    }

    let mut chain_der = Vec::with_capacity(payload.cert_chain_der_b64.len());
    for (idx, b64) in payload.cert_chain_der_b64.iter().enumerate() {
        let der = BASE64_STD.decode(b64.trim()).map_err(|e| {
            ApiError::BadRequest(format!("invalid base64 in cert_chain_der_b64[{idx}]: {e}"))
        })?;
        chain_der.push(der);
    }

    verify_x509_chain_to_pinned_roots(&chain_der, pinned_google_roots_der, now_utc)?;

    let leaf_der = &chain_der[0];
    let (_, leaf_cert) = X509Certificate::from_der(leaf_der)
        .map_err(|e| ApiError::AttestationRejected(format!("invalid Android leaf cert: {e}")))?;

    let target_oid = Oid::from_str(ANDROID_KEY_ATTESTATION_OID).map_err(|e| {
        ApiError::Ca(format!("invalid Android attestation OID constant: {e}"))
    })?;
    let ext = leaf_cert
        .get_extension_unique(&target_oid)
        .map_err(|e| ApiError::AttestationRejected(format!("duplicate/invalid extension: {e}")))?
        .ok_or_else(|| {
            ApiError::AttestationRejected(
                "missing Android Key Attestation extension (1.3.6.1.4.1.11129.2.1.17)".to_string(),
            )
        })?;

    let desc = parse_key_description(ext.value)?;

    // Challenge binding (constant-time).
    if desc.attestation_challenge.len() != expected_nonce.len()
        || desc
            .attestation_challenge
            .ct_eq(expected_nonce)
            .unwrap_u8()
            != 1
    {
        return Err(ApiError::AttestationRejected(
            "Android attestationChallenge does not match server nonce".to_string(),
        ));
    }

    // Hardware security level enforcement: StrongBox or TEE only (reject Software).
    let platform = match (desc.attestation_security_level, desc.keymaster_security_level) {
        (SECURITY_LEVEL_STRONGBOX, SECURITY_LEVEL_STRONGBOX) => Platform::AndroidStrongbox,
        (SECURITY_LEVEL_TEE, SECURITY_LEVEL_TEE)
        | (SECURITY_LEVEL_STRONGBOX, SECURITY_LEVEL_TEE)
        | (SECURITY_LEVEL_TEE, SECURITY_LEVEL_STRONGBOX) => Platform::AndroidTee,
        (SECURITY_LEVEL_SOFTWARE, _) | (_, SECURITY_LEVEL_SOFTWARE) => {
            return Err(ApiError::AttestationRejected(
                "software-only Android key rejected; StrongBox or TEE required".to_string(),
            ));
        }
        _ => {
            return Err(ApiError::AttestationRejected(
                "unknown Android security level rejected".to_string(),
            ));
        }
    };

    if desc.key_origin != KEY_ORIGIN_GENERATED {
        return Err(ApiError::AttestationRejected(format!(
            "imported or non-generated Android key rejected (origin={})",
            desc.key_origin
        )));
    }

    if !desc.device_locked {
        return Err(ApiError::AttestationRejected(
            "unlocked bootloader rejected (rootOfTrust.deviceLocked == false)".to_string(),
        ));
    }

    if desc.verified_boot_state != VERIFIED_BOOT_VERIFIED {
        return Err(ApiError::AttestationRejected(format!(
            "unverified boot state rejected (verifiedBootState={})",
            desc.verified_boot_state
        )));
    }

    // Verify Play Integrity verdict off-device.
    play_integrity_verifier
        .verify_token(
            &payload.play_integrity_token,
            expected_package_name,
            expected_nonce,
        )
        .await?;

    let (device_spki_der, device_uncompressed_point) =
        extract_and_bind_p256_spki(leaf_der, payload.signing_public_key_spki_b64.as_deref())?;

    Ok(VerifiedAttestation {
        platform,
        device_spki_der,
        device_uncompressed_point,
    })
}

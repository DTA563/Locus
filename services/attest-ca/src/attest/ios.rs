//! Apple App Attest CBOR attestation object verifier (OID 1.2.840.113635.100.8.2).

use std::str::FromStr;

use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use ciborium::Value;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use time::OffsetDateTime;
use x509_parser::oid_registry::Oid;
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::attest::{
    extract_and_bind_p256_spki, read_der_element, verify_x509_chain_to_pinned_roots,
    VerifiedAttestation,
};
use crate::config::{APPLE_AAGUID_DEVELOPMENT, APPLE_AAGUID_PRODUCTION};
use crate::error::ApiError;
use crate::types::{IosAttestationPayload, Platform};

/// Apple App Attest nonce extension OID: `1.2.840.113635.100.8.2`.
pub const APPLE_APP_ATTEST_NONCE_OID: &str = "1.2.840.113635.100.8.2";

/// Authenticator data flag bit indicating attested credential data is present (bit 6).
const AUTH_DATA_FLAG_AT: u8 = 0x40;

fn map_lookup<'a>(entries: &'a [(Value, Value)], key: &str) -> Option<&'a Value> {
    entries.iter().find_map(|(k, v)| match k {
        Value::Text(s) if s == key => Some(v),
        _ => None,
    })
}

/// Parses Apple's App Attest nonce extension value:
/// `SEQUENCE { [1] EXPLICIT OCTET STRING }`.
fn parse_apple_nonce_extension(ext_der: &[u8]) -> Result<Vec<u8>, ApiError> {
    let seq = read_der_element(ext_der)?;
    if seq.class != 0 || !seq.constructed || seq.tag_number != 16 || !seq.rest.is_empty() {
        return Err(ApiError::AttestationRejected(
            "Apple App Attest nonce extension must be a SEQUENCE".to_string(),
        ));
    }
    let tagged = read_der_element(seq.value)?;
    if tagged.class != 2 || !tagged.constructed || tagged.tag_number != 1 || !tagged.rest.is_empty()
    {
        return Err(ApiError::AttestationRejected(
            "Apple App Attest nonce extension missing [1] wrapper".to_string(),
        ));
    }
    let octet = read_der_element(tagged.value)?;
    if octet.class != 0 || octet.tag_number != 4 || !octet.rest.is_empty() {
        return Err(ApiError::AttestationRejected(
            "Apple App Attest nonce must be an OCTET STRING".to_string(),
        ));
    }
    Ok(octet.value.to_vec())
}

/// Verifies an Apple App Attest CBOR enrollment payload strictly off-device.
pub fn verify_ios_attestation(
    payload: &IosAttestationPayload,
    expected_challenge_nonce: &[u8],
    pinned_apple_roots_der: &[Vec<u8>],
    ios_app_id: &str,
    allow_dev_aaguid: bool,
    now_utc: OffsetDateTime,
) -> Result<VerifiedAttestation, ApiError> {
    if payload.is_simulated_location.unwrap_or(false) {
        return Err(ApiError::AttestationRejected(
            "simulated location flag rejected".to_string(),
        ));
    }

    let cbor_bytes = BASE64_STD
        .decode(payload.attestation_object_b64.trim())
        .map_err(|e| ApiError::BadRequest(format!("invalid attestation_object_b64: {e}")))?;

    let root: Value = ciborium::de::from_reader(cbor_bytes.as_slice()).map_err(|e| {
        ApiError::AttestationRejected(format!("invalid iOS App Attest CBOR object: {e}"))
    })?;
    let Value::Map(top_map) = root else {
        return Err(ApiError::AttestationRejected(
            "App Attest object must be a CBOR map".to_string(),
        ));
    };

    // 1. fmt MUST be "apple-appattest".
    match map_lookup(&top_map, "fmt") {
        Some(Value::Text(fmt)) if fmt == "apple-appattest" => {}
        _ => {
            return Err(ApiError::AttestationRejected(
                "App Attest fmt must equal 'apple-appattest'".to_string(),
            ));
        }
    }

    // 2. attStmt.x5c MUST be a non-empty array of DER certificates.
    let Some(Value::Map(att_stmt)) = map_lookup(&top_map, "attStmt") else {
        return Err(ApiError::AttestationRejected(
            "App Attest missing attStmt map".to_string(),
        ));
    };
    let Some(Value::Array(x5c_vals)) = map_lookup(att_stmt, "x5c") else {
        return Err(ApiError::AttestationRejected(
            "App Attest missing attStmt.x5c array".to_string(),
        ));
    };
    if x5c_vals.is_empty() {
        return Err(ApiError::AttestationRejected(
            "App Attest attStmt.x5c is empty".to_string(),
        ));
    }
    let mut x5c_der = Vec::with_capacity(x5c_vals.len());
    for (idx, val) in x5c_vals.iter().enumerate() {
        let Value::Bytes(cert_bytes) = val else {
            return Err(ApiError::AttestationRejected(format!(
                "attStmt.x5c[{idx}] is not a byte string"
            )));
        };
        x5c_der.push(cert_bytes.clone());
    }

    // 3. authData MUST be a byte string with base header + attested credential data.
    let Some(Value::Bytes(auth_data)) = map_lookup(&top_map, "authData") else {
        return Err(ApiError::AttestationRejected(
            "App Attest missing authData bytes".to_string(),
        ));
    };
    if auth_data.len() < 55 {
        return Err(ApiError::AttestationRejected(
            "App Attest authData truncated".to_string(),
        ));
    }

    // 4. Verify x5c certificate chain anchors to pinned Apple App Attest Root CA.
    verify_x509_chain_to_pinned_roots(&x5c_der, pinned_apple_roots_der, now_utc)?;

    // 5. Verify nonce extension (OID 1.2.840.113635.100.8.2) equals
    //    SHA256(authData || SHA256(challenge_nonce)).
    let client_data_hash = Sha256::digest(expected_challenge_nonce);
    let mut nonce_hasher = Sha256::new();
    nonce_hasher.update(auth_data);
    nonce_hasher.update(client_data_hash);
    let expected_apple_nonce: [u8; 32] = nonce_hasher.finalize().into();

    let leaf_der = &x5c_der[0];
    let (_, leaf_cert) = X509Certificate::from_der(leaf_der)
        .map_err(|e| ApiError::AttestationRejected(format!("invalid App Attest leaf cert: {e}")))?;
    let nonce_oid = Oid::from_str(APPLE_APP_ATTEST_NONCE_OID)
        .map_err(|e| ApiError::Ca(format!("invalid Apple nonce OID constant: {e}")))?;
    let ext = leaf_cert
        .get_extension_unique(&nonce_oid)
        .map_err(|e| ApiError::AttestationRejected(format!("duplicate/invalid extension: {e}")))?
        .ok_or_else(|| {
            ApiError::AttestationRejected(
                "missing Apple App Attest nonce extension (1.2.840.113635.100.8.2)".to_string(),
            )
        })?;
    let cert_nonce = parse_apple_nonce_extension(ext.value)?;
    if cert_nonce.len() != 32 || cert_nonce.ct_eq(&expected_apple_nonce).unwrap_u8() != 1 {
        return Err(ApiError::AttestationRejected(
            "Apple App Attest nonce mismatch".to_string(),
        ));
    }

    // 6. Verify rpIdHash == SHA256(ios_app_id).
    let expected_rp_id_hash: [u8; 32] = Sha256::digest(ios_app_id.as_bytes()).into();
    if auth_data[0..32].ct_eq(&expected_rp_id_hash).unwrap_u8() != 1 {
        return Err(ApiError::AttestationRejected(
            "Apple App Attest rpIdHash mismatch".to_string(),
        ));
    }

    // 7. Verify attested credential flag and signCount == 0.
    let flags = auth_data[32];
    if (flags & AUTH_DATA_FLAG_AT) == 0 {
        return Err(ApiError::AttestationRejected(
            "App Attest authData missing AT (attested credential data) flag".to_string(),
        ));
    }
    let sign_count = u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]);
    if sign_count != 0 {
        return Err(ApiError::AttestationRejected(format!(
            "App Attest signCount must be 0 on initial enrollment (got {sign_count})"
        )));
    }

    // 8. Verify AAGUID matches Apple App Attest production (or dev when explicitly enabled).
    let aaguid = &auth_data[37..53];
    let prod_ok = aaguid.ct_eq(&APPLE_AAGUID_PRODUCTION).unwrap_u8() == 1;
    let dev_ok = allow_dev_aaguid && aaguid.ct_eq(&APPLE_AAGUID_DEVELOPMENT).unwrap_u8() == 1;
    if !prod_ok && !dev_ok {
        return Err(ApiError::AttestationRejected(
            "Apple App Attest AAGUID not permitted".to_string(),
        ));
    }

    // 9. Extract credential public key from leaf cert and verify credentialId binding.
    let (device_spki_der, device_uncompressed_point) =
        extract_and_bind_p256_spki(leaf_der, payload.signing_public_key_spki_b64.as_deref())?;

    let cred_id_len = usize::from(u16::from_be_bytes([auth_data[53], auth_data[54]]));
    let cred_id_end = 55usize
        .checked_add(cred_id_len)
        .ok_or_else(|| ApiError::AttestationRejected("credentialId length overflow".to_string()))?;
    if auth_data.len() < cred_id_end {
        return Err(ApiError::AttestationRejected(
            "App Attest authData truncated inside credentialId".to_string(),
        ));
    }
    let cred_id = &auth_data[55..cred_id_end];
    let expected_key_id: [u8; 32] = Sha256::digest(&device_uncompressed_point).into();
    if cred_id.len() != 32 || cred_id.ct_eq(&expected_key_id).unwrap_u8() != 1 {
        return Err(ApiError::AttestationRejected(
            "App Attest credentialId does not match leaf certificate public key".to_string(),
        ));
    }

    if let Some(key_id_b64) = payload.key_id_b64.as_deref() {
        let supplied_key_id = BASE64_STD
            .decode(key_id_b64.trim())
            .map_err(|e| ApiError::BadRequest(format!("invalid key_id_b64: {e}")))?;
        if supplied_key_id.len() != 32 || supplied_key_id.ct_eq(&expected_key_id).unwrap_u8() != 1
        {
            return Err(ApiError::AttestationRejected(
                "submitted key_id does not match attested credentialId".to_string(),
            ));
        }
    }

    // If trailing bytes contain a COSE_Key CBOR map, verify P-256 x/y coordinates match leaf cert.
    let trailing = &auth_data[cred_id_end..];
    if !trailing.is_empty() {
        verify_optional_cose_key_matches_point(trailing, &device_uncompressed_point)?;
    }

    Ok(VerifiedAttestation {
        platform: Platform::IosAppAttest,
        device_spki_der,
        device_uncompressed_point,
    })
}

fn verify_optional_cose_key_matches_point(
    cose_bytes: &[u8],
    uncompressed_point: &[u8],
) -> Result<(), ApiError> {
    let val: Value = ciborium::de::from_reader(cose_bytes).map_err(|e| {
        ApiError::AttestationRejected(format!("invalid COSE_Key in authData: {e}"))
    })?;
    let Value::Map(entries) = val else {
        return Err(ApiError::AttestationRejected(
            "COSE_Key in authData must be a CBOR map".to_string(),
        ));
    };
    let int_lookup = |target: i128| -> Option<&Value> {
        entries.iter().find_map(|(k, v)| match k {
            Value::Integer(i) if i128::from(*i) == target => Some(v),
            _ => None,
        })
    };
    // kty (1) == EC2 (2), crv (-1) == P-256 (1), x (-2), y (-3)
    match int_lookup(1) {
        Some(Value::Integer(i)) if i128::from(*i) == 2 => {}
        _ => {
            return Err(ApiError::AttestationRejected(
                "COSE_Key kty must be EC2 (2)".to_string(),
            ));
        }
    }
    match int_lookup(-1) {
        Some(Value::Integer(i)) if i128::from(*i) == 1 => {}
        _ => {
            return Err(ApiError::AttestationRejected(
                "COSE_Key crv must be P-256 (1)".to_string(),
            ));
        }
    }
    let Some(Value::Bytes(x)) = int_lookup(-2) else {
        return Err(ApiError::AttestationRejected(
            "COSE_Key missing x coordinate".to_string(),
        ));
    };
    let Some(Value::Bytes(y)) = int_lookup(-3) else {
        return Err(ApiError::AttestationRejected(
            "COSE_Key missing y coordinate".to_string(),
        ));
    };
    if uncompressed_point.len() != 65 || x.len() != 32 || y.len() != 32 {
        return Err(ApiError::AttestationRejected(
            "COSE_Key coordinates do not match P-256 uncompressed point length".to_string(),
        ));
    }
    let x_ok = x.as_slice().ct_eq(&uncompressed_point[1..33]).unwrap_u8() == 1;
    let y_ok = y.as_slice().ct_eq(&uncompressed_point[33..65]).unwrap_u8() == 1;
    if !x_ok || !y_ok {
        return Err(ApiError::AttestationRejected(
            "COSE_Key public key does not match x5c leaf certificate".to_string(),
        ));
    }
    Ok(())
}

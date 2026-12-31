//! Shared X.509 chain verification, P-256 SPKI binding, and strict DER parsing helpers.

pub mod android;
pub mod ios;

use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use p256::ecdsa::VerifyingKey;
use p256::pkcs8::DecodePublicKey;
use subtle::ConstantTimeEq;
use time::OffsetDateTime;
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::error::ApiError;

/// Result of a successful hardware attestation verification.
#[derive(Debug, Clone)]
pub struct VerifiedAttestation {
    pub platform: crate::types::Platform,
    /// Verified DER SubjectPublicKeyInfo bytes of the device's attested P-256 key.
    pub device_spki_der: Vec<u8>,
    /// Uncompressed 65-byte SEC1 elliptic curve point (`0x04 || X || Y`).
    pub device_uncompressed_point: Vec<u8>,
}

/// Verifies a leaf-first DER X.509 certificate chain against pinned root CA DER certs.
///
/// Rejects empty chains, expired/not-yet-valid certs, broken signatures, trailing DER
/// bytes, and chains that do not terminate at one of `pinned_roots_der`.
/// Returns the parsed leaf certificate's DER bytes (for caller inspection).
pub fn verify_x509_chain_to_pinned_roots(
    chain_der: &[Vec<u8>],
    pinned_roots_der: &[Vec<u8>],
    now_utc: OffsetDateTime,
) -> Result<(), ApiError> {
    if chain_der.is_empty() {
        return Err(ApiError::AttestationRejected(
            "attestation certificate chain is empty".to_string(),
        ));
    }
    if pinned_roots_der.is_empty() {
        return Err(ApiError::AttestationRejected(
            "no pinned root CAs configured".to_string(),
        ));
    }

    let now_ts = now_utc.unix_timestamp();

    // Parse every certificate strictly (no trailing garbage allowed).
    let mut parsed_chain = Vec::with_capacity(chain_der.len());
    for (idx, cert_bytes) in chain_der.iter().enumerate() {
        let (rest, cert) = X509Certificate::from_der(cert_bytes).map_err(|e| {
            ApiError::AttestationRejected(format!("invalid X.509 cert at index {idx}: {e}"))
        })?;
        if !rest.is_empty() {
            return Err(ApiError::AttestationRejected(format!(
                "trailing bytes in X.509 cert at index {idx}"
            )));
        }
        let nb = cert.validity().not_before.timestamp();
        let na = cert.validity().not_after.timestamp();
        if now_ts < nb || now_ts > na {
            return Err(ApiError::AttestationRejected(format!(
                "certificate at index {idx} is expired or not yet valid"
            )));
        }
        parsed_chain.push(cert);
    }

    // Parse pinned root CAs.
    let mut pinned_roots = Vec::with_capacity(pinned_roots_der.len());
    for (idx, root_bytes) in pinned_roots_der.iter().enumerate() {
        let (rest, root) = X509Certificate::from_der(root_bytes).map_err(|e| {
            ApiError::Ca(format!("invalid pinned root CA at index {idx}: {e}"))
        })?;
        if !rest.is_empty() {
            return Err(ApiError::Ca(format!(
                "trailing bytes in pinned root CA at index {idx}"
            )));
        }
        pinned_roots.push((root_bytes.as_slice(), root));
    }

    // Verify each link in the chain (cert[i] signed by cert[i+1]).
    for i in 0..parsed_chain.len().saturating_sub(1) {
        let child = &parsed_chain[i];
        let parent = &parsed_chain[i + 1];
        if !parent.is_ca() {
            return Err(ApiError::AttestationRejected(format!(
                "issuer certificate at index {} is not a CA",
                i + 1
            )));
        }
        if child.issuer() != parent.subject() {
            return Err(ApiError::AttestationRejected(format!(
                "issuer DN mismatch between cert {i} and cert {}",
                i + 1
            )));
        }
        child
            .verify_signature(Some(parent.public_key()))
            .map_err(|e| {
                ApiError::AttestationRejected(format!(
                    "signature verification failed between cert {i} and {}: {e}",
                    i + 1
                ))
            })?;
    }

    // Anchor the final certificate to one of the pinned roots (either it IS a pinned root
    // byte-for-byte, or it is validly signed by a pinned root).
    let last_idx = parsed_chain.len() - 1;
    let last_bytes = chain_der[last_idx].as_slice();
    let last_cert = &parsed_chain[last_idx];

    for (root_bytes, root_cert) in &pinned_roots {
        let root_nb = root_cert.validity().not_before.timestamp();
        let root_na = root_cert.validity().not_after.timestamp();
        if now_ts < root_nb || now_ts > root_na {
            continue;
        }
        if last_bytes == *root_bytes {
            // Confirm self-signature on the pinned root itself.
            if last_cert
                .verify_signature(Some(root_cert.public_key()))
                .is_ok()
            {
                return Ok(());
            }
        } else if last_cert.issuer() == root_cert.subject()
            && last_cert
                .verify_signature(Some(root_cert.public_key()))
                .is_ok()
        {
            return Ok(());
        }
    }

    Err(ApiError::AttestationRejected(
        "certificate chain does not anchor to a pinned hardware root CA".to_string(),
    ))
}

/// Extracts and validates an ECDSA P-256 SubjectPublicKeyInfo from a leaf cert DER,
/// optionally checking byte-exact match against a client-supplied SPKI.
pub fn extract_and_bind_p256_spki(
    leaf_cert_der: &[u8],
    client_spki_b64: Option<&str>,
) -> Result<(Vec<u8>, Vec<u8>), ApiError> {
    let (_, cert) = X509Certificate::from_der(leaf_cert_der)
        .map_err(|e| ApiError::AttestationRejected(format!("invalid leaf cert DER: {e}")))?;
    let spki_der = cert.public_key().raw.to_vec();
    let vk = VerifyingKey::from_public_key_der(&spki_der).map_err(|e| {
        ApiError::AttestationRejected(format!("attested leaf key is not ECDSA P-256: {e}"))
    })?;
    let uncompressed = vk.to_encoded_point(false).as_bytes().to_vec();

    if let Some(b64) = client_spki_b64 {
        let expected = BASE64_STD.decode(b64.trim()).map_err(|e| {
            ApiError::BadRequest(format!("invalid signing_public_key_spki_b64: {e}"))
        })?;
        if spki_der.len() != expected.len() || spki_der.ct_eq(&expected).unwrap_u8() != 1 {
            return Err(ApiError::AttestationRejected(
                "submitted signing public key does not match attested leaf certificate".to_string(),
            ));
        }
    }

    Ok((spki_der, uncompressed))
}

/// Parsed ASN.1 DER TLV element with full multi-byte tag number support.
#[derive(Debug, Clone, Copy)]
pub struct DerElement<'a> {
    pub class: u8, // 0=universal, 1=application, 2=context-specific, 3=private
    pub constructed: bool,
    pub tag_number: u64,
    pub value: &'a [u8],
    pub rest: &'a [u8],
}

/// Parses a single strict DER element (supports long-form tag numbers such as `[704]`).
pub fn read_der_element(input: &[u8]) -> Result<DerElement<'_>, ApiError> {
    let &first = input
        .first()
        .ok_or_else(|| ApiError::AttestationRejected("unexpected end of DER data".to_string()))?;
    let class = (first >> 6) & 0x03;
    let constructed = (first & 0x20) != 0;
    let low_tag = first & 0x1f;
    let mut offset = 1usize;

    let tag_number = if low_tag < 0x1f {
        u64::from(low_tag)
    } else {
        let mut tag: u64 = 0;
        loop {
            let &byte = input.get(offset).ok_or_else(|| {
                ApiError::AttestationRejected("truncated DER high-form tag".to_string())
            })?;
            offset += 1;
            tag = tag
                .checked_shl(7)
                .ok_or_else(|| ApiError::AttestationRejected("DER tag overflow".to_string()))?
                | u64::from(byte & 0x7f);
            if (byte & 0x80) == 0 {
                break;
            }
        }
        tag
    };

    let &len_byte = input
        .get(offset)
        .ok_or_else(|| ApiError::AttestationRejected("truncated DER length".to_string()))?;
    offset += 1;

    let len = if (len_byte & 0x80) == 0 {
        usize::from(len_byte)
    } else {
        let count = usize::from(len_byte & 0x7f);
        if count == 0 || count > 8 {
            return Err(ApiError::AttestationRejected(
                "unsupported or indefinite DER length".to_string(),
            ));
        }
        let mut length = 0usize;
        for _ in 0..count {
            let &b = input.get(offset).ok_or_else(|| {
                ApiError::AttestationRejected("truncated DER length bytes".to_string())
            })?;
            offset += 1;
            length = length
                .checked_shl(8)
                .ok_or_else(|| ApiError::AttestationRejected("DER length overflow".to_string()))?
                | usize::from(b);
        }
        length
    };

    let end = offset
        .checked_add(len)
        .ok_or_else(|| ApiError::AttestationRejected("DER length overflow".to_string()))?;
    if end > input.len() {
        return Err(ApiError::AttestationRejected(
            "DER element exceeds buffer length".to_string(),
        ));
    }

    Ok(DerElement {
        class,
        constructed,
        tag_number,
        value: &input[offset..end],
        rest: &input[end..],
    })
}

/// Parses a non-negative DER ENUMERATED or INTEGER value into `u64`.
pub fn der_to_u64(value: &[u8]) -> Result<u64, ApiError> {
    if value.is_empty() {
        return Err(ApiError::AttestationRejected("empty DER integer".to_string()));
    }
    if (value[0] & 0x80) != 0 {
        return Err(ApiError::AttestationRejected(
            "negative DER integer not permitted".to_string(),
        ));
    }
    let trimmed = if value.len() > 1 && value[0] == 0 {
        &value[1..]
    } else {
        value
    };
    if trimmed.len() > 8 {
        return Err(ApiError::AttestationRejected("DER integer too large".to_string()));
    }
    let mut out = 0u64;
    for &b in trimmed {
        out = (out << 8) | u64::from(b);
    }
    Ok(out)
}

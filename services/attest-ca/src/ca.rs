//! Locus Intermediate CA certificate issuer (C2PA v2.3 X.509 profile) and CRL signer.
//!
//! Issues 7-day leaf X.509 v3 certificates bound to an attested device's external
//! ECDSA P-256 public key without ever receiving the device's private key.

use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use p256::pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePublicKey};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use time::{Duration, OffsetDateTime};
use x509_parser::oid_registry::{
    OID_X509_EXT_AUTHORITY_KEY_IDENTIFIER, OID_X509_EXT_BASIC_CONSTRAINTS,
    OID_X509_EXT_EXTENDED_KEY_USAGE, OID_X509_EXT_KEY_USAGE, OID_X509_EXT_SUBJECT_KEY_IDENTIFIER,
};
use x509_parser::pem::parse_x509_pem;
use x509_parser::prelude::{FromDer, ParsedExtension, X509Certificate};

use crate::error::ApiError;
use crate::types::{CrlBundle, CrlEntry, Platform};

/// OID `1.2.840.10045.4.3.2` (`ecdsa-with-SHA256`).
const OID_ECDSA_WITH_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
/// OID `1.3.6.1.5.5.7.3.4` (`id-kp-emailProtection`).
const OID_EKU_EMAIL_PROTECTION: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x04];
/// OID `2.5.4.3` (`commonName`).
const OID_CN: &[u8] = &[0x55, 0x04, 0x03];
/// OID `2.5.4.10` (`organizationName`).
const OID_O: &[u8] = &[0x55, 0x04, 0x0a];

/// Output of issuing a short-lived device signing certificate.
#[derive(Debug, Clone)]
pub struct IssuedCertificate {
    /// Leaf certificate PEM followed by Locus Intermediate CA PEM (no Root CA).
    pub cert_chain_pem: String,
    /// Leaf certificate PEM only.
    pub leaf_cert_pem: String,
    /// Lowercase hex serial number (16 positive bytes).
    pub serial_hex: String,
    /// Issued timestamp (Unix UTC seconds).
    pub issued_at_utc: u64,
    /// Expiry timestamp (Unix UTC seconds).
    pub expires_at_utc: u64,
}

/// Active Locus Intermediate CA holding its exact Root-signed PEM and P-256 signing key.
pub struct LocusIntermediateCa {
    intermediate_cert_pem: String,
    issuer_subject_der: Vec<u8>,
    issuer_ski: Vec<u8>,
    signing_key: SigningKey,
    public_key_spki_der: Vec<u8>,
}

impl LocusIntermediateCa {
    /// Loads a Locus Intermediate CA from its Root-signed X.509 cert PEM and PKCS#8 P-256 key PEM.
    pub fn from_pem(intermediate_cert_pem: &str, intermediate_key_pem: &str) -> Result<Self, ApiError> {
        let (_, pem) = parse_x509_pem(intermediate_cert_pem.as_bytes())
            .map_err(|e| ApiError::Ca(format!("invalid intermediate CA PEM: {e}")))?;
        if pem.label != "CERTIFICATE" {
            return Err(ApiError::Ca("intermediate CA PEM is not a CERTIFICATE".to_string()));
        }
        let (_, cert) = X509Certificate::from_der(&pem.contents)
            .map_err(|e| ApiError::Ca(format!("invalid intermediate CA DER: {e}")))?;

        let signing_key = SigningKey::from_pkcs8_pem(intermediate_key_pem)
            .map_err(|e| ApiError::Ca(format!("invalid intermediate P-256 PKCS#8 key: {e}")))?;
        let public_key_spki_der = signing_key
            .verifying_key()
            .to_public_key_der()
            .map_err(|e| ApiError::Ca(format!("failed to encode CA SPKI: {e}")))?
            .into_vec();

        // Confirm the private key matches the certificate's SubjectPublicKeyInfo.
        if cert.public_key().raw != public_key_spki_der.as_slice() {
            return Err(ApiError::Ca(
                "intermediate CA private key does not match certificate public key".to_string(),
            ));
        }

        let issuer_subject_der = cert.subject().as_raw().to_vec();
        let issuer_ski = cert
            .get_extension_unique(&OID_X509_EXT_SUBJECT_KEY_IDENTIFIER)
            .ok()
            .flatten()
            .and_then(|ext| match ext.parsed_extension() {
                ParsedExtension::SubjectKeyIdentifier(ski) => Some(ski.0.to_vec()),
                _ => None,
            })
            .unwrap_or_else(|| {
                let digest = Sha256::digest(&cert.public_key().subject_public_key.data);
                digest[..20].to_vec()
            });

        Ok(Self {
            intermediate_cert_pem: normalize_pem(intermediate_cert_pem),
            issuer_subject_der,
            issuer_ski,
            signing_key,
            public_key_spki_der,
        })
    }

    pub fn intermediate_cert_pem(&self) -> &str {
        &self.intermediate_cert_pem
    }

    pub fn public_key_spki_der(&self) -> &[u8] {
        &self.public_key_spki_der
    }

    /// Issues a short-lived X.509 v3 C2PA v2.3 signing certificate bound to `device_spki_der`.
    pub fn issue_device_cert(
        &self,
        device_spki_der: &[u8],
        platform: Platform,
        now_utc: OffsetDateTime,
        ttl_days: u64,
    ) -> Result<IssuedCertificate, ApiError> {
        if ttl_days == 0 || ttl_days > 30 {
            return Err(ApiError::Ca(format!(
                "leaf cert TTL must be between 1 and 30 days (got {ttl_days})"
            )));
        }
        // Validate the device SPKI parses cleanly as a P-256 public key.
        let device_vk = p256::ecdsa::VerifyingKey::from_public_key_der(device_spki_der)
            .map_err(|e| ApiError::AttestationRejected(format!("device key is not P-256: {e}")))?;

        // 16-byte strictly positive serial number with high nibble in 0x40..=0x7f
        // (guarantees minimal canonical positive DER INTEGER encoding).
        let mut serial_bytes = [0u8; 16];
        OsRng.fill_bytes(&mut serial_bytes);
        serial_bytes[0] = (serial_bytes[0] & 0x3f) | 0x40;
        let serial_hex = hex::encode(serial_bytes);

        let not_before = now_utc - Duration::minutes(5);
        let ttl = i64::try_from(ttl_days)
            .map_err(|_| ApiError::Ca("invalid leaf cert TTL".to_string()))?;
        let not_after = now_utc + Duration::days(ttl);

        let leaf_ski = {
            let uncompressed = device_vk.to_encoded_point(false);
            let digest = Sha256::digest(uncompressed.as_bytes());
            digest[..20].to_vec()
        };

        let subject_cn = format!("Locus Attested Capture Key ({})", platform.as_str());
        let subject_der = encode_subject_dn("Locus Attested Device", &subject_cn);
        let alg_id_der = encode_alg_id_ecdsa_sha256();
        let extensions_der = encode_c2pa_v23_extensions(&leaf_ski, &self.issuer_ski);

        let tbs_der = der_seq(&[
            der_explicit_tag(0, &der_integer_bytes(&[2])), // X.509 v3
            der_integer_bytes(&serial_bytes),
            alg_id_der.clone(),
            self.issuer_subject_der.clone(),
            der_seq(&[encode_x509_time(not_before)?, encode_x509_time(not_after)?]),
            subject_der,
            device_spki_der.to_vec(),
            der_explicit_tag(3, &extensions_der),
        ]);

        let sig: Signature = self.signing_key.sign(&tbs_der);
        let sig_der = sig.to_der().as_bytes().to_vec();
        let cert_der = der_seq(&[tbs_der, alg_id_der, der_bit_string(&sig_der)]);

        let leaf_cert_pem = encode_pem("CERTIFICATE", &cert_der);
        // Root CA is strictly excluded from x5chain (kept only in verifier trust anchors).
        let cert_chain_pem = format!("{leaf_cert_pem}{}", self.intermediate_cert_pem);

        let issued_at_utc = u64::try_from(now_utc.unix_timestamp()).unwrap_or(0);
        let expires_at_utc = u64::try_from(not_after.unix_timestamp()).unwrap_or(0);

        Ok(IssuedCertificate {
            cert_chain_pem,
            leaf_cert_pem,
            serial_hex,
            issued_at_utc,
            expires_at_utc,
        })
    }

    /// Signs a deterministic `CrlBundle` compatible with `locus_core::CrlSnapshot`.
    pub fn sign_crl(
        &self,
        mut entries: Vec<CrlEntry>,
        issued_at_utc: u64,
        ttl_seconds: u64,
    ) -> Result<CrlBundle, ApiError> {
        entries.sort_by(|a, b| a.serial_hex.cmp(&b.serial_hex));
        let revoked_serials_hex: Vec<String> = entries
            .iter()
            .map(|e| e.serial_hex.to_ascii_lowercase())
            .collect();
        let expires_at_utc = issued_at_utc
            .checked_add(ttl_seconds.max(1))
            .ok_or_else(|| ApiError::Ca("CRL expiry timestamp overflow".to_string()))?;
        let payload = CrlBundle::canonical_signing_bytes(
            issued_at_utc,
            expires_at_utc,
            &revoked_serials_hex,
            &entries,
        )?;
        let sig: Signature = self.signing_key.sign(&payload);
        Ok(CrlBundle {
            revoked_serials_hex,
            entries,
            issued_at_utc,
            expires_at_utc,
            issuer_ca_pubkey_spki_der_hex: hex::encode(&self.public_key_spki_der),
            signature_hex: hex::encode(sig.to_bytes()),
        })
    }
}

fn normalize_pem(pem: &str) -> String {
    let trimmed = pem.trim();
    format!("{trimmed}\n")
}

fn encode_pem(label: &str, der: &[u8]) -> String {
    let b64 = BASE64_STD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

fn encode_len(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let mut buf = Vec::new();
        let mut n = len;
        while n > 0 {
            buf.push((n & 0xff) as u8);
            n >>= 8;
        }
        buf.reverse();
        out.push(0x80 | (buf.len() as u8));
        out.extend_from_slice(&buf);
    }
}

fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 5 + value.len());
    out.push(tag);
    encode_len(value.len(), &mut out);
    out.extend_from_slice(value);
    out
}

fn der_seq(items: &[Vec<u8>]) -> Vec<u8> {
    let total: usize = items.iter().map(Vec::len).sum();
    let mut body = Vec::with_capacity(total);
    for item in items {
        body.extend_from_slice(item);
    }
    der_tlv(0x30, &body)
}

fn der_set(items: &[Vec<u8>]) -> Vec<u8> {
    let total: usize = items.iter().map(Vec::len).sum();
    let mut body = Vec::with_capacity(total);
    for item in items {
        body.extend_from_slice(item);
    }
    der_tlv(0x31, &body)
}

fn der_explicit_tag(tag_num: u8, inner: &[u8]) -> Vec<u8> {
    der_tlv(0xa0 | tag_num, inner)
}

fn der_oid(oid_bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x06, oid_bytes)
}

fn der_octet_string(data: &[u8]) -> Vec<u8> {
    der_tlv(0x04, data)
}

fn der_bit_string(data: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(1 + data.len());
    body.push(0x00); // zero unused bits
    body.extend_from_slice(data);
    der_tlv(0x03, &body)
}

fn der_bool_true() -> Vec<u8> {
    vec![0x01, 0x01, 0xff]
}

fn der_integer_bytes(mut bytes: &[u8]) -> Vec<u8> {
    while bytes.len() > 1 && bytes[0] == 0 && (bytes[1] & 0x80) == 0 {
        bytes = &bytes[1..];
    }
    let mut body = Vec::with_capacity(bytes.len() + 1);
    if bytes.is_empty() {
        body.push(0);
    } else {
        if (bytes[0] & 0x80) != 0 {
            body.push(0);
        }
        body.extend_from_slice(bytes);
    }
    der_tlv(0x02, &body)
}

fn encode_alg_id_ecdsa_sha256() -> Vec<u8> {
    // RFC 5758 Section 3.2: ECDSA AlgorithmIdentifier MUST omit parameters.
    der_seq(&[der_oid(OID_ECDSA_WITH_SHA256)])
}

fn encode_rdn(oid: &[u8], utf8_value: &str) -> Vec<u8> {
    der_set(&[der_seq(&[der_oid(oid), der_tlv(0x0c, utf8_value.as_bytes())])])
}

fn encode_subject_dn(org: &str, cn: &str) -> Vec<u8> {
    der_seq(&[encode_rdn(OID_O, org), encode_rdn(OID_CN, cn)])
}

fn encode_x509_time(dt: OffsetDateTime) -> Result<Vec<u8>, ApiError> {
    let year = dt.year();
    let month = dt.month() as u8;
    let day = dt.day();
    let hour = dt.hour();
    let min = dt.minute();
    let sec = dt.second();
    if (1950..2050).contains(&year) {
        let yy = (year % 100) as u8;
        let s = format!("{yy:02}{month:02}{day:02}{hour:02}{min:02}{sec:02}Z");
        Ok(der_tlv(0x17, s.as_bytes()))
    } else {
        let s = format!("{year:04}{month:02}{day:02}{hour:02}{min:02}{sec:02}Z");
        Ok(der_tlv(0x18, s.as_bytes()))
    }
}

fn encode_extension(oid_der: &[u8], critical: bool, value_der: &[u8]) -> Vec<u8> {
    let mut parts = vec![oid_der.to_vec()];
    if critical {
        parts.push(der_bool_true());
    }
    parts.push(der_octet_string(value_der));
    der_seq(&parts)
}

fn encode_c2pa_v23_extensions(leaf_ski: &[u8], issuer_ski: &[u8]) -> Vec<u8> {
    let basic_constraints = encode_extension(
        &der_oid(OID_X509_EXT_BASIC_CONSTRAINTS.as_bytes()),
        true,
        &der_seq(&[]),
    );
    // KeyUsage: digitalSignature (bit 0 = 0x80 with 7 unused bits).
    let key_usage_val = vec![0x03, 0x02, 0x07, 0x80];
    let key_usage = encode_extension(
        &der_oid(OID_X509_EXT_KEY_USAGE.as_bytes()),
        true,
        &key_usage_val,
    );
    let eku = encode_extension(
        &der_oid(OID_X509_EXT_EXTENDED_KEY_USAGE.as_bytes()),
        false,
        &der_seq(&[der_oid(OID_EKU_EMAIL_PROTECTION)]),
    );
    let ski = encode_extension(
        &der_oid(OID_X509_EXT_SUBJECT_KEY_IDENTIFIER.as_bytes()),
        false,
        &der_octet_string(leaf_ski),
    );
    let aki = encode_extension(
        &der_oid(OID_X509_EXT_AUTHORITY_KEY_IDENTIFIER.as_bytes()),
        false,
        &der_seq(&[der_tlv(0x80, issuer_ski)]),
    );
    der_seq(&[basic_constraints, key_usage, eku, ski, aki])
}

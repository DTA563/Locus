//! Deterministic 3-tier test PKI helpers for generating C2PA-valid ECDSA P-256 chains.
//!
//! Available only under `#[cfg(test)]` or the explicit `test-pki` feature flag.

use c2pa::{CallbackSigner, SigningAlg};
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use p256::pkcs8::DecodePrivateKey;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, SerialNumber, PKCS_ECDSA_P256_SHA256,
};
use time::{Duration, OffsetDateTime};

use crate::types::LocusError;

/// Generated Root CA -> Intermediate CA -> Device Leaf certificate chain
/// satisfying C2PA v2.3 X.509 certificate profile rules (v3, AKI, SKI, EKU,
/// DigitalSignature, and no self-signed CA inside `x5chain`).
#[derive(Clone)]
pub struct TestPki {
    pub root_ca_pem: String,
    pub leaf_chain_pem: String,
    pub leaf_key_pem: String,
    pub leaf_serial_hex: String,
}

impl TestPki {
    /// Generates a fresh 3-tier P-256 Root CA -> Intermediate -> Leaf chain.
    pub fn generate(serial_bytes: &[u8]) -> Result<Self, LocusError> {
        let now = OffsetDateTime::now_utc();
        let not_before = now - Duration::days(1);
        let not_after = now + Duration::days(365);

        let root_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
            .map_err(|e| LocusError::C2paError(format!("root key gen failed: {e}")))?;
        let mut root_params = CertificateParams::default();
        let mut root_dn = DistinguishedName::new();
        root_dn.push(DnType::OrganizationName, "Locus Test Root CA");
        root_dn.push(DnType::CommonName, "Locus Test Root CA");
        root_params.distinguished_name = root_dn;
        root_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(1));
        root_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        root_params.not_before = not_before;
        root_params.not_after = not_after;
        let root_cert = root_params
            .self_signed(&root_key)
            .map_err(|e| LocusError::C2paError(format!("root self-sign failed: {e}")))?;

        let inter_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
            .map_err(|e| LocusError::C2paError(format!("intermediate key gen failed: {e}")))?;
        let mut inter_params = CertificateParams::default();
        let mut inter_dn = DistinguishedName::new();
        inter_dn.push(DnType::OrganizationName, "Locus Test Attest CA");
        inter_dn.push(DnType::CommonName, "Locus Test Intermediate CA");
        inter_params.distinguished_name = inter_dn;
        inter_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        inter_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        inter_params.use_authority_key_identifier_extension = true;
        inter_params.not_before = not_before;
        inter_params.not_after = now + Duration::days(180);
        let inter_cert = inter_params
            .signed_by(&inter_key, &root_cert, &root_key)
            .map_err(|e| LocusError::C2paError(format!("intermediate sign failed: {e}")))?;

        let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
            .map_err(|e| LocusError::C2paError(format!("leaf key gen failed: {e}")))?;
        let mut leaf_params = CertificateParams::default();
        let mut leaf_dn = DistinguishedName::new();
        leaf_dn.push(DnType::OrganizationName, "Locus Test Device");
        leaf_dn.push(DnType::CommonName, "Locus Attested Capture Key");
        leaf_params.distinguished_name = leaf_dn;
        leaf_params.is_ca = IsCa::NoCa;
        leaf_params.serial_number = Some(SerialNumber::from_slice(serial_bytes));
        leaf_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::EmailProtection];
        leaf_params.use_authority_key_identifier_extension = true;
        leaf_params.not_before = not_before;
        leaf_params.not_after = now + Duration::days(30);
        let leaf_cert = leaf_params
            .signed_by(&leaf_key, &inter_cert, &inter_key)
            .map_err(|e| LocusError::C2paError(format!("leaf sign failed: {e}")))?;

        let root_ca_pem = root_cert.pem();
        // Keep Root CA strictly in trust.anchors; signing x5chain holds leaf + intermediate.
        let leaf_chain_pem = format!("{}{}", leaf_cert.pem(), inter_cert.pem());
        let leaf_key_pem = leaf_key.serialize_pem();
        let leaf_serial_hex = hex::encode(serial_bytes);

        Ok(Self {
            root_ca_pem,
            leaf_chain_pem,
            leaf_key_pem,
            leaf_serial_hex,
        })
    }

    /// Creates a `c2pa::CallbackSigner` using `SigningAlg::Es256` backed by the leaf key.
    pub fn build_signer(&self) -> Result<CallbackSigner, LocusError> {
        let key_pem = self.leaf_key_pem.clone();
        let chain_bytes = self.leaf_chain_pem.as_bytes().to_vec();

        let _ = SigningKey::from_pkcs8_pem(&key_pem)
            .map_err(|e| LocusError::C2paError(format!("invalid P-256 leaf key: {e}")))?;

        let sign_fn = move |_ctx: *const (), data: &[u8]| -> Result<Vec<u8>, c2pa::Error> {
            let signing_key = SigningKey::from_pkcs8_pem(&key_pem)
                .map_err(|e| c2pa::Error::OtherError(Box::new(e)))?;
            let sig: Signature = signing_key.sign(data);
            Ok(sig.to_bytes().to_vec())
        };

        Ok(CallbackSigner::new(sign_fn, SigningAlg::Es256, chain_bytes))
    }
}

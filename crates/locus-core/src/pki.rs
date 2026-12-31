//! Deterministic 3-tier test PKI helpers for generating C2PA-valid ECDSA P-256 chains
//! and a pure-Rust offline RFC 3161 local Time Stamping Authority (TSA) responder.
//!
//! Available only under `#[cfg(test)]` or the explicit `test-pki` feature flag.

use std::sync::atomic::{AtomicU64, Ordering};

use c2pa::{CallbackSigner, Context, Signer as C2paSigner, SigningAlg};
use p256::ecdsa::{signature::Signer, DerSignature, Signature, SigningKey};
use p256::pkcs8::DecodePrivateKey;
use rcgen::{
    BasicConstraints, CertificateParams, CustomExtension, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, SerialNumber, PKCS_ECDSA_P256_SHA256,
};
use sha2::{Digest, Sha256};
use time::{Duration, OffsetDateTime};
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::types::LocusError;

static TSA_SERIAL_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Generated Root CA -> Intermediate CA -> Device Leaf (+ TSA Leaf) certificate chain
/// satisfying C2PA v2.3 X.509 certificate profile rules (v3, AKI, SKI, EKU,
/// DigitalSignature, critical `id-kp-timeStamping` on TSA cert, and no self-signed
/// CA inside `x5chain`).
#[derive(Clone)]
pub struct TestPki {
    pub root_ca_pem: String,
    pub leaf_chain_pem: String,
    pub leaf_key_pem: String,
    pub leaf_serial_hex: String,
    pub tsa_chain_der: Vec<Vec<u8>>,
    pub tsa_key_pem: String,
}

impl TestPki {
    /// Generates a fresh 3-tier P-256 Root CA -> Intermediate -> Leaf + TSA Leaf chain.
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

        // TSA leaf certificate with critical id-kp-timeStamping EKU (RFC 3161 section 2.3).
        let tsa_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
            .map_err(|e| LocusError::C2paError(format!("TSA key gen failed: {e}")))?;
        let mut tsa_params = CertificateParams::default();
        let mut tsa_dn = DistinguishedName::new();
        tsa_dn.push(DnType::OrganizationName, "Locus Test TSA");
        tsa_dn.push(DnType::CommonName, "Locus Local RFC 3161 TSA");
        tsa_params.distinguished_name = tsa_dn;
        tsa_params.is_ca = IsCa::NoCa;
        tsa_params.serial_number = Some(SerialNumber::from_slice(&[0x7f, 0x54, 0x53, 0x41]));
        tsa_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        // DER for ExtKeyUsageSyntax = SEQUENCE { OID 1.3.6.1.5.5.7.3.8 (id-kp-timeStamping) }.
        let eku_der = der_seq(&der_oid(&[1, 3, 6, 1, 5, 5, 7, 3, 8]));
        let mut eku_ext = CustomExtension::from_oid_content(&[2, 5, 29, 37], eku_der);
        eku_ext.set_criticality(true);
        tsa_params.custom_extensions = vec![eku_ext];
        tsa_params.use_authority_key_identifier_extension = true;
        tsa_params.not_before = not_before;
        tsa_params.not_after = now + Duration::days(30);
        let tsa_cert = tsa_params
            .signed_by(&tsa_key, &inter_cert, &inter_key)
            .map_err(|e| LocusError::C2paError(format!("TSA cert sign failed: {e}")))?;

        let root_ca_pem = root_cert.pem();
        // Keep Root CA strictly in trust.anchors; signing x5chain holds leaf + intermediate.
        let leaf_chain_pem = format!("{}{}", leaf_cert.pem(), inter_cert.pem());
        let leaf_key_pem = leaf_key.serialize_pem();
        let leaf_serial_hex = hex::encode(serial_bytes);
        let tsa_chain_der = vec![tsa_cert.der().to_vec(), inter_cert.der().to_vec()];
        let tsa_key_pem = tsa_key.serialize_pem();

        Ok(Self {
            root_ca_pem,
            leaf_chain_pem,
            leaf_key_pem,
            leaf_serial_hex,
            tsa_chain_der,
            tsa_key_pem,
        })
    }

    /// Creates a `c2pa::CallbackSigner` using `SigningAlg::Es256` WITHOUT a TSA.
    /// Used for offline captures (`offline_pending_tsa.jpg`).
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

    /// Creates a `c2pa::Signer` backed by the leaf key plus the pure-Rust local
    /// RFC 3161 TSA responder so signed fixtures carry real verifiable `sigTst` tokens.
    pub fn build_signer_with_tsa(&self) -> Result<LocalTsaSigner, LocusError> {
        let _ = SigningKey::from_pkcs8_pem(&self.leaf_key_pem)
            .map_err(|e| LocusError::C2paError(format!("invalid P-256 leaf key: {e}")))?;
        let _ = SigningKey::from_pkcs8_pem(&self.tsa_key_pem)
            .map_err(|e| LocusError::C2paError(format!("invalid P-256 TSA key: {e}")))?;

        let leaf_certs_der = parse_pem_chain_der(&self.leaf_chain_pem)?;
        Ok(LocalTsaSigner {
            leaf_key_pem: self.leaf_key_pem.clone(),
            leaf_certs_der,
            tsa_key_pem: self.tsa_key_pem.clone(),
            tsa_chain_der: self.tsa_chain_der.clone(),
        })
    }

    /// Issues a DER-encoded RFC 3161 `TimeStampResp` for a raw DER `TimeStampReq`.
    pub fn issue_rfc3161_response(&self, req_der: &[u8]) -> Result<Vec<u8>, LocusError> {
        build_rfc3161_response(req_der, &self.tsa_key_pem, &self.tsa_chain_der)
    }
}

/// Offline `c2pa::Signer` attaching real RFC 3161 timestamps issued by `TestPki`.
pub struct LocalTsaSigner {
    leaf_key_pem: String,
    leaf_certs_der: Vec<Vec<u8>>,
    tsa_key_pem: String,
    tsa_chain_der: Vec<Vec<u8>>,
}

impl C2paSigner for LocalTsaSigner {
    fn sign(&self, data: &[u8]) -> Result<Vec<u8>, c2pa::Error> {
        let signing_key = SigningKey::from_pkcs8_pem(&self.leaf_key_pem)
            .map_err(|e| c2pa::Error::OtherError(Box::new(e)))?;
        let sig: Signature = signing_key.sign(data);
        Ok(sig.to_bytes().to_vec())
    }

    fn alg(&self) -> SigningAlg {
        SigningAlg::Es256
    }

    fn certs(&self) -> Result<Vec<Vec<u8>>, c2pa::Error> {
        Ok(self.leaf_certs_der.clone())
    }

    fn reserve_size(&self) -> usize {
        let cert_len: usize = self.leaf_certs_der.iter().map(|c| c.len()).sum();
        let tsa_len: usize = self.tsa_chain_der.iter().map(|c| c.len()).sum();
        12_000 + cert_len + tsa_len
    }

    fn send_timestamp_request(
        &self,
        message: &[u8],
        _context: &Context,
    ) -> Option<Result<Vec<u8>, c2pa::Error>> {
        let res = (|| -> Result<Vec<u8>, c2pa::Error> {
            let req_der = self.timestamp_request_body(message)?;
            build_rfc3161_response(&req_der, &self.tsa_key_pem, &self.tsa_chain_der)
                .map_err(|e| c2pa::Error::OtherError(Box::new(e)))
        })();
        Some(res)
    }
}

fn parse_pem_chain_der(pem_chain: &str) -> Result<Vec<Vec<u8>>, LocusError> {
    let mut certs = Vec::new();
    for item in x509_parser::pem::Pem::iter_from_buffer(pem_chain.as_bytes()) {
        let pem = item.map_err(|e| LocusError::C2paError(format!("invalid cert PEM: {e}")))?;
        certs.push(pem.contents);
    }
    if certs.is_empty() {
        return Err(LocusError::C2paError(
            "empty signing certificate chain".to_string(),
        ));
    }
    Ok(certs)
}

// --- Minimal ASN.1 DER encoder & TimeStampReq parser (RFC 3161 + RFC 5652) ---

fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len <= 0xff {
        vec![0x81, len as u8]
    } else if len <= 0xffff {
        let b = (len as u16).to_be_bytes();
        vec![0x82, b[0], b[1]]
    } else {
        let b = (len as u32).to_be_bytes();
        vec![0x84, b[0], b[1], b[2], b[3]]
    }
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 5 + body.len());
    out.push(tag);
    out.extend_from_slice(&der_len(body.len()));
    out.extend_from_slice(body);
    out
}

fn der_seq(body: &[u8]) -> Vec<u8> {
    der_tlv(0x30, body)
}

fn der_set(body: &[u8]) -> Vec<u8> {
    der_tlv(0x31, body)
}

fn der_oct(bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x04, bytes)
}

fn der_explicit(tag_num: u8, body: &[u8]) -> Vec<u8> {
    der_tlv(0xa0 | tag_num, body)
}

fn der_implicit_ctx(tag_num: u8, body: &[u8]) -> Vec<u8> {
    der_tlv(0xa0 | tag_num, body)
}

fn der_int_u64(v: u64) -> Vec<u8> {
    let be = v.to_be_bytes();
    let first_nz = be.iter().position(|&b| b != 0).unwrap_or(7);
    let mut body = be[first_nz..].to_vec();
    if body[0] & 0x80 != 0 {
        body.insert(0, 0x00);
    }
    der_tlv(0x02, &body)
}

fn der_oid(arcs: &[u64]) -> Vec<u8> {
    let mut body = Vec::new();
    body.push((arcs[0] * 40 + arcs[1]) as u8);
    for &arc in &arcs[2..] {
        if arc == 0 {
            body.push(0);
        } else {
            let mut tmp = Vec::new();
            let mut val = arc;
            while val > 0 {
                tmp.push((val & 0x7f) as u8);
                val >>= 7;
            }
            tmp.reverse();
            let last = tmp.len() - 1;
            for (i, &b) in tmp.iter().enumerate() {
                body.push(if i == last { b } else { b | 0x80 });
            }
        }
    }
    der_tlv(0x06, &body)
}

fn der_null() -> [u8; 2] {
    [0x05, 0x00]
}

fn der_alg_sha256() -> Vec<u8> {
    let mut body = der_oid(&[2, 16, 840, 1, 101, 3, 4, 2, 1]);
    body.extend_from_slice(&der_null());
    der_seq(&body)
}

fn der_alg_ecdsa_sha256() -> Vec<u8> {
    // RFC 5754: ecdsa-with-SHA256 omits parameters.
    der_seq(&der_oid(&[1, 2, 840, 10045, 4, 3, 2]))
}

fn der_generalized_time(dt: OffsetDateTime) -> Vec<u8> {
    let s = format!(
        "{:04}{:02}{:02}{:02}{:02}{:02}Z",
        dt.year(),
        dt.month() as u8,
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second()
    );
    der_tlv(0x18, s.as_bytes())
}

fn der_utc_time(dt: OffsetDateTime) -> Vec<u8> {
    let yy = dt.year().rem_euclid(100);
    let s = format!(
        "{:02}{:02}{:02}{:02}{:02}{:02}Z",
        yy,
        dt.month() as u8,
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second()
    );
    der_tlv(0x17, s.as_bytes())
}

type DerTlv<'a> = (u8, &'a [u8], &'a [u8], &'a [u8]);

fn parse_der_tlv(input: &[u8]) -> Result<DerTlv<'_>, LocusError> {
    if input.len() < 2 {
        return Err(LocusError::C2paError("truncated DER input".to_string()));
    }
    let tag = input[0];
    let (len, hdr_len) = if input[1] < 0x80 {
        (input[1] as usize, 2usize)
    } else {
        let count = (input[1] & 0x7f) as usize;
        if count == 0 || count > 4 || input.len() < 2 + count {
            return Err(LocusError::C2paError("invalid DER length".to_string()));
        }
        let mut len = 0usize;
        for &b in &input[2..2 + count] {
            len = (len << 8) | usize::from(b);
        }
        (len, 2 + count)
    };
    let end = hdr_len
        .checked_add(len)
        .ok_or_else(|| LocusError::C2paError("DER length overflow".to_string()))?;
    if end > input.len() {
        return Err(LocusError::C2paError("DER element out of bounds".to_string()));
    }
    Ok((tag, &input[..end], &input[hdr_len..end], &input[end..]))
}

fn parse_timestamp_req(req_der: &[u8]) -> Result<(Vec<u8>, Option<Vec<u8>>), LocusError> {
    let (tag, _, mut body, _) = parse_der_tlv(req_der)?;
    if tag != 0x30 {
        return Err(LocusError::C2paError(
            "TimeStampReq must be a SEQUENCE".to_string(),
        ));
    }
    // version INTEGER
    let (v_tag, _, _, rest) = parse_der_tlv(body)?;
    if v_tag != 0x02 {
        return Err(LocusError::C2paError(
            "TimeStampReq missing version INTEGER".to_string(),
        ));
    }
    body = rest;
    // messageImprint SEQUENCE (copy verbatim)
    let (mi_tag, mi_full, _, mut rest) = parse_der_tlv(body)?;
    if mi_tag != 0x30 {
        return Err(LocusError::C2paError(
            "TimeStampReq missing messageImprint SEQUENCE".to_string(),
        ));
    }
    let message_imprint = mi_full.to_vec();
    let mut nonce = None;
    while !rest.is_empty() {
        let (t, full, _, next) = parse_der_tlv(rest)?;
        if t == 0x02 {
            nonce = Some(full.to_vec());
            break;
        }
        rest = next;
    }
    Ok((message_imprint, nonce))
}

fn der_attribute(oid: &[u64], value_der: &[u8]) -> Vec<u8> {
    let mut body = der_oid(oid);
    body.extend_from_slice(&der_set(value_der));
    der_seq(&body)
}

fn build_rfc3161_response(
    req_der: &[u8],
    tsa_key_pem: &str,
    tsa_chain_der: &[Vec<u8>],
) -> Result<Vec<u8>, LocusError> {
    let tsa_leaf_der = tsa_chain_der
        .first()
        .ok_or_else(|| LocusError::C2paError("missing TSA leaf cert".to_string()))?;
    let (_, parsed_cert) = X509Certificate::from_der(tsa_leaf_der)
        .map_err(|e| LocusError::C2paError(format!("parse TSA cert failed: {e}")))?;

    let (message_imprint, nonce) = parse_timestamp_req(req_der)?;
    let now = OffsetDateTime::now_utc();
    let serial = TSA_SERIAL_COUNTER.fetch_add(1, Ordering::Relaxed);

    // TSTInfo ::= SEQUENCE
    let mut tst_info_body = Vec::new();
    tst_info_body.extend_from_slice(&der_int_u64(1)); // version
    tst_info_body.extend_from_slice(&der_oid(&[1, 3, 6, 1, 4, 1, 99999, 1, 1])); // policy
    tst_info_body.extend_from_slice(&message_imprint);
    tst_info_body.extend_from_slice(&der_int_u64(serial));
    tst_info_body.extend_from_slice(&der_generalized_time(now));
    if let Some(n) = nonce {
        tst_info_body.extend_from_slice(&n);
    }
    let tst_info_der = der_seq(&tst_info_body);

    // CMS signedAttrs (RFC 5652 + ESS SigningCertificateV2 per RFC 5035/3161).
    let tst_digest = Sha256::digest(&tst_info_der);
    let cert_digest = Sha256::digest(tsa_leaf_der);

    let ess_cert_id_v2 = der_seq(&der_oct(&cert_digest));
    let signing_cert_v2 = der_seq(&der_seq(&ess_cert_id_v2));

    let mut attrs = vec![
        der_attribute(
            &[1, 2, 840, 113549, 1, 9, 3],
            &der_oid(&[1, 2, 840, 113549, 1, 9, 16, 1, 4]),
        ),
        der_attribute(&[1, 2, 840, 113549, 1, 9, 5], &der_utc_time(now)),
        der_attribute(&[1, 2, 840, 113549, 1, 9, 4], &der_oct(&tst_digest)),
        der_attribute(&[1, 2, 840, 113549, 1, 9, 16, 2, 47], &signing_cert_v2),
    ];
    // Canonical DER SET OF ordering: lexicographic by encoded byte string.
    attrs.sort();
    let mut signed_attrs_body = Vec::new();
    for attr in &attrs {
        signed_attrs_body.extend_from_slice(attr);
    }
    let signed_attrs_set = der_set(&signed_attrs_body);

    let tsa_key = SigningKey::from_pkcs8_pem(tsa_key_pem)
        .map_err(|e| LocusError::C2paError(format!("invalid TSA signing key: {e}")))?;
    let der_sig: DerSignature = tsa_key.sign(&signed_attrs_set);

    // SignerIdentifier ::= IssuerAndSerialNumber
    let mut sid_body = Vec::new();
    sid_body.extend_from_slice(parsed_cert.issuer().as_raw());
    sid_body.extend_from_slice(&der_tlv(0x02, parsed_cert.raw_serial()));
    let sid = der_seq(&sid_body);

    // SignerInfo
    let mut si_body = Vec::new();
    si_body.extend_from_slice(&der_int_u64(1)); // version
    si_body.extend_from_slice(&sid);
    si_body.extend_from_slice(&der_alg_sha256());
    si_body.extend_from_slice(&der_implicit_ctx(0, &signed_attrs_body));
    si_body.extend_from_slice(&der_alg_ecdsa_sha256());
    si_body.extend_from_slice(&der_oct(der_sig.as_bytes()));
    let signer_info = der_seq(&si_body);

    // EncapsulatedContentInfo
    let mut eci_body = der_oid(&[1, 2, 840, 113549, 1, 9, 16, 1, 4]);
    eci_body.extend_from_slice(&der_explicit(0, &der_oct(&tst_info_der)));
    let eci = der_seq(&eci_body);

    // Certificates [0] IMPLICIT CertificateSet
    let mut certs_body = Vec::new();
    for c in tsa_chain_der {
        certs_body.extend_from_slice(c);
    }

    // SignedData
    let mut sd_body = Vec::new();
    sd_body.extend_from_slice(&der_int_u64(3)); // version 3 (encapContentInfo != id-data)
    sd_body.extend_from_slice(&der_set(&der_alg_sha256()));
    sd_body.extend_from_slice(&eci);
    sd_body.extend_from_slice(&der_implicit_ctx(0, &certs_body));
    sd_body.extend_from_slice(&der_set(&signer_info));
    let signed_data = der_seq(&sd_body);

    // ContentInfo
    let mut ci_body = der_oid(&[1, 2, 840, 113549, 1, 7, 2]);
    ci_body.extend_from_slice(&der_explicit(0, &signed_data));
    let content_info = der_seq(&ci_body);

    // PKIStatusInfo ::= SEQUENCE { status PKIStatus (0 = granted) }
    let status_info = der_seq(&der_int_u64(0));

    // TimeStampResp
    let mut resp_body = status_info;
    resp_body.extend_from_slice(&content_info);
    Ok(der_seq(&resp_body))
}

//! End-to-end integration tests for `services/attest-ca`.
//!
//! Covers:
//! (a) valid Android StrongBox enrollment -> 7-day C2PA v2.3 cert signs JPEG and passes `locus_core::verify_asset`
//! (b) valid iOS App Attest CBOR enrollment succeeds (with COSE_Key & credentialId binding)
//! (c) replayed nonce rejected
//! (d) expired nonce rejected
//! (e) unlocked bootloader and unverified boot state rejected
//! (f) software-only Android key rejected
//! (g) untrusted root CA rejected (Android and iOS)
//! (h) failed Play Integrity verdict and mock/simulated location signals rejected
//! (i) bad iOS CBOR, wrong rpIdHash, bad nonce, non-zero signCount, and wrong AAGUID rejected
//! (j) wrong recovery code rejected; valid revocation updates signed GET /v1/crl and fails closed `verify_asset`

use std::io::Cursor;
use std::sync::{Arc, Mutex};

use attest_ca::attest::android::{
    Es256PlayIntegrityVerifier, ANDROID_KEY_ATTESTATION_OID, KEY_ORIGIN_GENERATED,
    SECURITY_LEVEL_SOFTWARE, SECURITY_LEVEL_STRONGBOX, SECURITY_LEVEL_TEE, VERIFIED_BOOT_VERIFIED,
};
use attest_ca::attest::{der_to_u64, read_der_element};
use attest_ca::attest::ios::APPLE_APP_ATTEST_NONCE_OID;
use attest_ca::config::{
    ServiceConfig, APPLE_AAGUID_DEVELOPMENT, APPLE_AAGUID_PRODUCTION,
    DEFAULT_CHALLENGE_TTL_SECONDS, DEFAULT_LEAF_CERT_TTL_DAYS,
};
use attest_ca::{
    build_router, AndroidAttestationPayload, AppState, AttestationProof, ChallengeResponse, Clock,
    CrlBundle, EnrollRequest, EnrollResponse, InMemoryStore, IosAttestationPayload,
    LocusIntermediateCa, Platform, RevokeRequest,
};
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use base64::engine::general_purpose::{STANDARD as BASE64_STD, URL_SAFE_NO_PAD};
use base64::Engine;
use c2pa::{Context, Signer as C2paSigner, SigningAlg};
use ciborium::Value;
use http_body_util::BodyExt;
use image::{ImageBuffer, Rgb};
use locus_core::{
    build_context_with_signer, sign_initial_capture, verify_asset_with_tsa_anchor,
    CaptureCommitments, CrlSnapshot, RawLocationAssertion, RejectAllZkVerifier, TestPki, TsaStatus,
    Verdict,
};
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use p256::pkcs8::DecodePrivateKey;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, CustomExtension, DistinguishedName, DnType,
    IsCa, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256,
};
use serde_json::json;
use sha2::{Digest, Sha256};
use time::{Duration, OffsetDateTime};
use tower::ServiceExt;
use x509_parser::oid_registry::{
    OID_X509_EXT_AUTHORITY_KEY_IDENTIFIER, OID_X509_EXT_EXTENDED_KEY_USAGE,
    OID_X509_EXT_KEY_USAGE, OID_X509_EXT_SUBJECT_KEY_IDENTIFIER,
};
use x509_parser::pem::parse_x509_pem;
use x509_parser::prelude::{FromDer, ParsedExtension, X509Certificate};

const TEST_ANDROID_PKG: &str = "org.locus.camera";
const TEST_IOS_APP_ID: &str = "TEAM123456.org.locus.camera";

#[derive(Clone)]
struct TestClock {
    now: Arc<Mutex<OffsetDateTime>>,
}

impl TestClock {
    fn new(now: OffsetDateTime) -> Self {
        Self {
            now: Arc::new(Mutex::new(now)),
        }
    }

    fn advance_seconds(&self, secs: i64) {
        let mut guard = self.now.lock().unwrap();
        *guard += Duration::seconds(secs);
    }
}

impl Clock for TestClock {
    fn now_utc(&self) -> OffsetDateTime {
        *self.now.lock().unwrap()
    }
}

struct TestHarness {
    app: axum::Router,
    clock: TestClock,
    locus_root_pem: String,
    locus_inter_spki_der: Vec<u8>,
    google_root: (Certificate, KeyPair),
    apple_root: (Certificate, KeyPair),
    play_integrity_signing_key: SigningKey,
}

impl TestHarness {
    fn new(ios_allow_dev_aaguid: bool) -> Self {
        let now = OffsetDateTime::now_utc();
        let clock = TestClock::new(now);

        // Locus 2-tier CA (Root -> Intermediate).
        let (locus_root_cert, locus_root_key) = make_ca("Locus Test Root CA", 1, now);
        let (locus_inter_cert, locus_inter_key) =
            make_signed_ca("Locus Test Intermediate CA", &locus_root_cert, &locus_root_key, now);
        let locus_ca = Arc::new(
            LocusIntermediateCa::from_pem(&locus_inter_cert.pem(), &locus_inter_key.serialize_pem())
                .expect("load locus intermediate CA"),
        );
        let locus_inter_spki_der = locus_ca.public_key_spki_der().to_vec();

        // Pinned Google & Apple hardware attestation root CAs.
        let google_root = make_ca("Google Hardware Attestation Root CA", 1, now);
        let apple_root = make_ca("Apple App Attest Root CA", 1, now);

        // Pinned Play Integrity ES256 keypair.
        let pi_key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let pi_signing_key = SigningKey::from_pkcs8_pem(&pi_key_pair.serialize_pem()).unwrap();
        let pi_verifying_key = *pi_signing_key.verifying_key();

        let config = ServiceConfig {
            locus_ca,
            google_root_cas_der: vec![google_root.0.der().to_vec()],
            apple_root_cas_der: vec![apple_root.0.der().to_vec()],
            android_package_name: TEST_ANDROID_PKG.to_string(),
            play_integrity_verifier: Arc::new(Es256PlayIntegrityVerifier::new(pi_verifying_key)),
            ios_app_id: TEST_IOS_APP_ID.to_string(),
            ios_allow_dev_aaguid,
            challenge_ttl_seconds: DEFAULT_CHALLENGE_TTL_SECONDS,
            leaf_cert_ttl_days: DEFAULT_LEAF_CERT_TTL_DAYS,
        };

        let app = build_router(AppState {
            store: Arc::new(InMemoryStore::new()),
            config,
            clock: Arc::new(clock.clone()),
        });

        Self {
            app,
            clock,
            locus_root_pem: locus_root_cert.pem(),
            locus_inter_spki_der,
            google_root,
            apple_root,
            play_integrity_signing_key: pi_signing_key,
        }
    }

    async fn call_json(
        &self,
        method: Method,
        uri: &str,
        body: Option<serde_json::Value>,
    ) -> (StatusCode, serde_json::Value) {
        let req_builder = Request::builder().method(method).uri(uri);
        let req = match body {
            Some(json_val) => req_builder
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&json_val).unwrap()))
                .unwrap(),
            None => req_builder.body(Body::empty()).unwrap(),
        };
        let resp = self.app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let parsed = serde_json::from_slice(&bytes).unwrap_or_else(|e| {
            panic!("non-JSON response ({status}): {e} body={}", String::from_utf8_lossy(&bytes))
        });
        (status, parsed)
    }

    async fn issue_challenge(&self) -> (ChallengeResponse, Vec<u8>) {
        let (status, json) = self
            .call_json(Method::POST, "/v1/attest/challenge", None)
            .await;
        assert_eq!(status, StatusCode::CREATED, "{json}");
        let ch: ChallengeResponse = serde_json::from_value(json).unwrap();
        let nonce_bytes = URL_SAFE_NO_PAD.decode(&ch.nonce_b64).unwrap();
        assert_eq!(nonce_bytes.len(), 32);
        (ch, nonce_bytes)
    }

    fn sign_play_integrity_jws(
        &self,
        nonce: &[u8],
        package_name: &str,
        app_verdict: &str,
        device_verdicts: &[&str],
        mock_location_detected: Option<bool>,
    ) -> String {
        let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&json!({ "alg": "ES256", "typ": "JWT" })).unwrap());
        let mut payload = json!({
            "requestDetails": {
                "requestPackageName": package_name,
                "nonce": URL_SAFE_NO_PAD.encode(nonce)
            },
            "appIntegrity": {
                "appRecognitionVerdict": app_verdict
            },
            "deviceIntegrity": {
                "deviceRecognitionVerdict": device_verdicts
            }
        });
        if let Some(mock) = mock_location_detected {
            payload["environmentDetails"] = json!({ "mockLocationDetected": mock });
        }
        let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap());
        let signing_input = format!("{header_b64}.{payload_b64}");
        let sig: Signature = self.play_integrity_signing_key.sign(signing_input.as_bytes());
        let sig_b64 = URL_SAFE_NO_PAD.encode(sig.to_bytes());
        format!("{signing_input}.{sig_b64}")
    }
}

fn make_ca(cn: &str, path_len: u8, now: OffsetDateTime) -> (Certificate, KeyPair) {
    let kp = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::OrganizationName, "Locus Test Org");
    dn.push(DnType::CommonName, cn);
    params.distinguished_name = dn;
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(path_len));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.not_before = now - Duration::days(1);
    params.not_after = now + Duration::days(365);
    let cert = params.self_signed(&kp).unwrap();
    (cert, kp)
}

fn make_signed_ca(
    cn: &str,
    issuer_cert: &Certificate,
    issuer_key: &KeyPair,
    now: OffsetDateTime,
) -> (Certificate, KeyPair) {
    let kp = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::OrganizationName, "Locus Test Org");
    dn.push(DnType::CommonName, cn);
    params.distinguished_name = dn;
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.use_authority_key_identifier_extension = true;
    params.not_before = now - Duration::days(1);
    params.not_after = now + Duration::days(180);
    let cert = params.signed_by(&kp, issuer_cert, issuer_key).unwrap();
    (cert, kp)
}

// --- Minimal DER encoders for building synthetic Android & iOS attestation extensions ---

fn der_len(len: usize, out: &mut Vec<u8>) {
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
        out.push(0x80 | buf.len() as u8);
        out.extend_from_slice(&buf);
    }
}

fn der_tlv(tag: u8, val: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    der_len(val.len(), &mut out);
    out.extend_from_slice(val);
    out
}

fn der_seq(items: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for item in items {
        body.extend_from_slice(item);
    }
    der_tlv(0x30, &body)
}

fn der_int(v: u8) -> Vec<u8> {
    der_tlv(0x02, &[v])
}

fn der_enum(v: u8) -> Vec<u8> {
    der_tlv(0x0a, &[v])
}

fn der_bool(v: bool) -> Vec<u8> {
    der_tlv(0x01, &[if v { 0xff } else { 0x00 }])
}

fn der_octet(data: &[u8]) -> Vec<u8> {
    der_tlv(0x04, data)
}

fn oid_components(oid: &str) -> Vec<u64> {
    oid.split('.').map(|s| s.parse().unwrap()).collect()
}

struct AndroidExtOpts<'a> {
    attestation_security_level: u64,
    keymaster_security_level: u64,
    challenge: &'a [u8],
    device_locked: bool,
    verified_boot_state: u64,
    origin: Option<u64>,
    duplicate_rot: bool,
    duplicate_origin: bool,
}

fn build_android_key_description_opts(opts: AndroidExtOpts<'_>) -> Vec<u8> {
    let mut tee_fields = Vec::new();
    if let Some(orig) = opts.origin {
        let orig_int = der_int(orig as u8);
        // [702] EXPLICIT => 0xbf 0x85 0x3e
        let mut orig_tagged = vec![0xbf, 0x85, 0x3e];
        der_len(orig_int.len(), &mut orig_tagged);
        orig_tagged.extend_from_slice(&orig_int);
        tee_fields.push(orig_tagged.clone());
        if opts.duplicate_origin {
            tee_fields.push(orig_tagged);
        }
    }

    let rot_seq = der_seq(&[
        der_octet(&[0xab; 32]),
        der_bool(opts.device_locked),
        der_enum(opts.verified_boot_state as u8),
        der_octet(&[0xcd; 32]),
    ]);
    // [704] EXPLICIT => 0xbf 0x85 0x40
    let mut rot_tagged = vec![0xbf, 0x85, 0x40];
    der_len(rot_seq.len(), &mut rot_tagged);
    rot_tagged.extend_from_slice(&rot_seq);
    tee_fields.push(rot_tagged.clone());
    if opts.duplicate_rot {
        tee_fields.push(rot_tagged);
    }

    let software_enforced = der_seq(&[]);
    let tee_enforced = der_seq(&tee_fields);

    der_seq(&[
        der_int(4), // attestationVersion
        der_enum(opts.attestation_security_level as u8),
        der_int(4), // keymasterVersion
        der_enum(opts.keymaster_security_level as u8),
        der_octet(opts.challenge),
        der_octet(&[]),
        software_enforced,
        tee_enforced,
    ])
}

fn build_android_key_description(
    attestation_security_level: u64,
    keymaster_security_level: u64,
    challenge: &[u8],
    device_locked: bool,
    verified_boot_state: u64,
) -> Vec<u8> {
    build_android_key_description_opts(AndroidExtOpts {
        attestation_security_level,
        keymaster_security_level,
        challenge,
        device_locked,
        verified_boot_state,
        origin: Some(KEY_ORIGIN_GENERATED),
        duplicate_rot: false,
        duplicate_origin: false,
    })
}

fn build_android_chain_with_ext(
    root: &(Certificate, KeyPair),
    now: OffsetDateTime,
    ext_der: Vec<u8>,
    leaf_is_ca: bool,
) -> (Vec<String>, KeyPair) {
    let (inter_cert, inter_key) = make_signed_ca("Android Attest Intermediate", &root.0, &root.1, now);
    let device_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();

    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "Android Keystore Key");
    params.distinguished_name = dn;
    params.is_ca = if leaf_is_ca {
        IsCa::Ca(BasicConstraints::Constrained(0))
    } else {
        IsCa::NoCa
    };
    params.not_before = now - Duration::minutes(5);
    params.not_after = now + Duration::days(1);
    params.custom_extensions.push(CustomExtension::from_oid_content(
        &oid_components(ANDROID_KEY_ATTESTATION_OID),
        ext_der,
    ));

    let leaf_cert = params.signed_by(&device_key, &inter_cert, &inter_key).unwrap();
    let chain = vec![
        BASE64_STD.encode(leaf_cert.der()),
        BASE64_STD.encode(inter_cert.der()),
        BASE64_STD.encode(root.0.der()),
    ];
    (chain, device_key)
}

fn build_android_chain(
    root: &(Certificate, KeyPair),
    now: OffsetDateTime,
    att_sec: u64,
    km_sec: u64,
    challenge: &[u8],
    device_locked: bool,
    verified_boot_state: u64,
) -> (Vec<String>, KeyPair) {
    let ext_der = build_android_key_description(
        att_sec,
        km_sec,
        challenge,
        device_locked,
        verified_boot_state,
    );
    build_android_chain_with_ext(root, now, ext_der, false)
}

#[derive(Clone)]
struct IosBuildOpts {
    fmt: &'static str,
    app_id: &'static str,
    aaguid: [u8; 16],
    sign_count: u32,
    nonce_override: Option<Vec<u8>>,
    include_cose_key: bool,
    corrupt_cose_x: bool,
}

impl Default for IosBuildOpts {
    fn default() -> Self {
        Self {
            fmt: "apple-appattest",
            app_id: TEST_IOS_APP_ID,
            aaguid: APPLE_AAGUID_PRODUCTION,
            sign_count: 0,
            nonce_override: None,
            include_cose_key: true,
            corrupt_cose_x: false,
        }
    }
}

fn build_ios_attestation(
    root: &(Certificate, KeyPair),
    now: OffsetDateTime,
    challenge_nonce: &[u8],
    opts: IosBuildOpts,
) -> (IosAttestationPayload, KeyPair) {
    let (inter_cert, inter_key) = make_signed_ca("Apple App Attest CA", &root.0, &root.1, now);
    let device_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let signing_key = SigningKey::from_pkcs8_pem(&device_key.serialize_pem()).unwrap();
    let uncompressed = signing_key.verifying_key().to_encoded_point(false);
    let uncompressed_bytes = uncompressed.as_bytes();
    let key_id: [u8; 32] = Sha256::digest(uncompressed_bytes).into();

    // Build authData = rpIdHash(32) || flags(1) || signCount(4) || aaguid(16) || credIdLen(2) || credId(32) || [COSE_Key]
    let mut auth_data = Vec::new();
    auth_data.extend_from_slice(&Sha256::digest(opts.app_id.as_bytes()));
    auth_data.push(0x40); // AT flag
    auth_data.extend_from_slice(&opts.sign_count.to_be_bytes());
    auth_data.extend_from_slice(&opts.aaguid);
    auth_data.extend_from_slice(&(key_id.len() as u16).to_be_bytes());
    auth_data.extend_from_slice(&key_id);

    if opts.include_cose_key {
        let mut x = uncompressed_bytes[1..33].to_vec();
        if opts.corrupt_cose_x {
            x[0] ^= 0xff;
        }
        let y = uncompressed_bytes[33..65].to_vec();
        let cose_map = Value::Map(vec![
            (Value::Integer(1.into()), Value::Integer(2.into())),   // kty: EC2
            (Value::Integer(3.into()), Value::Integer((-7).into())), // alg: ES256
            (Value::Integer((-1).into()), Value::Integer(1.into())), // crv: P-256
            (Value::Integer((-2).into()), Value::Bytes(x)),
            (Value::Integer((-3).into()), Value::Bytes(y)),
        ]);
        ciborium::ser::into_writer(&cose_map, &mut auth_data).unwrap();
    }

    let apple_nonce = match opts.nonce_override {
        Some(n) => n,
        None => {
            let client_data_hash = Sha256::digest(challenge_nonce);
            let mut h = Sha256::new();
            h.update(&auth_data);
            h.update(client_data_hash);
            h.finalize().to_vec()
        }
    };

    // Apple nonce extension: SEQUENCE { [1] EXPLICIT OCTET STRING }
    let ext_der = der_seq(&[der_tlv(0xa1, &der_octet(&apple_nonce))]);

    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "App Attest Cred Cert");
    params.distinguished_name = dn;
    params.is_ca = IsCa::NoCa;
    params.not_before = now - Duration::minutes(5);
    params.not_after = now + Duration::days(1);
    params.custom_extensions.push(CustomExtension::from_oid_content(
        &oid_components(APPLE_APP_ATTEST_NONCE_OID),
        ext_der,
    ));
    let leaf_cert = params.signed_by(&device_key, &inter_cert, &inter_key).unwrap();

    let att_obj = Value::Map(vec![
        (Value::Text("fmt".to_string()), Value::Text(opts.fmt.to_string())),
        (
            Value::Text("attStmt".to_string()),
            Value::Map(vec![(
                Value::Text("x5c".to_string()),
                Value::Array(vec![
                    Value::Bytes(leaf_cert.der().to_vec()),
                    Value::Bytes(inter_cert.der().to_vec()),
                ]),
            )]),
        ),
        (Value::Text("authData".to_string()), Value::Bytes(auth_data)),
    ]);

    let mut cbor_bytes = Vec::new();
    ciborium::ser::into_writer(&att_obj, &mut cbor_bytes).unwrap();

    let payload = IosAttestationPayload {
        attestation_object_b64: BASE64_STD.encode(&cbor_bytes),
        key_id_b64: Some(BASE64_STD.encode(key_id)),
        is_simulated_location: Some(false),
        signing_public_key_spki_b64: Some(BASE64_STD.encode(device_key.public_key_der())),
    };
    (payload, device_key)
}

fn make_test_jpeg() -> Vec<u8> {
    let img: ImageBuffer<Rgb<u8>, Vec<u8>> =
        ImageBuffer::from_fn(64, 64, |x, y| Rgb([(x * 3) as u8, (y * 3) as u8, 128]));
    let mut buf = Cursor::new(Vec::new());
    img.write_to(&mut buf, image::ImageFormat::Jpeg).unwrap();
    buf.into_inner()
}

struct EnrolledTsaSigner {
    device_key_pem: String,
    chain_der: Vec<Vec<u8>>,
    tsa_pki: TestPki,
}

impl C2paSigner for EnrolledTsaSigner {
    fn sign(&self, data: &[u8]) -> Result<Vec<u8>, c2pa::Error> {
        let sk = SigningKey::from_pkcs8_pem(&self.device_key_pem)
            .map_err(|e| c2pa::Error::OtherError(Box::new(e)))?;
        let sig: Signature = sk.sign(data);
        Ok(sig.to_bytes().to_vec())
    }

    fn alg(&self) -> SigningAlg {
        SigningAlg::Es256
    }

    fn certs(&self) -> Result<Vec<Vec<u8>>, c2pa::Error> {
        Ok(self.chain_der.clone())
    }

    fn reserve_size(&self) -> usize {
        let cert_len: usize = self.chain_der.iter().map(Vec::len).sum();
        let tsa_len: usize = self.tsa_pki.tsa_chain_der.iter().map(Vec::len).sum();
        12_000 + cert_len + tsa_len
    }

    fn send_timestamp_request(
        &self,
        message: &[u8],
        _context: &Context,
    ) -> Option<Result<Vec<u8>, c2pa::Error>> {
        let res = (|| -> Result<Vec<u8>, c2pa::Error> {
            let req_der = self.timestamp_request_body(message)?;
            self.tsa_pki
                .issue_rfc3161_response(&req_der)
                .map_err(|e| c2pa::Error::OtherError(Box::new(e)))
        })();
        Some(res)
    }
}

fn parse_pem_chain_der(pem_chain: &str) -> Vec<Vec<u8>> {
    let mut certs = Vec::new();
    let mut rest = pem_chain.as_bytes();
    while !rest.iter().all(|b| b.is_ascii_whitespace()) {
        let (next, pem) = parse_x509_pem(rest).expect("valid PEM cert in chain");
        certs.push(pem.contents);
        rest = next;
    }
    certs
}

fn sign_jpeg_with_enrolled_cert(
    enrolled: &EnrollResponse,
    device_key: &KeyPair,
    locus_root_pem: &str,
    tsa_pki: &TestPki,
) -> Vec<u8> {
    let signer = EnrolledTsaSigner {
        device_key_pem: device_key.serialize_pem(),
        chain_der: parse_pem_chain_der(&enrolled.cert_chain_pem),
        tsa_pki: tsa_pki.clone(),
    };
    let ctx = build_context_with_signer(
        locus_root_pem,
        Some(&tsa_pki.root_ca_pem),
        Some(signer),
    )
    .expect("build c2pa context with RFC 3161 TSA");

    let raw = RawLocationAssertion {
        raw_lat_microdeg: 9_098_123,
        raw_lon_microdeg: 7_402_987,
        bx: 16_354_999,
        by: 10_830_000,
        bz: 11_000_000,
        captured_at_utc: 1_798_671_600,
        salt_hex: "07".repeat(32),
        raw_marker: "LOCUS_ATTEST_TEST".to_string(),
    };
    let comm = CaptureCommitments {
        location_commitment_sha256: "aa".repeat(32),
        tile_merkle_root: "0xorigroot".to_string(),
        tsa_status: TsaStatus::Verified,
        tsa_timestamp_utc: Some(1_798_671_610),
        cert_serial_hex: enrolled.serial_hex.clone(),
    };
    sign_initial_capture(&ctx, &make_test_jpeg(), &raw, &comm).expect("sign jpeg")
}

#[tokio::test]
async fn healthz_ok() {
    let h = TestHarness::new(false);
    let (status, json) = h.call_json(Method::GET, "/healthz", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["status"], "ok");
    assert_eq!(json["service"], "attest-ca");
}

#[tokio::test]
async fn android_strongbox_enroll_signs_c2pa_and_verifies_and_revokes() {
    let h = TestHarness::new(false);
    let (ch, nonce) = h.issue_challenge().await;

    let (chain, device_key) = build_android_chain(
        &h.google_root,
        h.clock.now_utc(),
        SECURITY_LEVEL_STRONGBOX,
        SECURITY_LEVEL_STRONGBOX,
        &nonce,
        true,
        VERIFIED_BOOT_VERIFIED,
    );
    let pi_token = h.sign_play_integrity_jws(
        &nonce,
        TEST_ANDROID_PKG,
        "PLAY_RECOGNIZED",
        &["MEETS_STRONG_INTEGRITY"],
        Some(false),
    );
    let req = EnrollRequest {
        nonce_b64: ch.nonce_b64.clone(),
        attestation: AttestationProof::Android(AndroidAttestationPayload {
            cert_chain_der_b64: chain,
            play_integrity_token: pi_token,
            location_is_mock: Some(false),
            signing_public_key_spki_b64: Some(BASE64_STD.encode(device_key.public_key_der())),
        }),
    };

    let (status, json) = h
        .call_json(
            Method::POST,
            "/v1/attest/enroll",
            Some(serde_json::to_value(&req).unwrap()),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{json}");
    let enrolled: EnrollResponse = serde_json::from_value(json).unwrap();
    assert_eq!(enrolled.platform, Platform::AndroidStrongbox);
    assert_eq!(
        enrolled.expires_at_utc - enrolled.issued_at_utc,
        DEFAULT_LEAF_CERT_TTL_DAYS * 86_400
    );
    assert!(!enrolled.recovery_code.is_empty());

    // Confirm C2PA v2.3 X.509 cert profile: leaf + intermediate only (NO Root CA in x5chain).
    let (rest, leaf_pem) = parse_x509_pem(enrolled.cert_chain_pem.as_bytes()).unwrap();
    let (rest2, inter_pem) = parse_x509_pem(rest).unwrap();
    assert!(rest2.iter().all(|b| b.is_ascii_whitespace()), "expected exactly 2 certs (no Root CA)");
    let (_, leaf_x509) = X509Certificate::from_der(&leaf_pem.contents).unwrap();
    let (_, inter_x509) = X509Certificate::from_der(&inter_pem.contents).unwrap();
    assert!(!leaf_x509.is_ca());
    assert!(leaf_x509.get_extension_unique(&OID_X509_EXT_KEY_USAGE).unwrap().is_some());
    assert!(leaf_x509.get_extension_unique(&OID_X509_EXT_EXTENDED_KEY_USAGE).unwrap().is_some());
    assert!(leaf_x509.get_extension_unique(&OID_X509_EXT_AUTHORITY_KEY_IDENTIFIER).unwrap().is_some());
    let aki = leaf_x509.get_extension_unique(&OID_X509_EXT_AUTHORITY_KEY_IDENTIFIER).unwrap().unwrap();
    let ski = inter_x509.get_extension_unique(&OID_X509_EXT_SUBJECT_KEY_IDENTIFIER).unwrap().unwrap();
    if let (ParsedExtension::AuthorityKeyIdentifier(a), ParsedExtension::SubjectKeyIdentifier(s)) =
        (aki.parsed_extension(), ski.parsed_extension())
    {
        assert_eq!(a.key_identifier.as_ref().unwrap().0, s.0);
    } else {
        panic!("expected AKI/SKI extensions");
    }

    // (a) Sign a JPEG with the issued 7-day cert + RFC 3161 TSA and verify via locus_core.
    let tsa_pki = TestPki::generate(&[0x7a, 0x7b, 0x7c]).unwrap();
    let signed_jpeg =
        sign_jpeg_with_enrolled_cert(&enrolled, &device_key, &h.locus_root_pem, &tsa_pki);
    let report = verify_asset_with_tsa_anchor(
        &signed_jpeg,
        &h.locus_root_pem,
        Some(&tsa_pki.root_ca_pem),
        &CrlSnapshot::default(),
        &RejectAllZkVerifier,
    );
    assert_eq!(report.verdict, Verdict::Verified, "{report:?}");
    assert!(report.c2pa_trusted);
    assert!(!report.cert_revoked);
    assert_eq!(report.cert_serial_hex.as_deref(), Some(enrolled.serial_hex.as_str()));

    // (j1) Revocation with wrong recovery code MUST fail closed (401).
    let (bad_status, _) = h
        .call_json(
            Method::POST,
            "/v1/crl/revoke",
            Some(serde_json::to_value(RevokeRequest {
                serial_hex: enrolled.serial_hex.clone(),
                recovery_code: "wrong-recovery-code".to_string(),
                reason: Some("lost_device".to_string()),
            }).unwrap()),
        )
        .await;
    assert_eq!(bad_status, StatusCode::UNAUTHORIZED);

    // (j2) Revocation with valid recovery code updates signed GET /v1/crl.
    let (ok_status, revoke_json) = h
        .call_json(
            Method::POST,
            "/v1/crl/revoke",
            Some(serde_json::to_value(RevokeRequest {
                serial_hex: enrolled.serial_hex.clone(),
                recovery_code: enrolled.recovery_code.clone(),
                reason: Some("lost_device".to_string()),
            }).unwrap()),
        )
        .await;
    assert_eq!(ok_status, StatusCode::OK, "{revoke_json}");

    let (crl_status, crl_json) = h.call_json(Method::GET, "/v1/crl", None).await;
    assert_eq!(crl_status, StatusCode::OK);
    let bundle: CrlBundle = serde_json::from_value(crl_json.clone()).unwrap();
    assert!(bundle.expires_at_utc > bundle.issued_at_utc);
    bundle.verify_signature(&h.locus_inter_spki_der).expect("valid CRL signature");
    let mut tampered = bundle.clone();
    tampered.expires_at_utc += 3600;
    assert!(tampered.verify_signature(&h.locus_inter_spki_der).is_err());
    assert!(bundle.revoked_serials_hex.contains(&enrolled.serial_hex));

    // Must deserialize directly as locus_core::CrlSnapshot and fail closed verify_asset_with_tsa_anchor.
    let snapshot: CrlSnapshot = serde_json::from_value(crl_json).unwrap();
    let revoked_report = verify_asset_with_tsa_anchor(
        &signed_jpeg,
        &h.locus_root_pem,
        Some(&tsa_pki.root_ca_pem),
        &snapshot,
        &RejectAllZkVerifier,
    );
    assert_eq!(revoked_report.verdict, Verdict::Failed);
    assert!(revoked_report.cert_revoked);
}

#[tokio::test]
async fn ios_app_attest_valid_enrollment_succeeds_and_signs_c2pa() {
    let h = TestHarness::new(false);
    let (ch, nonce) = h.issue_challenge().await;
    let (ios_payload, device_key) =
        build_ios_attestation(&h.apple_root, h.clock.now_utc(), &nonce, IosBuildOpts::default());

    let req = EnrollRequest {
        nonce_b64: ch.nonce_b64,
        attestation: AttestationProof::Ios(ios_payload),
    };
    let (status, json) = h
        .call_json(
            Method::POST,
            "/v1/attest/enroll",
            Some(serde_json::to_value(&req).unwrap()),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{json}");
    let enrolled: EnrollResponse = serde_json::from_value(json).unwrap();
    assert_eq!(enrolled.platform, Platform::IosAppAttest);

    let tsa_pki = TestPki::generate(&[0x7d, 0x7e, 0x7f]).unwrap();
    let signed_jpeg =
        sign_jpeg_with_enrolled_cert(&enrolled, &device_key, &h.locus_root_pem, &tsa_pki);
    let report = verify_asset_with_tsa_anchor(
        &signed_jpeg,
        &h.locus_root_pem,
        Some(&tsa_pki.root_ca_pem),
        &CrlSnapshot::default(),
        &RejectAllZkVerifier,
    );
    assert_eq!(report.verdict, Verdict::Verified, "{report:?}");
}

#[tokio::test]
async fn replayed_and_expired_nonces_rejected() {
    let h = TestHarness::new(false);

    // (c) Replayed nonce rejected.
    let (ch, nonce) = h.issue_challenge().await;
    let (chain, device_key) = build_android_chain(
        &h.google_root,
        h.clock.now_utc(),
        SECURITY_LEVEL_TEE,
        SECURITY_LEVEL_TEE,
        &nonce,
        true,
        VERIFIED_BOOT_VERIFIED,
    );
    let pi_token = h.sign_play_integrity_jws(
        &nonce,
        TEST_ANDROID_PKG,
        "PLAY_RECOGNIZED",
        &["MEETS_DEVICE_INTEGRITY"],
        Some(false),
    );
    let req = EnrollRequest {
        nonce_b64: ch.nonce_b64.clone(),
        attestation: AttestationProof::Android(AndroidAttestationPayload {
            cert_chain_der_b64: chain,
            play_integrity_token: pi_token,
            location_is_mock: Some(false),
            signing_public_key_spki_b64: Some(BASE64_STD.encode(device_key.public_key_der())),
        }),
    };
    let (first_status, _) = h
        .call_json(Method::POST, "/v1/attest/enroll", Some(serde_json::to_value(&req).unwrap()))
        .await;
    assert_eq!(first_status, StatusCode::CREATED);

    let (replay_status, replay_json) = h
        .call_json(Method::POST, "/v1/attest/enroll", Some(serde_json::to_value(&req).unwrap()))
        .await;
    assert_eq!(replay_status, StatusCode::UNAUTHORIZED, "{replay_json}");
    assert_eq!(replay_json["code"], "CHALLENGE_INVALID_OR_EXPIRED");

    // (d) Expired nonce rejected (advance past 60s TTL).
    let (ch2, nonce2) = h.issue_challenge().await;
    h.clock.advance_seconds(61);
    let (chain2, key2) = build_android_chain(
        &h.google_root,
        h.clock.now_utc(),
        SECURITY_LEVEL_STRONGBOX,
        SECURITY_LEVEL_STRONGBOX,
        &nonce2,
        true,
        VERIFIED_BOOT_VERIFIED,
    );
    let pi2 = h.sign_play_integrity_jws(
        &nonce2,
        TEST_ANDROID_PKG,
        "PLAY_RECOGNIZED",
        &["MEETS_STRONG_INTEGRITY"],
        Some(false),
    );
    let req2 = EnrollRequest {
        nonce_b64: ch2.nonce_b64,
        attestation: AttestationProof::Android(AndroidAttestationPayload {
            cert_chain_der_b64: chain2,
            play_integrity_token: pi2,
            location_is_mock: Some(false),
            signing_public_key_spki_b64: Some(BASE64_STD.encode(key2.public_key_der())),
        }),
    };
    let (exp_status, exp_json) = h
        .call_json(Method::POST, "/v1/attest/enroll", Some(serde_json::to_value(&req2).unwrap()))
        .await;
    assert_eq!(exp_status, StatusCode::UNAUTHORIZED, "{exp_json}");
}

#[tokio::test]
async fn android_rejects_unlocked_bootloader_software_key_untrusted_root_and_integrity_failures() {
    let h = TestHarness::new(false);

    // (e) Unlocked bootloader rejected.
    let (ch, nonce) = h.issue_challenge().await;
    let (chain, _) = build_android_chain(
        &h.google_root,
        h.clock.now_utc(),
        SECURITY_LEVEL_STRONGBOX,
        SECURITY_LEVEL_STRONGBOX,
        &nonce,
        false,
        VERIFIED_BOOT_VERIFIED,
    );
    let pi = h.sign_play_integrity_jws(&nonce, TEST_ANDROID_PKG, "PLAY_RECOGNIZED", &["MEETS_STRONG_INTEGRITY"], Some(false));
    let (s, j) = h
        .call_json(
            Method::POST,
            "/v1/attest/enroll",
            Some(serde_json::to_value(EnrollRequest {
                nonce_b64: ch.nonce_b64,
                attestation: AttestationProof::Android(AndroidAttestationPayload {
                    cert_chain_der_b64: chain,
                    play_integrity_token: pi,
                    location_is_mock: Some(false),
                    signing_public_key_spki_b64: None,
                }),
            }).unwrap()),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{j}");

    // (e2) Unverified boot state (SelfSigned = 1) rejected.
    let (ch, nonce) = h.issue_challenge().await;
    let (chain, _) = build_android_chain(
        &h.google_root,
        h.clock.now_utc(),
        SECURITY_LEVEL_STRONGBOX,
        SECURITY_LEVEL_STRONGBOX,
        &nonce,
        true,
        1,
    );
    let pi = h.sign_play_integrity_jws(&nonce, TEST_ANDROID_PKG, "PLAY_RECOGNIZED", &["MEETS_STRONG_INTEGRITY"], Some(false));
    let (s, j) = h
        .call_json(
            Method::POST,
            "/v1/attest/enroll",
            Some(serde_json::to_value(EnrollRequest {
                nonce_b64: ch.nonce_b64,
                attestation: AttestationProof::Android(AndroidAttestationPayload {
                    cert_chain_der_b64: chain,
                    play_integrity_token: pi,
                    location_is_mock: Some(false),
                    signing_public_key_spki_b64: None,
                }),
            }).unwrap()),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{j}");

    // (f) Software-only key rejected.
    let (ch, nonce) = h.issue_challenge().await;
    let (chain, _) = build_android_chain(
        &h.google_root,
        h.clock.now_utc(),
        SECURITY_LEVEL_SOFTWARE,
        SECURITY_LEVEL_SOFTWARE,
        &nonce,
        true,
        VERIFIED_BOOT_VERIFIED,
    );
    let pi = h.sign_play_integrity_jws(&nonce, TEST_ANDROID_PKG, "PLAY_RECOGNIZED", &["MEETS_DEVICE_INTEGRITY"], Some(false));
    let (s, j) = h
        .call_json(
            Method::POST,
            "/v1/attest/enroll",
            Some(serde_json::to_value(EnrollRequest {
                nonce_b64: ch.nonce_b64,
                attestation: AttestationProof::Android(AndroidAttestationPayload {
                    cert_chain_der_b64: chain,
                    play_integrity_token: pi,
                    location_is_mock: Some(false),
                    signing_public_key_spki_b64: None,
                }),
            }).unwrap()),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{j}");

    // (g) Untrusted root CA rejected.
    let rogue_root = make_ca("Rogue Fake Google Root", 1, h.clock.now_utc());
    let (ch, nonce) = h.issue_challenge().await;
    let (chain, _) = build_android_chain(
        &rogue_root,
        h.clock.now_utc(),
        SECURITY_LEVEL_STRONGBOX,
        SECURITY_LEVEL_STRONGBOX,
        &nonce,
        true,
        VERIFIED_BOOT_VERIFIED,
    );
    let pi = h.sign_play_integrity_jws(&nonce, TEST_ANDROID_PKG, "PLAY_RECOGNIZED", &["MEETS_STRONG_INTEGRITY"], Some(false));
    let (s, j) = h
        .call_json(
            Method::POST,
            "/v1/attest/enroll",
            Some(serde_json::to_value(EnrollRequest {
                nonce_b64: ch.nonce_b64,
                attestation: AttestationProof::Android(AndroidAttestationPayload {
                    cert_chain_der_b64: chain,
                    play_integrity_token: pi,
                    location_is_mock: Some(false),
                    signing_public_key_spki_b64: None,
                }),
            }).unwrap()),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{j}");

    // (h1) Failed Play Integrity device verdict rejected.
    let (ch, nonce) = h.issue_challenge().await;
    let (chain, _) = build_android_chain(
        &h.google_root,
        h.clock.now_utc(),
        SECURITY_LEVEL_STRONGBOX,
        SECURITY_LEVEL_STRONGBOX,
        &nonce,
        true,
        VERIFIED_BOOT_VERIFIED,
    );
    let bad_pi = h.sign_play_integrity_jws(&nonce, TEST_ANDROID_PKG, "PLAY_RECOGNIZED", &["MEETS_BASIC_INTEGRITY"], Some(false));
    let (s, j) = h
        .call_json(
            Method::POST,
            "/v1/attest/enroll",
            Some(serde_json::to_value(EnrollRequest {
                nonce_b64: ch.nonce_b64,
                attestation: AttestationProof::Android(AndroidAttestationPayload {
                    cert_chain_der_b64: chain,
                    play_integrity_token: bad_pi,
                    location_is_mock: Some(false),
                    signing_public_key_spki_b64: None,
                }),
            }).unwrap()),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{j}");

    // (h2) Mock location detected inside Play Integrity verdict rejected.
    let (ch, nonce) = h.issue_challenge().await;
    let (chain, _) = build_android_chain(
        &h.google_root,
        h.clock.now_utc(),
        SECURITY_LEVEL_STRONGBOX,
        SECURITY_LEVEL_STRONGBOX,
        &nonce,
        true,
        VERIFIED_BOOT_VERIFIED,
    );
    let mock_pi = h.sign_play_integrity_jws(&nonce, TEST_ANDROID_PKG, "PLAY_RECOGNIZED", &["MEETS_STRONG_INTEGRITY"], Some(true));
    let (s, j) = h
        .call_json(
            Method::POST,
            "/v1/attest/enroll",
            Some(serde_json::to_value(EnrollRequest {
                nonce_b64: ch.nonce_b64,
                attestation: AttestationProof::Android(AndroidAttestationPayload {
                    cert_chain_der_b64: chain,
                    play_integrity_token: mock_pi,
                    location_is_mock: Some(false),
                    signing_public_key_spki_b64: None,
                }),
            }).unwrap()),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{j}");

    // (h3) Explicit location_is_mock=true rejected.
    let (ch, nonce) = h.issue_challenge().await;
    let (chain, _) = build_android_chain(
        &h.google_root,
        h.clock.now_utc(),
        SECURITY_LEVEL_STRONGBOX,
        SECURITY_LEVEL_STRONGBOX,
        &nonce,
        true,
        VERIFIED_BOOT_VERIFIED,
    );
    let pi = h.sign_play_integrity_jws(&nonce, TEST_ANDROID_PKG, "PLAY_RECOGNIZED", &["MEETS_STRONG_INTEGRITY"], Some(false));
    let (s, j) = h
        .call_json(
            Method::POST,
            "/v1/attest/enroll",
            Some(serde_json::to_value(EnrollRequest {
                nonce_b64: ch.nonce_b64,
                attestation: AttestationProof::Android(AndroidAttestationPayload {
                    cert_chain_der_b64: chain,
                    play_integrity_token: pi,
                    location_is_mock: Some(true),
                    signing_public_key_spki_b64: None,
                }),
            }).unwrap()),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{j}");
}

#[tokio::test]
async fn ios_rejects_bad_cbor_wrong_rpid_bad_nonce_nonzero_count_wrong_aaguid_and_untrusted_root() {
    let h = TestHarness::new(false);

    // (i1) Malformed CBOR rejected.
    let (ch, _) = h.issue_challenge().await;
    let (s, j) = h
        .call_json(
            Method::POST,
            "/v1/attest/enroll",
            Some(serde_json::to_value(EnrollRequest {
                nonce_b64: ch.nonce_b64,
                attestation: AttestationProof::Ios(IosAttestationPayload {
                    attestation_object_b64: BASE64_STD.encode(b"\xff\xff\xffnot-cbor"),
                    key_id_b64: None,
                    is_simulated_location: Some(false),
                    signing_public_key_spki_b64: None,
                }),
            }).unwrap()),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{j}");

    // (i2) Wrong rpIdHash rejected.
    let (ch, nonce) = h.issue_challenge().await;
    let (payload, _) = build_ios_attestation(
        &h.apple_root,
        h.clock.now_utc(),
        &nonce,
        IosBuildOpts {
            app_id: "OTHER99999.com.attacker.app",
            ..Default::default()
        },
    );
    let (s, j) = h
        .call_json(
            Method::POST,
            "/v1/attest/enroll",
            Some(serde_json::to_value(EnrollRequest {
                nonce_b64: ch.nonce_b64,
                attestation: AttestationProof::Ios(payload),
            }).unwrap()),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{j}");

    // (i3) Bad nonce extension rejected.
    let (ch, nonce) = h.issue_challenge().await;
    let (payload, _) = build_ios_attestation(
        &h.apple_root,
        h.clock.now_utc(),
        &nonce,
        IosBuildOpts {
            nonce_override: Some(vec![0x42; 32]),
            ..Default::default()
        },
    );
    let (s, j) = h
        .call_json(
            Method::POST,
            "/v1/attest/enroll",
            Some(serde_json::to_value(EnrollRequest {
                nonce_b64: ch.nonce_b64,
                attestation: AttestationProof::Ios(payload),
            }).unwrap()),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{j}");

    // (i4) Non-zero signCount rejected.
    let (ch, nonce) = h.issue_challenge().await;
    let (payload, _) = build_ios_attestation(
        &h.apple_root,
        h.clock.now_utc(),
        &nonce,
        IosBuildOpts {
            sign_count: 1,
            ..Default::default()
        },
    );
    let (s, j) = h
        .call_json(
            Method::POST,
            "/v1/attest/enroll",
            Some(serde_json::to_value(EnrollRequest {
                nonce_b64: ch.nonce_b64,
                attestation: AttestationProof::Ios(payload),
            }).unwrap()),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{j}");

    // (i5) Dev AAGUID rejected when ios_allow_dev_aaguid == false.
    let (ch, nonce) = h.issue_challenge().await;
    let (payload, _) = build_ios_attestation(
        &h.apple_root,
        h.clock.now_utc(),
        &nonce,
        IosBuildOpts {
            aaguid: APPLE_AAGUID_DEVELOPMENT,
            ..Default::default()
        },
    );
    let (s, j) = h
        .call_json(
            Method::POST,
            "/v1/attest/enroll",
            Some(serde_json::to_value(EnrollRequest {
                nonce_b64: ch.nonce_b64,
                attestation: AttestationProof::Ios(payload),
            }).unwrap()),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{j}");

    // (i6) Mismatched COSE_Key x-coordinate rejected.
    let (ch, nonce) = h.issue_challenge().await;
    let (payload, _) = build_ios_attestation(
        &h.apple_root,
        h.clock.now_utc(),
        &nonce,
        IosBuildOpts {
            corrupt_cose_x: true,
            ..Default::default()
        },
    );
    let (s, j) = h
        .call_json(
            Method::POST,
            "/v1/attest/enroll",
            Some(serde_json::to_value(EnrollRequest {
                nonce_b64: ch.nonce_b64,
                attestation: AttestationProof::Ios(payload),
            }).unwrap()),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{j}");

    // (g2) Untrusted Apple Root CA rejected.
    let rogue_apple = make_ca("Rogue Apple Root", 1, h.clock.now_utc());
    let (ch, nonce) = h.issue_challenge().await;
    let (payload, _) = build_ios_attestation(
        &rogue_apple,
        h.clock.now_utc(),
        &nonce,
        IosBuildOpts::default(),
    );
    let (s, j) = h
        .call_json(
            Method::POST,
            "/v1/attest/enroll",
            Some(serde_json::to_value(EnrollRequest {
                nonce_b64: ch.nonce_b64,
                attestation: AttestationProof::Ios(payload),
            }).unwrap()),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{j}");

    // (h4) Simulated location flag rejected on iOS.
    let (ch, nonce) = h.issue_challenge().await;
    let (mut payload, _) =
        build_ios_attestation(&h.apple_root, h.clock.now_utc(), &nonce, IosBuildOpts::default());
    payload.is_simulated_location = Some(true);
    let (s, j) = h
        .call_json(
            Method::POST,
            "/v1/attest/enroll",
            Some(serde_json::to_value(EnrollRequest {
                nonce_b64: ch.nonce_b64,
                attestation: AttestationProof::Ios(payload),
            }).unwrap()),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{j}");
}

#[tokio::test]
async fn android_rejects_imported_key_missing_origin_duplicate_tags_ca_leaf_and_nonminimal_der() {
    let h = TestHarness::new(false);

    // Imported key (origin == 2) MUST be rejected.
    let (ch, nonce) = h.issue_challenge().await;
    let ext = build_android_key_description_opts(AndroidExtOpts {
        attestation_security_level: SECURITY_LEVEL_STRONGBOX,
        keymaster_security_level: SECURITY_LEVEL_STRONGBOX,
        challenge: &nonce,
        device_locked: true,
        verified_boot_state: VERIFIED_BOOT_VERIFIED,
        origin: Some(2),
        duplicate_rot: false,
        duplicate_origin: false,
    });
    let (chain, _) = build_android_chain_with_ext(&h.google_root, h.clock.now_utc(), ext, false);
    let pi = h.sign_play_integrity_jws(&nonce, TEST_ANDROID_PKG, "PLAY_RECOGNIZED", &["MEETS_STRONG_INTEGRITY"], Some(false));
    let (s, j) = h
        .call_json(
            Method::POST,
            "/v1/attest/enroll",
            Some(serde_json::to_value(EnrollRequest {
                nonce_b64: ch.nonce_b64,
                attestation: AttestationProof::Android(AndroidAttestationPayload {
                    cert_chain_der_b64: chain,
                    play_integrity_token: pi,
                    location_is_mock: Some(false),
                    signing_public_key_spki_b64: None,
                }),
            }).unwrap()),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{j}");

    // Missing origin [702] MUST be rejected.
    let (ch, nonce) = h.issue_challenge().await;
    let ext = build_android_key_description_opts(AndroidExtOpts {
        attestation_security_level: SECURITY_LEVEL_STRONGBOX,
        keymaster_security_level: SECURITY_LEVEL_STRONGBOX,
        challenge: &nonce,
        device_locked: true,
        verified_boot_state: VERIFIED_BOOT_VERIFIED,
        origin: None,
        duplicate_rot: false,
        duplicate_origin: false,
    });
    let (chain, _) = build_android_chain_with_ext(&h.google_root, h.clock.now_utc(), ext, false);
    let pi = h.sign_play_integrity_jws(&nonce, TEST_ANDROID_PKG, "PLAY_RECOGNIZED", &["MEETS_STRONG_INTEGRITY"], Some(false));
    let (s, j) = h
        .call_json(
            Method::POST,
            "/v1/attest/enroll",
            Some(serde_json::to_value(EnrollRequest {
                nonce_b64: ch.nonce_b64,
                attestation: AttestationProof::Android(AndroidAttestationPayload {
                    cert_chain_der_b64: chain,
                    play_integrity_token: pi,
                    location_is_mock: Some(false),
                    signing_public_key_spki_b64: None,
                }),
            }).unwrap()),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{j}");

    // Duplicate rootOfTrust [704] tag MUST be rejected.
    let (ch, nonce) = h.issue_challenge().await;
    let ext = build_android_key_description_opts(AndroidExtOpts {
        attestation_security_level: SECURITY_LEVEL_STRONGBOX,
        keymaster_security_level: SECURITY_LEVEL_STRONGBOX,
        challenge: &nonce,
        device_locked: true,
        verified_boot_state: VERIFIED_BOOT_VERIFIED,
        origin: Some(KEY_ORIGIN_GENERATED),
        duplicate_rot: true,
        duplicate_origin: false,
    });
    let (chain, _) = build_android_chain_with_ext(&h.google_root, h.clock.now_utc(), ext, false);
    let pi = h.sign_play_integrity_jws(&nonce, TEST_ANDROID_PKG, "PLAY_RECOGNIZED", &["MEETS_STRONG_INTEGRITY"], Some(false));
    let (s, j) = h
        .call_json(
            Method::POST,
            "/v1/attest/enroll",
            Some(serde_json::to_value(EnrollRequest {
                nonce_b64: ch.nonce_b64,
                attestation: AttestationProof::Android(AndroidAttestationPayload {
                    cert_chain_der_b64: chain,
                    play_integrity_token: pi,
                    location_is_mock: Some(false),
                    signing_public_key_spki_b64: None,
                }),
            }).unwrap()),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{j}");

    // Duplicate origin [702] tag MUST be rejected.
    let (ch, nonce) = h.issue_challenge().await;
    let ext = build_android_key_description_opts(AndroidExtOpts {
        attestation_security_level: SECURITY_LEVEL_STRONGBOX,
        keymaster_security_level: SECURITY_LEVEL_STRONGBOX,
        challenge: &nonce,
        device_locked: true,
        verified_boot_state: VERIFIED_BOOT_VERIFIED,
        origin: Some(KEY_ORIGIN_GENERATED),
        duplicate_rot: false,
        duplicate_origin: true,
    });
    let (chain, _) = build_android_chain_with_ext(&h.google_root, h.clock.now_utc(), ext, false);
    let pi = h.sign_play_integrity_jws(&nonce, TEST_ANDROID_PKG, "PLAY_RECOGNIZED", &["MEETS_STRONG_INTEGRITY"], Some(false));
    let (s, j) = h
        .call_json(
            Method::POST,
            "/v1/attest/enroll",
            Some(serde_json::to_value(EnrollRequest {
                nonce_b64: ch.nonce_b64,
                attestation: AttestationProof::Android(AndroidAttestationPayload {
                    cert_chain_der_b64: chain,
                    play_integrity_token: pi,
                    location_is_mock: Some(false),
                    signing_public_key_spki_b64: None,
                }),
            }).unwrap()),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{j}");

    // CA-flagged leaf certificate MUST be rejected.
    let (ch, nonce) = h.issue_challenge().await;
    let ext = build_android_key_description(
        SECURITY_LEVEL_STRONGBOX,
        SECURITY_LEVEL_STRONGBOX,
        &nonce,
        true,
        VERIFIED_BOOT_VERIFIED,
    );
    let (chain, _) = build_android_chain_with_ext(&h.google_root, h.clock.now_utc(), ext, true);
    let pi = h.sign_play_integrity_jws(&nonce, TEST_ANDROID_PKG, "PLAY_RECOGNIZED", &["MEETS_STRONG_INTEGRITY"], Some(false));
    let (s, j) = h
        .call_json(
            Method::POST,
            "/v1/attest/enroll",
            Some(serde_json::to_value(EnrollRequest {
                nonce_b64: ch.nonce_b64,
                attestation: AttestationProof::Android(AndroidAttestationPayload {
                    cert_chain_der_b64: chain,
                    play_integrity_token: pi,
                    location_is_mock: Some(false),
                    signing_public_key_spki_b64: None,
                }),
            }).unwrap()),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{j}");

    // Non-minimal DER encodings MUST be rejected.
    assert!(read_der_element(&[0xbf, 0x80, 0x01, 0x00]).is_err());
    assert!(read_der_element(&[0xbf, 0x05, 0x00]).is_err());
    assert!(read_der_element(&[0x04, 0x81, 0x01, 0xaa]).is_err());
    assert!(der_to_u64(&[0x00, 0x01]).is_err());
}

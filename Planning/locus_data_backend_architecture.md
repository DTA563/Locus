# Locus — Data Storage & Minimal Backend Specification

> **Core Principle:** Keep the backend blind and boring. Raw photos, exact GPS coordinates, and private ZK witnesses never leave the user's phone.

---

## 1. On-Device Storage (Mobile — SQLite + SQLCipher)

The mobile app stores all sensitive state in an encrypted local **SQLite (SQLCipher)** database keyed via Android Keystore / iOS Keychain.

### Local Schema
```sql
-- Private vault of original unredacted captures (never synced)
CREATE TABLE captures (
    id TEXT PRIMARY KEY,              -- UUIDv7
    original_path TEXT NOT NULL,      -- Encrypted local file path
    c2pa_claim_hash TEXT NOT NULL,    -- SHA-256 of initial signed claim
    tile_merkle_root TEXT NOT NULL,   -- Poseidon root for ZK edit proofs
    raw_lat_microdeg INTEGER,         -- Private raw latitude
    raw_lon_microdeg INTEGER,         -- Private raw longitude
    captured_at_utc INTEGER NOT NULL,
    tsa_status TEXT NOT NULL,         -- 'VERIFIED' | 'PENDING_OFFLINE' | 'FAILED'
    tsa_token BLOB                    -- RFC 3161 timestamp response
);

-- Exported redacted shares (for user audit history)
CREATE TABLE exports (
    id TEXT PRIMARY KEY,
    capture_id TEXT NOT NULL REFERENCES captures(id) ON DELETE CASCADE,
    privacy_mode TEXT NOT NULL,       -- 'EXACT' | 'RADIUS' | 'HIDDEN'
    landmark_name TEXT,
    radius_meters INTEGER,
    edits_applied TEXT,               -- JSON summary: crop/blur rects
    exported_at_utc INTEGER NOT NULL
);

-- Saved landmark presets for 1-tap radius redaction
CREATE TABLE landmarks (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    ecef_x INTEGER NOT NULL,
    ecef_y INTEGER NOT NULL,
    ecef_z INTEGER NOT NULL,
    default_radius_m INTEGER NOT NULL DEFAULT 5000
);
```

---

## 2. Minimal Stateless Backend (`services/attest-ca/`)

**Stack:** Rust (`axum` + `tokio` + `sqlx`) + **PostgreSQL** (deployed on Fly.io, Railway, or self-hosted Docker).

### Responsibilities
1. **Challenge Nonce Issuance (`POST /v1/attest/challenge`):** Issues single-use, 60-second TTL cryptographic nonces to prevent replay attacks during hardware key enrollment.
2. **Hardware Attestation Verification & Cert Issuance (`POST /v1/attest/enroll`):**
   * Verifies Android Key Attestation X.509 chain against Google hardware roots + CRL, or Apple App Attest CBOR object against Apple roots.
   * Issues a short-lived (7-day) X.509 C2PA signing certificate bound to the device's attested public key.
3. **Certificate Revocation List (`GET /v1/crl`):** Serves a lightweight signed CRL/OCSP-like JSON bundle cached by the Web Verifier so compromised keys are rejected.

### Backend Database Schema (PostgreSQL — Zero PII)
```sql
CREATE TABLE attestation_challenges (
    nonce BYTEA PRIMARY KEY,
    expires_at TIMESTAMPTZ NOT NULL,
    consumed BOOLEAN NOT NULL DEFAULT FALSE
);

CREATE TABLE issued_certificates (
    serial_number TEXT PRIMARY KEY,
    public_key_sha256 BYTEA NOT NULL,
    platform TEXT NOT NULL,           -- 'android_strongbox' | 'android_tee' | 'ios_app_attest'
    issued_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    revocation_reason TEXT
);
```

---

## 3. Web Verifier State (Zero Database)

The Web Verifier (`apps/web-verifier/`) has **no backend database**. It runs entirely in-browser:
* Loads Locus's pinned root certificates and cached CRL at startup.
* Processes dropped files in an in-memory `ArrayBuffer` passed to the Rust/WASM Web Worker.
* Clears all buffers when the user resets or closes the tab.
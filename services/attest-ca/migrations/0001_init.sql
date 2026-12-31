-- Zero-PII schema for Locus Attest-CA.
-- Never stores photos, GPS coordinates, emails, phone numbers, or plaintext recovery codes.

CREATE TABLE IF NOT EXISTS attestation_challenges (
    nonce BYTEA PRIMARY KEY,
    expires_at TIMESTAMPTZ NOT NULL,
    consumed BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_attestation_challenges_expires_at
    ON attestation_challenges (expires_at)
    WHERE consumed = FALSE;

CREATE TABLE IF NOT EXISTS issued_certificates (
    serial_number TEXT PRIMARY KEY,
    public_key_sha256 BYTEA NOT NULL,
    platform TEXT NOT NULL CHECK (platform IN ('android_strongbox', 'android_tee', 'ios_app_attest')),
    recovery_code_hash BYTEA NOT NULL,
    issued_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    revocation_reason TEXT
);

CREATE INDEX IF NOT EXISTS idx_issued_certificates_revoked
    ON issued_certificates (revoked_at)
    WHERE revoked_at IS NOT NULL;

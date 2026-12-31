//! Async zero-PII storage abstraction with `PostgresStore` and `InMemoryStore`.

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use sqlx::{PgPool, Row};
use subtle::ConstantTimeEq;
use time::OffsetDateTime;
use tokio::sync::RwLock;

use crate::error::ApiError;
use crate::types::{
    hash_recovery_code, normalize_serial_hex, CrlEntry, IssuedCertificateRecord, Platform,
};

/// Storage trait backing challenge issuance, atomic single-use nonce consumption,
/// issued certificate persistence, and recovery-code-gated revocation.
#[async_trait]
pub trait AttestStore: Send + Sync {
    /// Persists a freshly generated 32-byte challenge nonce with expiry timestamp.
    async fn insert_challenge(&self, nonce: &[u8; 32], expires_at_utc: u64)
        -> Result<(), ApiError>;

    /// Atomically verifies `nonce` exists, is unconsumed, and `now_utc < expires_at_utc`,
    /// then marks it consumed. Returns `ApiError::ChallengeInvalidOrExpired` otherwise.
    async fn consume_challenge(&self, nonce: &[u8], now_utc: u64) -> Result<(), ApiError>;

    /// Stores a newly issued certificate record (with hashed recovery code only).
    async fn insert_certificate(&self, record: IssuedCertificateRecord) -> Result<(), ApiError>;

    /// Verifies `recovery_code` against the stored hash in constant time and marks
    /// the certificate revoked at `now_utc`.
    async fn revoke_certificate(
        &self,
        serial_hex: &str,
        recovery_code: &str,
        reason: &str,
        now_utc: u64,
    ) -> Result<CrlEntry, ApiError>;

    /// Lists all revoked certificates sorted deterministically by serial hex.
    async fn list_revoked(&self) -> Result<Vec<CrlEntry>, ApiError>;
}

fn unix_to_offset(ts: u64) -> Result<OffsetDateTime, ApiError> {
    let secs = i64::try_from(ts)
        .map_err(|_| ApiError::Storage("timestamp overflow converting to i64".to_string()))?;
    OffsetDateTime::from_unix_timestamp(secs)
        .map_err(|e| ApiError::Storage(format!("invalid unix timestamp: {e}")))
}

fn offset_to_unix(dt: OffsetDateTime) -> u64 {
    u64::try_from(dt.unix_timestamp()).unwrap_or(0)
}

#[derive(Debug, Clone)]
struct ChallengeRow {
    expires_at_utc: u64,
    consumed: bool,
}

#[derive(Debug, Default)]
struct MemoryState {
    challenges: HashMap<Vec<u8>, ChallengeRow>,
    certificates: HashMap<String, IssuedCertificateRecord>,
}

/// Deterministic in-memory `AttestStore` with exact atomic semantics matching PostgreSQL.
#[derive(Clone, Default)]
pub struct InMemoryStore {
    inner: Arc<RwLock<MemoryState>>,
}

impl InMemoryStore {
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl AttestStore for InMemoryStore {
    async fn insert_challenge(
        &self,
        nonce: &[u8; 32],
        expires_at_utc: u64,
    ) -> Result<(), ApiError> {
        let mut guard = self.inner.write().await;
        guard.challenges.insert(
            nonce.to_vec(),
            ChallengeRow {
                expires_at_utc,
                consumed: false,
            },
        );
        Ok(())
    }

    async fn consume_challenge(&self, nonce: &[u8], now_utc: u64) -> Result<(), ApiError> {
        let mut guard = self.inner.write().await;
        let Some(entry) = guard.challenges.get_mut(nonce) else {
            return Err(ApiError::ChallengeInvalidOrExpired);
        };
        if entry.consumed || now_utc >= entry.expires_at_utc {
            return Err(ApiError::ChallengeInvalidOrExpired);
        }
        entry.consumed = true;
        Ok(())
    }

    async fn insert_certificate(&self, record: IssuedCertificateRecord) -> Result<(), ApiError> {
        let key = normalize_serial_hex(&record.serial_hex);
        let mut guard = self.inner.write().await;
        if guard.certificates.contains_key(&key) {
            return Err(ApiError::Storage("duplicate certificate serial".to_string()));
        }
        guard.certificates.insert(key, record);
        Ok(())
    }

    async fn revoke_certificate(
        &self,
        serial_hex: &str,
        recovery_code: &str,
        reason: &str,
        now_utc: u64,
    ) -> Result<CrlEntry, ApiError> {
        let key = normalize_serial_hex(serial_hex);
        let provided_hash = hash_recovery_code(recovery_code);
        let mut guard = self.inner.write().await;
        let Some(record) = guard.certificates.get_mut(&key) else {
            return Err(ApiError::RevocationUnauthorized);
        };
        if record.recovery_code_hash.ct_eq(&provided_hash).unwrap_u8() != 1 {
            return Err(ApiError::RevocationUnauthorized);
        }
        let revoked_at = record.revoked_at_utc.unwrap_or(now_utc);
        let final_reason = record
            .revocation_reason
            .clone()
            .unwrap_or_else(|| reason.to_string());
        record.revoked_at_utc = Some(revoked_at);
        record.revocation_reason = Some(final_reason.clone());
        Ok(CrlEntry {
            serial_hex: key,
            revoked_at_utc: revoked_at,
            reason: final_reason,
        })
    }

    async fn list_revoked(&self) -> Result<Vec<CrlEntry>, ApiError> {
        let guard = self.inner.read().await;
        let mut entries: Vec<CrlEntry> = guard
            .certificates
            .values()
            .filter_map(|rec| {
                let revoked_at_utc = rec.revoked_at_utc?;
                Some(CrlEntry {
                    serial_hex: rec.serial_hex.to_ascii_lowercase(),
                    revoked_at_utc,
                    reason: rec
                        .revocation_reason
                        .clone()
                        .unwrap_or_else(|| "key_compromise".to_string()),
                })
            })
            .collect();
        entries.sort_by(|a, b| a.serial_hex.cmp(&b.serial_hex));
        Ok(entries)
    }
}

/// PostgreSQL-backed `AttestStore` using `sqlx::PgPool`.
#[derive(Clone)]
pub struct PostgresStore {
    pool: PgPool,
}

impl PostgresStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Runs embedded SQL migrations (`services/attest-ca/migrations`).
    pub async fn run_migrations(&self) -> Result<(), ApiError> {
        sqlx::migrate!("./migrations")
            .run(&self.pool)
            .await
            .map_err(|e| ApiError::Storage(format!("migration failed: {e}")))
    }

    pub fn pool(&self) -> &PgPool {
        &self.pool
    }
}

#[async_trait]
impl AttestStore for PostgresStore {
    async fn insert_challenge(
        &self,
        nonce: &[u8; 32],
        expires_at_utc: u64,
    ) -> Result<(), ApiError> {
        let expires_at = unix_to_offset(expires_at_utc)?;
        sqlx::query(
            "INSERT INTO attestation_challenges (nonce, expires_at, consumed) VALUES ($1, $2, FALSE)",
        )
        .bind(nonce.as_slice())
        .bind(expires_at)
        .execute(&self.pool)
        .await
        .map_err(|e| ApiError::Storage(format!("insert_challenge failed: {e}")))?;
        Ok(())
    }

    async fn consume_challenge(&self, nonce: &[u8], now_utc: u64) -> Result<(), ApiError> {
        let now = unix_to_offset(now_utc)?;
        let row = sqlx::query(
            "UPDATE attestation_challenges
             SET consumed = TRUE
             WHERE nonce = $1 AND consumed = FALSE AND expires_at > $2
             RETURNING nonce",
        )
        .bind(nonce)
        .bind(now)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| ApiError::Storage(format!("consume_challenge failed: {e}")))?;
        if row.is_none() {
            return Err(ApiError::ChallengeInvalidOrExpired);
        }
        Ok(())
    }

    async fn insert_certificate(&self, record: IssuedCertificateRecord) -> Result<(), ApiError> {
        let serial = normalize_serial_hex(&record.serial_hex);
        let issued_at = unix_to_offset(record.issued_at_utc)?;
        let expires_at = unix_to_offset(record.expires_at_utc)?;
        let platform_str = Platform::parse(record.platform.as_str())?.as_str();
        sqlx::query(
            "INSERT INTO issued_certificates
             (serial_number, public_key_sha256, platform, recovery_code_hash, issued_at, expires_at)
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(serial)
        .bind(record.public_key_sha256.as_slice())
        .bind(platform_str)
        .bind(record.recovery_code_hash.as_slice())
        .bind(issued_at)
        .bind(expires_at)
        .execute(&self.pool)
        .await
        .map_err(|e| ApiError::Storage(format!("insert_certificate failed: {e}")))?;
        Ok(())
    }

    async fn revoke_certificate(
        &self,
        serial_hex: &str,
        recovery_code: &str,
        reason: &str,
        now_utc: u64,
    ) -> Result<CrlEntry, ApiError> {
        let serial = normalize_serial_hex(serial_hex);
        let provided_hash = hash_recovery_code(recovery_code);
        let row = sqlx::query(
            "SELECT recovery_code_hash, revoked_at, revocation_reason
             FROM issued_certificates
             WHERE serial_number = $1",
        )
        .bind(&serial)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| ApiError::Storage(format!("select issued_certificates failed: {e}")))?;

        let Some(row) = row else {
            return Err(ApiError::RevocationUnauthorized);
        };
        let stored_hash: Vec<u8> = row
            .try_get("recovery_code_hash")
            .map_err(|e| ApiError::Storage(format!("decode recovery_code_hash failed: {e}")))?;
        if stored_hash.len() != 32 || stored_hash.as_slice().ct_eq(&provided_hash).unwrap_u8() != 1
        {
            return Err(ApiError::RevocationUnauthorized);
        }

        let existing_revoked_at: Option<OffsetDateTime> = row
            .try_get("revoked_at")
            .map_err(|e| ApiError::Storage(format!("decode revoked_at failed: {e}")))?;
        if let Some(dt) = existing_revoked_at {
            let existing_reason: Option<String> = row
                .try_get("revocation_reason")
                .map_err(|e| ApiError::Storage(format!("decode revocation_reason failed: {e}")))?;
            return Ok(CrlEntry {
                serial_hex: serial,
                revoked_at_utc: offset_to_unix(dt),
                reason: existing_reason.unwrap_or_else(|| "key_compromise".to_string()),
            });
        }

        let now = unix_to_offset(now_utc)?;
        sqlx::query(
            "UPDATE issued_certificates
             SET revoked_at = $2, revocation_reason = $3
             WHERE serial_number = $1 AND revoked_at IS NULL",
        )
        .bind(&serial)
        .bind(now)
        .bind(reason)
        .execute(&self.pool)
        .await
        .map_err(|e| ApiError::Storage(format!("update revocation failed: {e}")))?;

        Ok(CrlEntry {
            serial_hex: serial,
            revoked_at_utc: now_utc,
            reason: reason.to_string(),
        })
    }

    async fn list_revoked(&self) -> Result<Vec<CrlEntry>, ApiError> {
        let rows = sqlx::query(
            "SELECT serial_number, revoked_at, revocation_reason
             FROM issued_certificates
             WHERE revoked_at IS NOT NULL
             ORDER BY serial_number ASC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| ApiError::Storage(format!("list_revoked failed: {e}")))?;

        let mut entries = Vec::with_capacity(rows.len());
        for row in rows {
            let serial_hex: String = row
                .try_get("serial_number")
                .map_err(|e| ApiError::Storage(format!("decode serial_number failed: {e}")))?;
            let revoked_at: OffsetDateTime = row
                .try_get("revoked_at")
                .map_err(|e| ApiError::Storage(format!("decode revoked_at failed: {e}")))?;
            let reason: Option<String> = row
                .try_get("revocation_reason")
                .map_err(|e| ApiError::Storage(format!("decode revocation_reason failed: {e}")))?;
            entries.push(CrlEntry {
                serial_hex: serial_hex.to_ascii_lowercase(),
                revoked_at_utc: offset_to_unix(revoked_at),
                reason: reason.unwrap_or_else(|| "key_compromise".to_string()),
            });
        }
        Ok(entries)
    }
}

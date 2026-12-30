//! Shared provenance types, fail-closed verdicts, and error taxonomy for Locus.
//!
//! C2PA v2 signing, soft-redaction, and Update Manifest verification will live
//! here using the thread-safe `c2pa::Context` API.

/// Final verification verdict presented by both Mobile and Web Verifier surfaces.
///
/// The default verdict is fail-closed (`Verdict::Failed`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Verdict {
    /// All applicable checks passed: C2PA v2 signature, hardware-rooted cert chain,
    /// non-revoked CRL status, RFC 3161 timestamp, and bound ZK proofs.
    Verified,
    /// Valid hardware signature and proofs, but non-fatal caveat applies
    /// (for example, `PENDING_OFFLINE` timestamp awaiting RFC 3161 attachment).
    Caution,
    /// Verification failed or has not yet completed. Always fail closed.
    #[default]
    Failed,
}

/// User-selected location privacy mode during soft-redaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PrivacyMode {
    /// Exact GPS coordinates retained in the signed manifest.
    Exact,
    /// Raw GPS redacted; Noir ZK proof binds location within radius R of a landmark.
    #[default]
    Radius,
    /// Location assertion omitted from the shared output.
    Hidden,
}

/// Core error taxonomy for provenance verification and soft-redaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocusError {
    /// Manifest could not be parsed or validated.
    InvalidManifest(String),
    /// Redacted output still contained leaked raw location or witness bytes.
    WitnessLeakDetected,
    /// ZK proof public input did not match the signed parent claim hash.
    ProofHashMismatch,
    /// Hardware certificate chain or revocation check failed.
    UntrustedCertificate(String),
    /// Numeric overflow or invalid input while evaluating integer constraints.
    InvalidInput(String),
}

impl std::fmt::Display for LocusError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidManifest(msg) => write!(f, "invalid manifest: {msg}"),
            Self::WitnessLeakDetected => {
                write!(f, "witness leak detected in redacted output")
            }
            Self::ProofHashMismatch => {
                write!(f, "ZK proof public input does not match parent claim hash")
            }
            Self::UntrustedCertificate(msg) => write!(f, "untrusted certificate: {msg}"),
            Self::InvalidInput(msg) => write!(f, "invalid input: {msg}"),
        }
    }
}

impl std::error::Error for LocusError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_verdict_is_fail_closed() {
        assert_eq!(Verdict::default(), Verdict::Failed);
    }

    #[test]
    fn default_privacy_mode_is_radius() {
        assert_eq!(PrivacyMode::default(), PrivacyMode::Radius);
    }
}

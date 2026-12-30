//! Stateless Locus Attest-CA service scaffold.
//!
//! Will expose `/v1/attest/challenge`, `/v1/attest/enroll`, and `/v1/crl`
//! using `axum`, `tokio`, and `sqlx` (PostgreSQL). Never receives photos,
//! GPS coordinates, or private ZK witnesses.

fn main() {
    println!(
        "locus attest-ca v{} scaffold ready (axum/sqlx endpoints pending)",
        env!("CARGO_PKG_VERSION")
    );
}

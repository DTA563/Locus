# Locus Mobile Capture App

Mobile capture surface for Android and iOS. Captures frames from hardware camera sensors, binds captures to Android StrongBox/TEE Key Attestation or iOS App Attest, signs C2PA v2 manifests via `crates/locus-ffi/`, and executes local Noir ZK proving and soft-redaction before export.

All sensitive state (original captures, raw coordinates, and offline `PENDING_OFFLINE` timestamp queue items) stays on-device in encrypted SQLite (SQLCipher).

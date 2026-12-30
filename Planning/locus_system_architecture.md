# Locus — System Architecture & Application Lifecycle

> **Brand:** Locus  
> **Tagline:** Cryptographic photo provenance with zero-knowledge privacy. Prove *where*, *when*, and *that it's real*—without leaking exact GPS coordinates, raw faces, or device identity.

---

## 1. Two-Surface Architecture

Locus splits photo provenance into two distinct surfaces powered by **one shared Rust + Noir cryptography workspace** so verification and signing logic are never duplicated:

1. **Surface 1 — Locus Mobile Capture App (Android & iOS):**
   * **Role:** Captures photos directly from hardware sensors, binds them to OS hardware-rooted attestation (Android StrongBox/TEE Key Attestation, iOS App Attest), signs a C2PA v2 manifest, and executes local Zero-Knowledge (ZK) proving + soft-redaction *before* the file leaves the device.
   * **Stack:** Flutter (or React Native) UI layer + Rust core bridged via **Mopro (`mopro-ffi` / UniFFI)**.
2. **Surface 2 — Locus Web Verifier (Zero-Install Browser App for Windows/Desktop/Mobile):**
   * **Role:** Lets landlords, insurers, journalists, or buyers drag-and-drop a photo (or `.proof` sidecar) into a browser tab and get an instant, 100% client-side cryptographic verdict. Zero installation, zero server uploads.
   * **Stack:** React + TypeScript + Vite + Tailwind CSS + Rust core compiled to **WebAssembly (`wasm-bindgen` / `wasm-pack`)** running inside a dedicated Web Worker so heavy verification never freezes the UI thread.
3. **Minimal Edge Service — Locus Attest-CA (`services/attest-ca/`):**
   * **Role:** Stateless Rust (`axum`) service that verifies Android/iOS hardware attestation chains off-device and issues short-lived X.509 C2PA signing certificates. It **never** receives photos, GPS coordinates, or private witnesses.

---

## 2. End-to-End Application Lifecycle

```text
[1. CAPTURE (Mobile)]
   Hardware Camera Frame + OS GNSS (rejecting mock flags) + Local Timestamp
        │
        ▼
[2. ATTEST & SIGN (Mobile + Attest-CA)]
   StrongBox / Secure Enclave Key ──(one-time / periodic enrollment)──► Attest-CA verifies chain ──► Short-lived C2PA Cert
   Local Rust Core (`c2pa::Context`) signs C2PA v2 Manifest (Image Hash + Raw GPS + Raw Timestamp + Device Metadata)
   If online: attach RFC 3161 TSA Timestamp. If offline: queue in SQLCipher as `PENDING_TSA`.
        │
        ▼
[3. PRIVACY & EDIT SOFT-REDACTION (Mobile, 100% Local)]
   User picks Privacy Level (Exact / Radius R of Landmark / No Location) & optional Edits (Crop / Face Blur)
   Noir Prover (via Mopro) generates ZK Proofs:
     • Proof A (Geo/Time): Proves private GPS is within radius R of public landmark + binds to C2PA assertion hash H_a
     • Proof B (Pixel Edit): Proves cropped/blurred output derives from signed original hash H_img
   C2PA Update Manifest hard-redacts raw GPS/original pixels and embeds ZK proof assertions.
        │
        ▼
[4. SHARE & VERIFY (Web Verifier on Windows/Desktop)]
   Receiver drags file into https://verify.locus.dev (or self-hosted instance)
   Web Worker (Rust/WASM) checks:
     1. C2PA v2 Manifest & Hardware-Rooted Cert Chain + Revocation List
     2. RFC 3161 Timestamp (if present)
     3. Noir ZK Proof A (Geo/Time bound to redacted assertion hash H_a)
     4. Noir ZK Proof B (Crop/Blur bound to original image hash H_img)
   UI renders clear Green/Amber/Red verdict + optional Forensic Inspector drawer.
```

---

## 3. Monorepo Layout

```text
locus/
├── AGENTS.md
├── Swarm.md
├── Cargo.toml                        # Rust workspace root
├── circuits/                         # Noir ZK circuits (v1: geo_radius, pixel_edit)
│   ├── geo_radius/
│   │   ├── Nargo.toml
│   │   └── src/main.nr
│   └── pixel_edit/
│       ├── Nargo.toml
│       └── src/main.nr
├── crates/
│   ├── locus-core/                   # Shared types, error taxonomy, C2PA v2 Context engine
│   ├── locus-zk/                     # Noir prover/verifier wrappers, ECEF math, witness builders
│   ├── locus-ffi/                    # UniFFI / Mopro mobile bindings (Swift + Kotlin)
│   └── locus-wasm/                   # wasm-bindgen exports for the Web Verifier
├── apps/
│   ├── mobile/                       # Android / iOS Capture App
│   └── web-verifier/                 # React + TS + WASM Web Verifier (Windows/Desktop primary)
├── services/
│   └── attest-ca/                    # Rust (axum) off-device attestation verifier & cert issuer
├── fixtures/
│   └── adversarial/                  # Golden tampered/forged test images & manifests
└── .agents/
    └── skills/                       # Modular Antigravity domain skills
```

---

## 4. Core Technical Constraints

* **C2PA Crate Discipline:** Pin `c2pa` (v0.92+) and exclusively use the thread-safe `c2pa::Context` API with C2PA v2 claims and Update Manifests. Never use deprecated global mutable settings.
* **Non-Blocking UI:** Both mobile ZK proving and WebAssembly verification MUST run off the main UI thread (background Rust threads on mobile, dedicated Web Worker in the browser) with explicit progress callbacks and cancellation tokens.
* **Zero Telemetry:** Neither the mobile app nor the Web Verifier may phone home with image hashes, EXIF data, or user IP addresses during verification.
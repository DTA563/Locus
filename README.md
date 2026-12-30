# Locus

Cryptographic photo provenance with zero-knowledge privacy. Prove where, when, and that a photo is real without leaking exact GPS, faces, or device identity.

## What Locus Proves vs Explicit Non-Goals

Locus is built to be honest about what cryptography guarantees and what it cannot.

### What Locus Proves (In Scope)
* **Hardware-Backed Origin:** The photo was captured and signed inside an unmodified Locus mobile app using an unexportable key in Android StrongBox/TEE or iOS Secure Enclave.
* **Tamper-Evident Integrity:** Any post-capture pixel or metadata change outside the declared zero-knowledge edit proof fails verification.
* **Privacy-Preserving Location and Time:** Recorded coordinates were within a public radius `R` of a chosen landmark and within a declared time window, without exposing exact GPS coordinates.
* **Edit-Tolerant Provenance:** A cropped or region-blurred image derives directly from the hardware-signed original capture.

### Explicit Non-Goals (Out of Scope)
* **The Analog Hole:** Pointing an attested phone at a monitor displaying an AI-generated or edited image cannot be prevented by pure app-level cryptography.
* **Physical RF GNSS Spoofing:** A nearby SDR broadcasting forged GPS satellite signals to a real device's GNSS chip cannot be defeated by on-device signing alone.

## Architecture

Locus shares one Rust and Noir cryptography workspace across two surfaces and one minimal backend service:

1. **Mobile Capture App (`apps/mobile/`, `crates/locus-ffi/`):** Captures hardware frames, binds them to Android StrongBox/TEE Key Attestation or iOS App Attest, signs C2PA v2 manifests via `c2pa::Context`, and runs local Noir ZK proving and soft-redaction before export.
2. **Zero-Install Web Verifier (`apps/web-verifier/`, `crates/locus-wasm/`):** React, TypeScript, Vite, and Tailwind CSS app running Rust compiled to WebAssembly inside a dedicated Web Worker for 100% client-side, zero-upload verification.
3. **Stateless Attest-CA (`services/attest-ca/`):** Minimal Rust service (`axum` and PostgreSQL) that verifies hardware attestation chains off-device, issues short-lived X.509 C2PA signing certificates, and serves a signed CRL. It never receives photos, GPS coordinates, or private witnesses.

## Monorepo Layout

```text
Locus/
├── AGENTS.md                         # Repository governance and invariants
├── Swarm.md                          # Multi-agent ownership and QC gates
├── Cargo.toml                        # Rust workspace root
├── circuits/                         # Noir ZK circuits (geo_radius, pixel_edit)
│   ├── geo_radius/
│   └── pixel_edit/
├── crates/
│   ├── locus-core/                   # Shared types, error taxonomy, C2PA v2 engine
│   ├── locus-zk/                     # Integer ECEF math, witnesses, Noir wrappers
│   ├── locus-ffi/                    # UniFFI / Mopro mobile bindings
│   └── locus-wasm/                   # wasm-bindgen exports for the Web Verifier
├── apps/
│   ├── mobile/                       # Android / iOS capture app
│   └── web-verifier/                 # Client-side browser verifier
├── services/
│   └── attest-ca/                    # Off-device attestation verifier and cert issuer
├── fixtures/
│   └── adversarial/                  # Golden valid and tampered test fixtures
├── Planning/                         # Architecture and specification documents
└── .agents/
    └── skills/                       # Modular Antigravity domain skills
```

## Local Development and Verification

Prerequisites vary by layer:
* **Rust workspace (core, FFI, WASM, attest-ca):** `rustc` / `cargo`
* **Noir circuits:** `nargo` and `bb` (Barretenberg)
* **Web Verifier:** Node.js, `npm` or `pnpm`, `wasm-pack`, and the `wasm32-unknown-unknown` Rust target
* **Backend database tooling:** `sqlx-cli` and Docker (PostgreSQL)

Verification commands:

```bash
# Rust workspace
cargo check --workspace
cargo test --workspace

# Noir ZK circuits
nargo test --workspace

# WebAssembly build (once locus-wasm bindings and wasm-pack are installed)
wasm-pack build crates/locus-wasm --target web

# Playwright QA (once apps/web-verifier is built)
npx playwright test
```

## Governance and Contributing

* Read [AGENTS.md](./AGENTS.md) before making changes: fail-closed provenance, zero witness leakage, `c2pa::Context`-only usage, integer-only Noir circuits, WCAG AA Liquid Glass discipline, and zero telemetry in the Web Verifier.
* Multi-agent ownership and blocking QC gates are defined in [Swarm.md](./Swarm.md).
* Architectural deviations are recorded in [deviations.md](./deviations.md).

## License

Released under the [MIT License](./LICENSE).

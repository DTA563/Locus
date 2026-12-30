# Swarm.md - Locus Multi-Agent Orchestration

## 1. Agent Roster & Strict File Ownership

No agent may modify files outside its owned paths without an explicit Orchestrator handoff.

| Agent | Owned Paths | Core Responsibility |
| :--- | :--- | :--- |
| `Core-Crypto-Agent` | `crates/locus-core/`, `crates/locus-zk/`, `circuits/` | C2PA v2 `Context` signing/redaction, Noir `geo_radius` & `pixel_edit` circuits, adversarial unit tests |
| `Mobile-App-Agent` | `apps/mobile/`, `crates/locus-ffi/` | Camera capture, Android StrongBox / iOS App Attest, SQLCipher vault, Mopro/UniFFI bridge, offline TSA queue |
| `Web-Verifier-Agent` | `apps/web-verifier/`, `crates/locus-wasm/` | React/TS/WASM Web Verifier, Web Worker pipeline, Liquid Glass UI components, Forensic Inspector |
| `Backend-Attest-Agent` | `services/attest-ca/` | Rust `axum` attestation verifier, short-lived X.509 cert issuer, PostgreSQL migrations, CRL endpoint |

---

## 2. Blocking QC Gates (3-Cycle Rejection Ceiling)

No task branch may merge until **both** blocking QC agents sign off. If a branch fails QC 3 consecutive times, halt and escalate to the Orchestrator with a root-cause report.

### Gate 1: `Security-Crypto-Auditor`
* Audits Noir circuits for under-constrained witnesses (must include negative-witness tests that fail as expected).
* Verifies C2PA soft-redaction strips 100% of raw GPS bytes from exported JPEGs.
* Verifies `attest-ca` rejects mock-location flags, unlocked bootloaders, and replayed nonces.
* Blocks any code that bypasses fail-closed verification.

### Gate 2: `E2E-UX-QA-Agent`
* Runs `@playwright/mcp` against `apps/web-verifier/` using `fixtures/adversarial/`.
* Verifies WCAG AA contrast on all Liquid Glass components across bright/dark photo previews and `prefers-reduced-transparency`.
* Verifies zero outbound network calls during local WASM verification.

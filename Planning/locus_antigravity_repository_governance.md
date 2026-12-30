# AGENTS.md — Locus Repository Governance

## 1. Primary Invariant (Non-Negotiable)
**Fail-Closed Provenance & Zero Witness Leakage.**
1. No UI surface (Mobile or Web Verifier) may display a `Verified` state unless **all** applicable checks pass: C2PA v2 signature, hardware-rooted certificate chain (and non-revoked CRL status), and Noir ZK proof public inputs matching the exact assertion/image hashes locked in the signed parent claim.
2. Zero raw GPS coordinates, private tile pixels, or private ZK witness bytes may survive soft-redaction into an exported file, application log, or crash dump.

---

## 2. Absolute Rules
* **C2PA API:** Use `c2pa::Context` exclusively. Never use deprecated global settings.
* **ZK Circuit Math:** Zero floating-point operations in Noir circuits. Use fixed-point integer ECEF coordinates and integer arithmetic only.
* **Attestation:** Hardware attestation chains MUST be verified off-device in `services/attest-ca/`. Never trust self-reported device integrity on the client.
* **Liquid Glass UI:** Glass is strictly for floating HUDs/controls—never behind dense text or forensic logs. Every glass component must pass WCAG AA contrast ($\ge 4.5:1$ body, $\ge 3.0:1$ large) and respect `prefers-reduced-transparency` / `prefers-contrast`.
* **Zero Telemetry:** The Web Verifier MUST perform 100% of verification locally in WASM with zero outbound image/hash network calls.

---

## 3. Git & Change Discipline
* **No `git add .`:** Stage specific files only.
* **No Direct Commits to `main`:** Work on feature/task branches (`feat/<scope>`, `fix/<scope>`).
* **Per-Task Commits:** One logical task per commit using Conventional Commits (`feat(zk): ...`, `fix(c2pa): ...`).
* **Deviation Tracking:** Any architectural or spec deviation MUST be logged as `DEV-00X` in `deviations.md` and summarized in `implementation.md` before requesting QC approval.
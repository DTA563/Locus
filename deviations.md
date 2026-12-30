# Deviations Log

This file records architectural or specification deviations from the Locus planning documents, tracked as `DEV-00X` entries per `AGENTS.md`. Every deviation must be logged here and summarized in `implementation.md` before requesting QC approval.

| ID | Date | Scope | Summary | Status |
| :--- | :--- | :--- | :--- | :--- |
| DEV-001 | 2026-12-30 | `circuits/`, CI | `noir-lang/noir` v1.1.0 publishes prebuilt `nargo` binaries for Linux and macOS only (no Windows binary). Local Windows development compiles, executes, proves, and verifies `circuits/` via Node.js (`@noir-lang/noir_wasm@1.1.0`, `@noir-lang/noir_js@1.1.0`, `@aztec/bb.js@5.3.0` UltraHonk). Standard `Nargo.toml` and `src/main.nr` files are preserved with zero external git dependencies so Linux CI runs native `nargo test` directly on the exact same circuit source. | Approved (Phase 1) |

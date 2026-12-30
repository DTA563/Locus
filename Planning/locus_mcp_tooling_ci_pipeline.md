# Locus — Antigravity MCPs, Tooling & Verification Pipeline

---

## 1. MCP Configuration (Keep It Lean)

Avoid attaching bloated MCP servers that burn agent context tokens on tasks the CLI already does better.

### Required MCP: `@playwright/mcp@latest`
* **Purpose:** Drives the **Web Verifier (`apps/web-verifier/`)** via structured accessibility snapshots (DOM/ARIA tree, not brittle pixel guessing).
* **Automated Agent Checks:**
  1. Drag-and-drop upload of every file in `fixtures/adversarial/` (valid, tampered pixels, forged ZK proof, expired cert, boundary-edge 4.999 km vs 5.001 km).
  2. Programmatic Liquid Glass contrast verification across light/dark photo previews and `prefers-reduced-transparency: reduce` / `prefers-contrast: more` emulation.
  3. Verifying zero outbound network requests occur during local file verification (strict zero-telemetry assertion).

### Native CLI Only (No MCP Wrapper Needed)
* **Rust & WASM:** `cargo test --workspace`, `cargo clippy --all-targets -- -D warnings`, `wasm-pack build --target web`
* **Noir ZK Circuits:** `nargo test`, `nargo check`, `bb prove` / `bb verify`
* **Backend:** `sqlx migrate run`, `cargo test -p attest-ca`

---

## 2. Golden Adversarial Fixture Suite (`fixtures/adversarial/`)

CI and `E2E-UX-QA-Agent` run the full suite against both `locus-core` (native Rust) and `locus-wasm` (browser Web Worker):

| Fixture | Expected Verdict | What It Tests |
| :--- | :--- | :--- |
| `valid_exact.jpg` | ✅ VERIFIED | Standard C2PA v2 + hardware cert + RFC 3161 TSA |
| `valid_radius_inside.jpg` | ✅ VERIFIED | Soft-redacted GPS (4.999 km $\le$ 5.000 km) + valid Noir proof |
| `valid_cropped_blurred.jpg` | ✅ VERIFIED | Valid `pixel_edit` ZK proof bound to signed $M_{\text{orig}}$ |
| `offline_pending_tsa.jpg` | ⚠ CAUTION | Valid hardware sig, missing TSA timestamp |
| `tampered_1px.jpg` | ❌ FAILED | Single pixel flipped outside blurred region |
| `forged_radius_outside.jpg` | ❌ FAILED | GPS at 5.001 km with invalid/mismatched proof |
| `unredacted_leak_check.jpg` | ❌ FAILED (Export Test) | Verifies raw GPS bytes are 0% present in redacted output |
| `replayed_zk_proof.jpg` | ❌ FAILED | Valid ZK proof transplanted from Photo A onto Photo B ($H_a$ mismatch) |

---

## 3. GitHub Actions CI Pipeline
1. **Job 1 (`circuits`):** Compiles Noir circuits and runs `nargo test` (including negative-witness tests).
2. **Job 2 (`rust-core`):** `cargo fmt --check`, `cargo clippy`, `cargo test --workspace`, `cargo deny check`.
3. **Job 3 (`wasm-and-web`):** Builds `locus-wasm`, builds `apps/web-verifier/`, runs Playwright E2E suite against `fixtures/adversarial/`.
4. **Job 4 (`mobile-ffi`):** Verifies UniFFI/Mopro bindings compile cleanly.
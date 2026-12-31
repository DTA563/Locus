# Golden Adversarial Fixture Suite

This directory holds golden valid, boundary, and tampered test fixtures verified against both `locus-core` (native Rust) and `locus-wasm` (browser Web Worker) in CI and Playwright QA.

| Fixture | Expected Verdict | What It Tests |
| :--- | :--- | :--- |
| `valid_exact.jpg` | VERIFIED | Standard C2PA v2, hardware-style P-256 chain, and verified TSA status |
| `valid_radius_inside.jpg` | VERIFIED | Soft-redacted GPS (4.999 km <= 5.000 km) with real UltraHonk `geo_radius` proof and zero raw GPS bytes |
| `valid_cropped_blurred.jpg` | VERIFIED | Cropped 2x2 tile grid with 1 blurred tile and real UltraHonk `pixel_edit` proof bound to signed `M_orig` and `M_edit` |
| `offline_pending_tsa.jpg` | CAUTION | Valid signature and ZK proof, `PENDING_OFFLINE` timestamp status |
| `tampered_1px.jpg` | FAILED | Single pixel flipped outside blurred region |
| `forged_radius_outside.jpg` | FAILED | GPS at 5.001 km with forged/corrupted proof bytes |
| `unredacted_leak_check.jpg` | FAILED | Raw `org.locus.raw_location` retained alongside ZK proof (rejected fail-closed) |
| `replayed_zk_proof.jpg` | FAILED | Valid ZK proof transplanted from Photo A onto Photo B (`H_a` mismatch) |

## Supporting Files
* `test_root_ca.pem`: Pinned test root CA PEM used to validate the 3-tier fixture signing chain.
* `valid_radius_inside.locus.proof`: Detached `.locus.proof` sidecar bundle corresponding to `valid_radius_inside.jpg`.

Regenerate all fixtures deterministically with:

```bash
cargo run --example generate_fixtures -p locus-zk
```

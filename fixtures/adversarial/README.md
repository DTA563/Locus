# Golden Adversarial Fixture Suite

This directory holds golden valid, boundary, and tampered test fixtures verified against both `locus-core` (native Rust) and `locus-wasm` (browser Web Worker) in CI and Playwright QA.

| Fixture | Expected Verdict | What It Tests |
| :--- | :--- | :--- |
| `valid_exact.jpg` | VERIFIED | Standard C2PA v2, hardware cert, and RFC 3161 TSA |
| `valid_radius_inside.jpg` | VERIFIED | Soft-redacted GPS (4.999 km <= 5.000 km) with valid Noir proof |
| `valid_cropped_blurred.jpg` | VERIFIED | Valid `pixel_edit` ZK proof bound to signed `M_orig` |
| `offline_pending_tsa.jpg` | CAUTION | Valid hardware signature, missing TSA timestamp |
| `tampered_1px.jpg` | FAILED | Single pixel flipped outside blurred region |
| `forged_radius_outside.jpg` | FAILED | GPS at 5.001 km with invalid or mismatched proof |
| `unredacted_leak_check.jpg` | FAILED (Export Test) | Asserts raw GPS bytes are 0% present in redacted output |
| `replayed_zk_proof.jpg` | FAILED | Valid ZK proof transplanted from Photo A onto Photo B (`H_a` mismatch) |

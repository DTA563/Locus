---
name: noir-zk-soundness
description: >-
  Use when authoring, editing, or testing Noir ZK circuits (geo_radius,
  pixel_edit) or Rust witness builders in circuits/ and crates/locus-zk/.
---

# Noir ZK Soundness (`circuits/`, `crates/locus-zk/`)

## When to Use
Any task authoring, editing, or testing Noir circuits (`geo_radius`, `pixel_edit`) or Rust witness builders.

## Hard Rules
1. **No Floating Point:** All coordinates must be converted to integer ECEF meters in Rust before entering the circuit. Distance check is strictly `(x - x_0)^2 + (y - y_0)^2 + (z - z_0)^2 <= R^2` with overflow-safe bounds checks.
2. **Mandatory Negative-Witness Tests:** Every circuit MUST have `#[test(should_fail)]` tests covering:
   * Distance `R + 1` meter (must fail).
   * Mismatched SHA-256 assertion hash `H_a` (must fail).
   * Single-pixel tampering outside declared blur tiles (must fail).
   * Timestamp outside `[t_min, t_max]` (must fail).
3. **Mobile Budget:** Keep gate counts minimal so proving stays under 10 seconds and 512 MB RAM on mid-range mobile hardware via Mopro.

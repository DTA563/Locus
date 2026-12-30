---
name: c2pa-rust-invariants
description: >-
  Use when working on crates/locus-core/, C2PA v2 manifest creation,
  soft-redaction, Update Manifests, or parent-claim hash binding.
---

# C2PA Rust Invariants (`locus-core`)

## When to Use
Any task touching `crates/locus-core/`, manifest creation, C2PA v2 claims, soft-redaction, or Update Manifests.

## Hard Rules
1. **Context API Only:** Always instantiate and pass `c2pa::Context` explicitly. Never call legacy global configuration functions.
2. **C2PA v2 Claims:** Default to C2PA v2 claim generation and Update Manifests for redactions.
3. **Soft-Redaction Verification:** After creating an Update Manifest that redacts `org.locus.raw_location`, programmatically re-parse the output bytes and assert that the raw coordinate string/bytes appear **zero times** in the serialized file.
4. **Hash Binding:** When verifying a custom ZK assertion (`org.locus.zk.geo_radius` or `org.locus.zk.pixel_edit`), extract the redacted assertion hash `H_a` (or `M_orig`) directly from the **validated parent claim**, never from untrusted custom metadata.

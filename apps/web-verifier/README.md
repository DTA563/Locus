# Locus Web Verifier

Zero-install browser application (React, TypeScript, Vite, Tailwind CSS) that verifies Locus photos and optional `.locus.proof` sidecars entirely client-side using `crates/locus-wasm/` inside a dedicated Web Worker.

No photos, hashes, EXIF metadata, or user identifiers are uploaded or phoned home during verification.

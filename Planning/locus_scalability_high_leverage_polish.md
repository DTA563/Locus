# Locus — Scalability, Edge Cases & High-Leverage Polish

> **Purpose:** Features that turn a cool cryptography repo into an open-source tool real people can actually rely on in messy real-world disputes.

---

## 1. Surviving the WhatsApp / Social-Media Stripping Trap
Messaging apps (WhatsApp, iMessage, X, Instagram) re-encode JPEGs and strip C2PA metadata blocks completely.
* **v1 Solution (`.proof` Sidecar Export):** Alongside the embedded C2PA JPEG, Locus allows exporting a tiny detached `.locus.proof` sidecar file (manifest + ZK proofs + tile Merkle root). On the Web Verifier, a receiver can drop both the image and the `.locus.proof` sidecar if a chat app stripped the embedded metadata.
* **v2 Roadmap:** Perceptual hash (pHash) soft-binding so minor JPEG recompression still surfaces a clear *"Compression detected — matches original capture"* warning rather than a hard failure.

## 2. Offline-First Capture & Timestamp Queue
Disputes happen in underground garages, rural sites, and dead zones.
* Captures sign immediately with the hardware key and save to SQLCipher with `tsa_status = 'PENDING_OFFLINE'`.
* When connectivity returns, a background worker fetches an RFC 3161 trusted timestamp for the signed claim hash and appends it cleanly.
* The Web Verifier transparently displays both the device capture time and the trusted timestamp time if they differ.

## 3. Device Migration & Key Revocation UX
Hardware-backed keys cannot be exported—that is the security guarantee.
* If a user gets a new phone, they simply enroll a fresh hardware key via `attest-ca`.
* All previously signed photos remain verifiable forever because their C2PA manifests embed the historical certificate chain + RFC 3161 timestamp.
* Provide a one-tap *"Revoke Lost Device Key"* flow (bound to a local recovery code) that adds the lost device's cert serial to `attest-ca`'s CRL.

## 4. Mid-Range Mobile Performance & Thermal Guardrails
* Benchmark Noir proving time and peak RAM on a mid-range Android device (4–6 GB RAM), not just a flagship or desktop CPU.
* Enforce a strict **15-second proving timeout** and **512 MB memory ceiling** with a clean cancellation button so the OS never OOM-kills the camera app.

## 5. Open-Source Adoption Lever: Embeddable SDK
* Publish `locus-core` and `locus-zk` to `crates.io` and `@locus-dev/verifier` (WASM) to `npm` so marketplaces, legal-tech apps, and journalism platforms can embed Locus verification in 5 lines of TypeScript without building a custom camera.
# Locus — Cryptography, ZK Circuits & Security Model

---

## 1. Threat Model & Explicit Non-Goals

Locus is built on **brutal honesty** about what cryptography proves and what it cannot prove.

### What Locus Proves (In Scope)
* **Hardware-Backed Origin:** The photo was captured and signed inside an unmodified Locus mobile app using an unexportable key inside Android StrongBox/TEE or iOS Secure Enclave.
* **Tamper-Evident Integrity:** Any post-capture pixel or metadata tampering outside the declared ZK edit proof fails verification immediately.
* **Privacy-Preserving Location & Time:** The device's recorded GPS coordinates were within radius $R$ of a public landmark $(\text{lat}_0, \text{lon}_0)$ and within a declared time window, without revealing exact coordinates.
* **Edit-Tolerant Provenance:** A cropped, resized, or region-blurred image derives directly from the hardware-signed original capture.

### Explicit Non-Goals (Out of Scope — Documented in README)
* **The Analog Hole:** Pointing a real attested phone at a high-resolution monitor displaying an AI-generated image cannot be defeated by pure app-level cryptography.
* **Physical RF GNSS Spoofing:** A nearby SDR (e.g., HackRF) broadcasting fake GPS satellite signals to a real phone's GNSS chip cannot be defeated by on-device signing alone (future versions may layer Galileo OSNMA or cell/Wi-Fi witness assertions).

---

## 2. Hardware Attestation & Signing Chain

1. **Android:** Generate an ECDSA P-256 signing key inside **StrongBox** (fallback: TEE) with `setAttestationChallenge(nonce)`. Send the X.509 attestation chain + **Play Integrity** token to `services/attest-ca/`. Reject any device with unlocked bootloader, non-hardware security level, or mock-location flags (`Location.isMock()`).
2. **iOS:** Use **Apple App Attest** (`DCAppAttestService`) to generate a Secure Enclave key bound to the App ID. Verify the attestation object off-device in `attest-ca/`. Reject simulated locations (`CLLocationSourceInformation.isSimulatedBySoftware`).
3. **Certificate Issuance:** Upon passing off-device verification, `attest-ca` issues a short-lived X.509 C2PA signing certificate (e.g., 7-day validity) signed by Locus's intermediate CA. Private signing keys **never** leave the phone's secure hardware.

---

## 3. Zero-Knowledge Circuits (Noir — v1 Scope)

All ZK circuits are written in **Noir** and compiled for mobile proving via **Mopro** and browser verification via **WASM**. **Zero floating-point arithmetic is permitted inside any circuit.**

### 3.1 Circuit 1: `geo_radius` (Location + Timestamp Soft-Redaction)
* **Private Witness:** Exact serialized C2PA location/time assertion bytes $A_{\text{raw}}$ containing fixed-point ECEF coordinates $(x, y, z)$ in meters and Unix timestamp $t$.
* **Public Inputs:**
  * $H_a$: SHA-256 hash of $A_{\text{raw}}$ (locked inside the hardware-signed C2PA v2 claim).
  * $(x_0, y_0, z_0)$: Fixed-point ECEF coordinates of the public landmark.
  * $R$: Allowed radius in meters.
  * $[t_{\min}, t_{\max}]$: Public time window.
* **Constraints:**
  1. $\text{SHA256}(A_{\text{raw}}) == H_a$ (binds the private witness to the hardware-signed C2PA manifest).
  2. $(x - x_0)^2 + (y - y_0)^2 + (z - z_0)^2 \le R^2$ (pure 64-bit/Field integer Euclidean chord distance in ECEF space, avoiding trig approximations).
  3. $t_{\min} \le t \le t_{\max}$.

### 3.2 Circuit 2: `pixel_edit` (Crop & Region Blur Soft-Redaction)
* **Architecture:** To keep mobile proving time under 5–10 seconds on mid-range phones, full-frame 12 MP images are committed at capture time via a **tiled Poseidon Merkle tree** (e.g., $64 \times 64$ pixel tiles) whose Merkle root $M_{\text{orig}}$ is stored as a C2PA assertion alongside the standard SHA-256 image hash.
* **Private Witness:** Original tile pixel values for redacted/blurred regions + Merkle inclusion paths to $M_{\text{orig}}$.
* **Public Inputs:**
  * $M_{\text{orig}}$: Signed original tile Merkle root from the C2PA claim.
  * $M_{\text{edit}}$: Merkle root of the final cropped/blurred output image.
  * Crop bounding box $(x_1, y_1, x_2, y_2)$ and list of blurred tile indices.
* **Constraints:**
  1. Every unblurred tile in the cropped output matches its exact original tile in $M_{\text{orig}}$ at the shifted coordinate.
  2. Every blurred tile is a valid box-blur/pixelation downsampling of the private original tile (or explicitly masked as a solid redaction block).
  3. Output tiles reconstruct $M_{\text{edit}}$ deterministically.

---

## 4. C2PA Soft-Redaction Protocol

1. **Initial Manifest:** Contains image hash, tile Merkle root $M_{\text{orig}}$, raw GPS/time assertion $A_{\text{raw}}$, and hardware signature.
2. **Update Manifest:** Uses C2PA v2 `redactions` to strip $A_{\text{raw}}$ (leaving only its hash $H_a$ in the parent claim) and appends custom assertions `org.locus.zk.geo_radius` and `org.locus.zk.pixel_edit` containing the serialized Noir proofs and public inputs.
3. **Fail-Closed Invariant:** The Web Verifier MUST reject any file where the ZK proof's public $H_a$ or $M_{\text{orig}}$ does not exactly match the hash inside the hardware-signed parent C2PA claim.
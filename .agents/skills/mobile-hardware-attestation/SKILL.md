---
name: mobile-hardware-attestation
description: >-
  Use when implementing Android Key Attestation, Play Integrity, iOS App Attest,
  mock-location rejection, or offline TSA queues in apps/mobile/ or
  services/attest-ca/.
---

# Mobile Hardware Attestation (`apps/mobile/`, `services/attest-ca/`)

## When to Use
Any task implementing Android Key Attestation, Play Integrity, iOS App Attest, or mock-location rejection.

## Hard Rules
1. **Hardware-Backed Keys Only:** Android must request StrongBox (fallback TEE) with `setAttestationChallenge(nonce)`. iOS must use `DCAppAttestService`. Never fall back to software-only keys for `VERIFIED` captures.
2. **Off-Device Verification:** Attestation certificate chains and CBOR objects must be validated in `services/attest-ca/` against pinned Google/Apple roots.
3. **Mock Location Rejection:** Reject coordinates where `Location.isMock()` (Android) or `CLLocationSourceInformation.isSimulatedBySoftware` (iOS) is true.
4. **Offline Queue Integrity:** If offline at capture time, sign immediately with the hardware key, mark `tsa_status = 'PENDING_OFFLINE'`, and never fabricate a trusted timestamp.

# Locus — UI/UX & Anti-Slop Liquid Glass Design System

> **Design Philosophy:** Precision optical instrument meets forensic calm. Futuristic, tactile, and ultra-legible—never generic neon "AI glassmorphism."

---

## 1. Anti-Slop Liquid Glass Rules (Non-Negotiable)

Generic AI glass UI fails because it puts low-opacity blur behind dense paragraphs and relies on purple/cyan gradients. Locus enforces strict optical discipline:

1. **Glass Is Strictly for Floating Chrome:** Use Liquid Glass *only* for floating navigation pills, camera HUD controls, bottom sheets, and verification summary badges. **Never** place translucent glass behind dense text, forensic logs, or JSON/certificate trees—those sit on solid, high-contrast surfaces.
2. **Adaptive Scrims Over Dynamic Backgrounds:** Over live camera viewfinders or bright uploaded photos on the Web Verifier, every glass surface MUST sit over an adaptive dark scrim (`rgba(10, 12, 16, 0.35)` to `0.55`) or dynamically sample luminance so text never washes out against white walls or sunlit skies.
3. **Hard WCAG AA Contrast Floor:** Every text element inside a glass surface must achieve **$\ge 4.5:1$ contrast** (body) and **$\ge 3.0:1$** (large/bold/icons) measured against the *lightest possible pixel after blur*.
4. **Specular Edge Discipline:** Replace heavy drop shadows with a crisp `1px` specular inner hairline (`rgba(255, 255, 255, 0.14)` on dark, `rgba(255, 255, 255, 0.45)` on light) and subtle backdrop saturation (`saturate(160%) blur(20px)`).
5. **Accessibility Fallbacks:** When `prefers-reduced-transparency: reduce` or `prefers-contrast: more` is active (Windows High Contrast / iOS Reduce Transparency), glass automatically collapses to solid, opaque high-contrast surfaces with zero loss of layout hierarchy.

---

## 2. Design Tokens

| Token | Value (Dark / Optical Default) | Usage |
| :--- | :--- | :--- |
| `--bg-canvas` | `#090B0F` | Primary Web Verifier & Mobile vault canvas |
| `--bg-surface-solid` | `#12161F` | Forensic Inspector, certificate trees, settings |
| `--glass-fill` | `rgba(18, 22, 31, 0.62)` | Floating HUDs, nav pills, dropzone header |
| `--glass-border` | `rgba(255, 255, 255, 0.14)` | 1px specular rim |
| `--glass-blur` | `blur(20px) saturate(160%)` | Backdrop filter |
| `--text-primary` | `#F3F5F8` | Primary headings & verdicts |
| `--text-secondary` | `#9BA4B5` | Metadata labels & timestamps |
| `--status-verified` | `#10B981` (Emerald) | Cryptographically verified (all checks pass) |
| `--status-caution` | `#F59E0B` (Amber) | Valid hardware sig, pending offline timestamp or redacted |
| `--status-failed` | `#EF4444` (Crimson) | Tampered pixels, invalid ZK proof, or untrusted key |

**Typography:** Clean geometric sans-serif (`Inter` / `SF Pro Display` / `Segoe UI Variable`) for UI; monospace (`JetBrains Mono` / `SF Mono`) strictly for hashes, coordinates, and forensic digests.

---

## 3. Zero-Jargon UX Flows

Everyday users should never see terms like *C2PA*, *CBOR*, *ZK-SNARK*, or *ECEF* unless they explicitly open the **Forensic Inspector**.

### 3.1 Mobile Capture Flow (3 Taps)
1. **Capture:** Full-bleed viewfinder with minimal Liquid Glass shutter dock. Subtle hardware-lock indicator (`Hardware Shield Active`).
2. **Privacy & Redaction Sheet:**
   * **Location:** `Exact` | `Within 5 km of [City/Landmark]` (Default) | `Hidden`
   * **Visual Edits:** Optional quick `Crop` or `Blur Faces/Plates` tool (runs local ZK edit proof automatically).
   * Progress indicator shows calm, honest feedback (`Sealing privacy proof... 2.1s`).
3. **Share:** Exports the signed, redacted JPEG + optional `.proof` sidecar / verification link.

### 3.2 Web Verifier Flow (Windows / Desktop Browser)
1. **Landing / Dropzone:** Clean, futuristic dark optical canvas with a single centered Liquid Glass dropzone: *"Drop a photo to verify its origin. Runs 100% locally in your browser—nothing is uploaded."*
2. **Instant Verdict Card:**
   * **Headline:** `Authentic Capture` (Green) / `Verified (Offline Timestamp)` (Amber) / `Tampered or Unverified` (Red).
   * **Plain-English Facts:**
     * *Camera:* Real hardware-attested mobile device
     * *Location:* Proven within 5 km of Gwarinpa, Abuja (exact GPS hidden)
     * *Edits:* Cropped & 2 regions blurred (cryptographically linked to original)
     * *Time:* Dec 30, 2026, 23:12 WAT (Trusted Timestamp)
3. **Progressive Disclosure (`Inspect Cryptographic Proof`):** Expands a solid-surface forensic drawer showing the C2PA manifest tree, hardware certificate chain, redacted assertion hash $H_a$, and ZK proof verification time in milliseconds.
---
name: liquid-glass-ui
description: >-
  Use when creating or styling UI components, HUD overlays, dropzones, or
  verification cards in apps/web-verifier/ or apps/mobile/.
---

# Anti-Slop Liquid Glass UI (`apps/web-verifier/`, `apps/mobile/`)

## When to Use
Any task creating or styling UI components, HUD overlays, dropzones, or verification cards.

## Hard Rules
1. **No Glass Behind Dense Text:** Forensic Inspector drawers, certificate trees, and error stack traces MUST use solid `--bg-surface-solid` (`#12161F`).
2. **Adaptive Scrims:** Any glass element floating over a photo preview or camera viewfinder MUST include an adaptive dark scrim (`rgba(10, 12, 16, 0.40)`) to guarantee >= 4.5:1 text contrast.
3. **Accessibility Media Queries:** Every glass CSS class must define `@media (prefers-reduced-transparency: reduce)` and `@media (prefers-contrast: more)` overrides collapsing to solid high-contrast surfaces.
4. **Zero Crypto Jargon on Primary Surface:** Keep `C2PA`, `CBOR`, `ECEF`, and `ZK-SNARK` strictly inside the expandable Forensic Inspector.

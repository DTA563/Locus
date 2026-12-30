---
name: playwright-verifier-qa
description: >-
  Use when running E2E, adversarial fixture, zero-telemetry, accessibility, and
  contrast verification on apps/web-verifier/ via Playwright.
---

# Playwright Web Verifier QA (`apps/web-verifier/`)

## When to Use
Running E2E, adversarial, accessibility, and contrast verification on the Web Verifier using `@playwright/mcp`.

## Verification Checklist
1. **Accessibility-First Selectors:** Drive the UI using ARIA roles and accessibility snapshots, avoiding brittle CSS class selectors.
2. **Adversarial Matrix:** Upload every file in `fixtures/adversarial/` and assert the exact expected verdict (`VERIFIED`, `CAUTION`, `FAILED`).
3. **Zero-Telemetry Assertion:** Attach a network request listener before uploading a file and assert **zero** outbound HTTP/WebSocket requests are fired during verification.
4. **Contrast & Transparency Check:** Re-run the verdict card check with `reducedTransparency` / `forcedColors` emulation enabled and verify all text remains legible.

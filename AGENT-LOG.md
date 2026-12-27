# Agent Log

## 2026-12-27 — Clara
- Initialized standalone, MIT-licensed open-source TypeScript package `labyrinth-guard` with zero runtime dependencies.
- Built core 4-level defensive honeypot maze engine (`src/core/`): verified-safe allowlist, behavioral scorer + bounded sliding window, salted SHA-256 Web Crypto fingerprinting, deterministic zero-DB decoy generator, strict Level 3 concurrency semaphore, and screen-reader-safe canary / `robots.txt` helpers.
- Built proxy-free adapters (`src/adapters/`) for Next.js App Router + Middleware, standard Web Fetch / Cloudflare Workers / Edge, and Node.js HTTP / Express.
- Built pluggable storage (`MemoryThreatStore` + `PrismaThreatStore` + `examples/prisma/schema.prisma`), lightweight React `<ThreatLogPanel />` (`src/ui/`), and strictly Level 4-gated opt-in reporting hooks (`AbuseIPDB`, `Cloudflare IP List`, JSON/CSV export).
- Added automated verification & benchmark proof suite (`scripts/verify.mjs`) and flagship `README.md`.

## 2026-12-27 — Clara (v0.2.0 Polymorphic Moving-Target Defense)
- Added HMAC-SHA256 rotating trap routes (`src/core/rotation.ts`) with configurable `epochDurationMs` (default 6h), `graceEpochs` (default 1), expired-epoch rejection, and dynamic `getActiveCanaryPath` / `getActiveDisallowPaths` / `isRotatingTrapPath` helpers synced with `robots.txt`.
- Upgraded `src/core/decoy.ts` with polymorphic HTML templates (`article`, `archive`, `directory`, `catalog`), HMAC-derived CSS class prefixes, synthetic vocabularies, and link graphs seeded from `HMAC(siteSecret, epoch + actorFingerprint + token)` while preserving 100% v0.1.0 backward compatibility.
- Added `stealth: true` mode to suppress tell-tale `X-Labyrinth-Defense` / `X-Labyrinth-Tarpit` headers and L4 quarantine codes while retaining `X-Robots-Tag: noindex, nofollow`, full `ThreatStore` state, and Level 4 reporting.
- Added slow-burn multi-week behavioral memory (30–90 day TTL in `MemoryThreatStore` and `PrismaThreatStore`, additive `distinctEpochs` / `lastEpoch` fields in `examples/prisma/schema.prisma`, and `slow_burn_persistence` quarantine escalation).
- Expanded `scripts/verify.mjs` to 12/12 passing proof groups, bumped `package.json` to `0.2.0`, updated `README.md`, and published `main` + annotated tag `v0.2.0`.

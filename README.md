# labyrinth-guard

**Proxy-free, resource-capped 4-level defensive honeypot maze and behavioral bot-exposure middleware for Next.js, Node.js, and Edge runtimes.**

`labyrinth-guard` protects web apps from aggressive scrapers, exploit scanners, and `robots.txt`-ignoring crawlers **without running a separate reverse proxy**, **without risking false positives on real users or Googlebot**, and **without letting a bot swarm exhaust your server's RAM or sockets**.

---

## Why labyrinth-guard?

| Capability | `labyrinth-guard` | Reverse-proxy tarpits (Nepenthes / Iocaine) | Black-box edge traps (Cloudflare AI Labyrinth) |
| :--- | :--- | :--- | :--- |
| **Deployment** | Drop-in TypeScript library (Next.js, Express, Workers) — zero extra server | Requires running and maintaining a separate proxy daemon | Edge-only black box; limited app-level control |
| **Session awareness** | Native `isAuthenticated(req)` bypass — never traps logged-in users | Proxy rarely knows your app's auth sessions | No native app session context |
| **Resource safety** | Bounded LRU store (`maxEntries: 4000`) + strict Level 3 tarpit concurrency semaphore | Open sockets / slow streams can starve small hosts | Handled at CDN edge |
| **Graduated escalation** | 4 levels: L1 Startle → L2 Zero-DB Decoy → L3 Capped Tarpit → L4 Fast Quarantine | Usually flat infinite tarpit | Single decoy mode |
| **Privacy by default** | Salted SHA-256 fingerprints only (never stores raw IPs) | Varies | Proprietary |
| **Threat exposure** | Pluggable ThreatStore + React `<ThreatLogPanel />` + opt-in **Level 4-only** AbuseIPDB / Cloudflare reporting | Logs only | Limited dashboard visibility |
| **Runtime dependencies** | **0** (core engine uses standard Web Crypto & Fetch APIs) | Separate binary / Python / Rust runtime | Vendor lock-in |

---

## Architecture

```mermaid
flowchart TD
    Req["Incoming Request"] --> Allow{"Verified-Safe Allowlist?<br/>(safe paths, auth session,<br/>compliant crawler)"}
    Allow -- "Yes" --> App["Pass through to App<br/>(zero scoring, zero latency)"]
    Allow -- "No" --> Quar{"Already Level 4<br/>Quarantined?"}
    Quar -- "Yes" --> L4Fast["Level 4: Fast 403/429<br/>X-Labyrinth-Defense: L4-Quarantined"]
    Quar -- "No" --> Score["Behavioral Scorer<br/>(hidden canary, /_m/* traversal,<br/>exploit probes, API hammering)"]
    Score -- "Score 0" --> App
    Score -- "L1 (10+)" --> L1["Level 1: Quiet Startle<br/>noindex + hidden L2 link"]
    Score -- "L2 (25+)" --> L2["Level 2: Deterministic Decoy Loop<br/>Zero-DB seeded HTML + child links"]
    Score -- "L3 (45+)" --> Sem{"Tarpit Semaphore<br/>(maxConcurrentTarpits: 6)"}
    Sem -- "Slot Acquired" --> L3["Level 3: Bounded Slow Tarpit<br/>(1.5-2.5s delay, AbortSignal-safe)"]
    Sem -- "Saturated" --> L3Sat["Immediate Fallback<br/>X-Labyrinth-Defense: L3-Saturated"]
    Score -- "L4 (70+)" --> L4["Level 4: Fast Quarantine<br/>+ Opt-in L4-Only Reporters<br/>(AbuseIPDB, Cloudflare IP List)"]
```

---

## Installation

```bash
npm install labyrinth-guard
```

---

## 5-Minute Quickstarts

### 1. Next.js App Router (Middleware + Catch-All Maze Route)

Create a shared guard instance (`lib/defense.ts`):

```ts
import { createLabyrinthGuard } from "labyrinth-guard";

export const defense = createLabyrinthGuard({
  salt: process.env.LABYRINTH_SALT!,
  prefix: "/_m",
  maxEntries: 4000,
  maxConcurrentTarpits: 6,
  isAuthenticated: (ctx) => Boolean(ctx.headers["cookie"]?.includes("session=")),
});
```

Add the catch-all maze route (`app/_m/[[...slug]]/route.ts`):

```ts
import { createNextDefenseHandler } from "labyrinth-guard";
import { defense } from "@/lib/defense";

export const { GET, HEAD, POST } = createNextDefenseHandler(defense);
```

Wire `middleware.ts`:

```ts
import { NextResponse } from "next/server";
import { createNextDefenseMiddleware } from "labyrinth-guard";
import { defense } from "@/lib/defense";

const checkDefense = createNextDefenseMiddleware(defense);

export async function middleware(request: Request) {
  const deflected = await checkDefense(request);
  if (deflected) return deflected;
  return NextResponse.next();
}
```

Place the screen-reader-safe hidden canary in your public layout and disallow `/_m/` in `robots.txt`:

```tsx
import { createCanaryLinkProps } from "labyrinth-guard";

export function Canary() {
  return <a {...createCanaryLinkProps({ prefix: "/_m" })}>archive</a>;
}
```

```txt
User-agent: *
Disallow: /_m/
```

---

### 2. Node.js / Express

```ts
import express from "express";
import { createLabyrinthGuard, createNodeDefenseMiddleware } from "labyrinth-guard";

const app = express();
const defense = createLabyrinthGuard({
  salt: process.env.LABYRINTH_SALT!,
  isAuthenticated: (ctx) => Boolean(ctx.headers["authorization"]),
});

app.use(createNodeDefenseMiddleware(defense));
app.get("/api/health", (_req, res) => res.json({ ok: true }));
app.listen(3000);
```

---

### 3. Cloudflare Workers / Standard Web Fetch

```ts
import { createLabyrinthGuard, createFetchDefenseHandler } from "labyrinth-guard";

const defense = createLabyrinthGuard({ salt: "your-worker-secret-salt" });
const handleDefense = createFetchDefenseHandler(defense);

export default {
  async fetch(request: Request): Promise<Response> {
    const deflected = await handleDefense(request);
    if (deflected) return deflected;
    return new Response("Hello from your app");
  },
};
```

---

## Privacy & Zero-False-Positive Contract

1. **Strictly defensive:** Protects, deflects, traps persistent provokers in harmless resource-capped decoys, and exposes confirmed bad actors. Never attacks back or provokes.
2. **Never traps real users or honest crawlers:** Default allowlist covers `/api/health`, `/api/auth/*`, `/api/webhooks/*`, `/robots.txt`, `/sitemap.xml`, `/_next/*`, static assets, authenticated sessions via `isAuthenticated`, and compliant crawlers (`Googlebot`, `Bingbot`, `DuckDuckBot`, `Applebot`, `Slurp`, `OAI-SearchBot`, `ChatGPT-User`, `PerplexityBot`).
3. **Salted SHA-256 fingerprints only:** `ThreatStore` never persists raw IP addresses. Every record is keyed by a salted SHA-256 hash.
4. **Hard resource ceilings:** Both the in-memory store and API sliding window enforce `maxEntries` LRU eviction, and Level 3 tarpits are guarded by a strict zero-queue concurrency semaphore (`maxConcurrentTarpits`).

---

## Pluggable Storage & Admin Threat Log UI

- **Default:** `MemoryThreatStore` (bounded LRU + TTL, zero setup).
- **Prisma (SQLite / Postgres / MySQL):** Pass `new PrismaThreatStore(prisma.threatActor)` using the additive model in [`examples/prisma/schema.prisma`](./examples/prisma/schema.prisma).
- **React Admin Panel:** Import `<ThreatLogPanel />` from `labyrinth-guard/ui` to render L1–L4 counters, salted fingerprint records, and one-click **Release** / **Clear** controls.

---

## Opt-In Level 4 Threat Reporting

External reporting hooks are **strictly gated to Level 4** — they **never** fire on L1, L2, or L3 hits, and they deduplicate repeat requests from already-quarantined actors.

```ts
import {
  createLabyrinthGuard,
  createAbuseIpdbReporter,
  createCloudflareListReporter,
} from "labyrinth-guard";

const defense = createLabyrinthGuard({
  salt: process.env.LABYRINTH_SALT!,
  // Raw IP is used ONLY in transient request memory for L4 reporters and is NEVER stored.
  passRawIpToLevel4Reporters: true,
  reporters: [
    createAbuseIpdbReporter({ apiKey: process.env.ABUSEIPDB_KEY! }),
    createCloudflareListReporter({
      accountId: process.env.CF_ACCOUNT_ID!,
      listId: process.env.CF_IP_LIST_ID!,
      apiToken: process.env.CF_API_TOKEN!,
    }),
  ],
});
```

For manual ASN / abuse-desk review without external API calls, export privacy-preserving JSON or CSV reports:

```ts
import { exportThreatReportJson, exportThreatReportCsv } from "labyrinth-guard";

const records = await defense.store.list();
const json = exportThreatReportJson(records, { minLevel: 4, service: "my-app" });
const csv = exportThreatReportCsv(records, { minLevel: 4 });
```

---

## Polymorphic Moving-Target Defense (v0.2.0)

**Why open-source defense code stays strong (Kerckhoffs's Principle):**
An attacker reading this public repository knows the *algorithm*, never your private runtime key. In `v0.2.0`, `labyrinth-guard` turns the maze into a **Moving Target Defense** driven by your private `salt` (or dedicated `rotation.secret`) and rotating time windows:

1. **Rotating HMAC-Derived Trap Routes:** Instead of static `/_m/c`, active canary and decoy prefixes are derived from `HMAC-SHA256(siteSecret, epochIndex)` (default 6-hour epochs with a 1-epoch grace window). Without your private secret, an agent that maps your traps today cannot predict tomorrow's trap URLs. Expired epochs are rejected, and `getActiveDisallowPaths()` keeps dynamic `robots.txt` rules synchronized for current + grace epochs so honest crawlers never touch rotating traps.
2. **Polymorphic Decoy Structure:** Decoy HTML templates (`article`, `archive`, `directory`, `catalog`), randomized semantic CSS class prefixes, synthetic vocabularies, link densities, and child link graphs are seeded from `HMAC-SHA256(siteSecret, epoch + actorFingerprint + token)`. Two different actors — or the same actor returning in a later epoch — see structurally distinct mazes while staying 100% deterministic and zero-DB within `(epoch, actor, token)`.
3. **Stealth Header Mode (`stealth: true`):** Suppresses `X-Labyrinth-Defense`, `X-Labyrinth-Tarpit`, and quarantine error codes in production HTTP responses so a probing or learning agent receives zero confirmation of which level it triggered — while preserving `X-Robots-Tag: noindex, nofollow` and full `ThreatStore` + `<ThreatLogPanel />` + Level 4 reporter visibility.
4. **Slow-Burn Multi-Week Behavioral Memory (`slowBurn`):** Retains salted actor fingerprints across 30–90 day windows in `MemoryThreatStore` or `PrismaThreatStore`. Even a patient attacker sending only 1–2 probes per day across separate epochs accumulates `distinctEpochs` and escalates to Level 4 quarantine (`slow_burn_persistence`) without needing a short-window rate burst.

```ts
import {
  createLabyrinthGuard,
  createCanaryLinkProps,
  generateRobotsTxtDisallow,
} from "labyrinth-guard";

export const defense = createLabyrinthGuard({
  salt: process.env.LABYRINTH_SALT!,
  stealth: true, // omit X-Labyrinth-* headers in production
  rotation: {
    enabled: true,
    epochDurationMs: 6 * 60 * 60 * 1000, // rotate every 6 hours
    graceEpochs: 1, // accept previous epoch during boundary transitions
    namespacePrefix: "/_m",
  },
  slowBurn: {
    enabled: true,
    ttlMs: 30 * 24 * 60 * 60 * 1000, // 30-day memory (configurable up to 90d)
    driftThresholdHits: 4, // quarantine after probing across 4 distinct epochs
  },
});

// Dynamic hidden canary for your layout:
const canaryHref = await defense.getActiveCanaryPath();
const canaryProps = createCanaryLinkProps({ fullHref: canaryHref });

// Dynamic robots.txt disallow rules (current + grace window):
const disallowPaths = await defense.getActiveDisallowPaths();
const robotsTxt = generateRobotsTxtDisallow(disallowPaths);
```

---

## Verification & Proof Suite

Run the full typecheck, dual ESM/CJS build, and 12-group automated verification suite in seconds:

```bash
npm run verify
```

This proves allowlist bypasses (including Googlebot and authenticated sessions), L1→L4 escalation, deterministic zero-DB decoy stability, LRU memory bounds under a 500-actor spike, strict L3 semaphore saturation under parallel load, Level 4-only reporting gates, zero raw IP leakage, HMAC route rotation with grace-window & expired-epoch handling, polymorphic decoy divergence, stealth header suppression, and slow-burn multi-day persistence quarantine.

---

## License

MIT — see [LICENSE](./LICENSE).

---

*Born at [Momora](https://momora.care).*

import { createSeededRng, fnv1a32 } from "./fingerprint.js";
import type { DefenseResponse } from "./types.js";

const ARCHIVE_TOPICS = [
  "quarterly-index",
  "telemetry-snapshot",
  "ledger-manifest",
  "directory-shard",
  "reference-catalog",
  "archive-node",
  "metadata-bundle",
  "digest-mirror",
  "registry-checkpoint",
  "schema-revision",
];

const ADJECTIVES = [
  "archived",
  "canonical",
  "deferred",
  "federated",
  "indexed",
  "mirrored",
  "normalized",
  "partitioned",
  "reconciled",
  "staged",
];

const NOUNS = [
  "manifest",
  "fragment",
  "pointer",
  "segment",
  "record",
  "bundle",
  "digest",
  "node",
  "entry",
  "snapshot",
];

function nextToken(rng: () => number): string {
  const partA = Math.floor(rng() * 0xffffffff).toString(16).padStart(8, "0");
  const partB = Math.floor(rng() * 0xffff).toString(16).padStart(4, "0");
  return `${partA}${partB}`;
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function baseHeaders(defenseHeader: string, contentType = "text/html; charset=utf-8"): Record<string, string> {
  return {
    "content-type": contentType,
    "x-labyrinth-defense": defenseHeader,
    "x-robots-tag": "noindex, nofollow, noarchive",
    "cache-control": "no-store, max-age=0",
  };
}

export function buildLevel1Response(prefix: string, seedInput: string): DefenseResponse {
  const rng = createSeededRng(fnv1a32(`L1::${seedInput}`));
  const token = nextToken(rng);
  const nextHref = `${prefix}/d/${token}`;
  const body = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="robots" content="noindex, nofollow" />
  <title>Archive Index Notice</title>
</head>
<body>
  <main>
    <h1>Restricted Directory Reference</h1>
    <p>Automated traversal of non-public archive indices is logged.</p>
    <p><a href="${escapeHtml(nextHref)}" rel="nofollow noopener">Continue to index shard ${escapeHtml(token.slice(0, 6))}</a></p>
  </main>
</body>
</html>`;

  return {
    status: 200,
    headers: baseHeaders("L1"),
    body,
  };
}

/**
 * Deterministic zero-DB HTML decoy generator seeded exclusively from the URL token.
 * Identical tokens always render identical HTML and child links with zero database I/O.
 */
export function buildDeterministicDecoyResponse(
  prefix: string,
  token: string,
  level: 2 | 3,
  saturated = false
): DefenseResponse {
  const cleanToken = (token || "root").replace(/[^a-zA-Z0-9_-]/g, "").slice(0, 32) || "root";
  const rng = createSeededRng(fnv1a32(`DECOY::${cleanToken}`));

  const topic = ARCHIVE_TOPICS[Math.floor(rng() * ARCHIVE_TOPICS.length)];
  const linkCount = 4;
  const items: string[] = [];

  for (let i = 0; i < linkCount; i++) {
    const childToken = nextToken(rng);
    const adj = ADJECTIVES[Math.floor(rng() * ADJECTIVES.length)];
    const noun = NOUNS[Math.floor(rng() * NOUNS.length)];
    const routeSegment = i === linkCount - 1 ? "t" : "d";
    const href = `${prefix}/${routeSegment}/${childToken}`;
    items.push(
      `<li><a href="${escapeHtml(href)}" rel="nofollow noopener">${escapeHtml(adj)}-${escapeHtml(noun)}-${escapeHtml(childToken.slice(0, 6))}</a></li>`
    );
  }

  const revision = Math.floor(rng() * 9000 + 1000);
  const checksum = nextToken(rng);

  const body = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="robots" content="noindex, nofollow" />
  <title>${escapeHtml(topic)} · shard ${escapeHtml(cleanToken.slice(0, 8))}</title>
</head>
<body>
  <main>
    <h1>${escapeHtml(topic)}</h1>
    <p>Revision ${revision} · Checksum <code>${escapeHtml(checksum)}</code></p>
    <ul>
      ${items.join("\n      ")}
    </ul>
  </main>
</body>
</html>`;

  const defenseHeader = level === 3 ? (saturated ? "L3-Saturated" : "L3") : "L2";
  const headers = baseHeaders(defenseHeader);
  if (level === 3) {
    headers["x-labyrinth-tarpit"] = saturated ? "bypassed" : "active";
  }

  return {
    status: 200,
    headers,
    body,
  };
}

export function buildLevel4QuarantineResponse(status: 403 | 429 = 403): DefenseResponse {
  const headers = baseHeaders("L4-Quarantined", "application/json; charset=utf-8");
  if (status === 429) {
    headers["retry-after"] = "3600";
  }
  return {
    status,
    headers,
    body: JSON.stringify({
      error: "Access restricted",
      code: "LABYRINTH_QUARANTINE",
      level: 4,
    }),
  };
}

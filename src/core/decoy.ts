import { createSeededRng, fnv1a32 } from "./fingerprint.js";
import { computeHmacHex } from "./rotation.js";
import type {
  DecoyBuildOptions,
  DefenseResponse,
  PolymorphicDecoyOptions,
} from "./types.js";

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

const POLY_VOCABULARIES = [
  {
    headings: ["Field Notes", "Editorial Digest", "Chronicle Entry", "Reference Brief"],
    adjectives: ["curated", "drafted", "compiled", "revised", "annotated", "condensed"],
    nouns: ["folio", "dossier", "bulletin", "memo", "excerpt", "summary"],
  },
  {
    headings: ["Archive Ledger", "Historical Index", "Snapshot Register", "Vault Manifest"],
    adjectives: ["sealed", "verified", "mirrored", "checksummed", "replicated", "cold"],
    nouns: ["shard", "volume", "block", "ledger", "record", "slice"],
  },
  {
    headings: ["Node Directory", "Cluster Tree", "Namespace Map", "Routing Table"],
    adjectives: ["routed", "indexed", "federated", "partitioned", "linked", "mapped"],
    nouns: ["branch", "leaf", "sector", "zone", "endpoint", "handle"],
  },
  {
    headings: ["Resource Catalog", "Artifact Registry", "Package Listing", "Asset Matrix"],
    adjectives: ["staged", "published", "tagged", "bundled", "resolved", "pinned"],
    nouns: ["artifact", "module", "item", "entry", "descriptor", "spec"],
  },
] as const;

type PolyTemplateKind = "article" | "archive" | "directory" | "catalog";
const POLY_TEMPLATES: readonly PolyTemplateKind[] = ["article", "archive", "directory", "catalog"];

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

function sanitizeToken(token: string): string {
  return (token || "root").replace(/[^a-zA-Z0-9_-]/g, "").slice(0, 32) || "root";
}

function baseHeaders(
  defenseHeader: string,
  contentType = "text/html; charset=utf-8",
  stealth = false
): Record<string, string> {
  const headers: Record<string, string> = {
    "content-type": contentType,
    "x-robots-tag": "noindex, nofollow, noarchive",
    "cache-control": "no-store, max-age=0",
  };
  if (!stealth) {
    headers["x-labyrinth-defense"] = defenseHeader;
  }
  return headers;
}

/**
 * Derives an HMAC-SHA256 polymorphic seed from siteSecret + epoch + actorFingerprint + token.
 * Guarantees zero-DB determinism for the same (epoch, actor, token) while diverging across
 * different epochs or different actors.
 */
export async function computePolymorphicSeed(
  siteSecret: string,
  epoch: number | string,
  actorFingerprint: string,
  token: string
): Promise<string> {
  const cleanToken = sanitizeToken(token);
  return computeHmacHex(
    siteSecret,
    `labyrinth:decoy::${String(epoch)}::${actorFingerprint}::${cleanToken}`
  );
}

function buildPolymorphicHtml(
  prefix: string,
  cleanToken: string,
  polymorphicSeed: string
): string {
  // Mix multiple slices of the 64-hex-char HMAC into the deterministic PRNG
  const seedA = parseInt(polymorphicSeed.slice(0, 8), 16) >>> 0;
  const seedB = parseInt(polymorphicSeed.slice(8, 16), 16) >>> 0;
  const seedC = parseInt(polymorphicSeed.slice(16, 24), 16) >>> 0;
  const mixedSeed = (seedA ^ Math.imul(seedB, 0x9e3779b1) ^ seedC) >>> 0;
  const rng = createSeededRng(mixedSeed);

  const templateIdx = parseInt(polymorphicSeed.slice(24, 26), 16) % POLY_TEMPLATES.length;
  const template: PolyTemplateKind = POLY_TEMPLATES[templateIdx];

  const vocabIdx = parseInt(polymorphicSeed.slice(26, 28), 16) % POLY_VOCABULARIES.length;
  const vocab = POLY_VOCABULARIES[vocabIdx];

  // Randomized semantic CSS class prefix derived purely from HMAC
  const classPrefix = `lg${polymorphicSeed.slice(28, 34)}`;
  const headingBase = vocab.headings[Math.floor(rng() * vocab.headings.length)];
  const revision = Math.floor(rng() * 9000 + 1000);
  const checksum = nextToken(rng);
  const refCode = polymorphicSeed.slice(34, 42);

  // Variable link density (3 to 7 links) and variable tarpit position
  const linkCount = 3 + (parseInt(polymorphicSeed.slice(42, 44), 16) % 5);
  const tarpitIndex = Math.floor(rng() * linkCount);

  const links: Array<{ href: string; label: string; code: string }> = [];
  for (let i = 0; i < linkCount; i++) {
    const childToken = nextToken(rng);
    const adj = vocab.adjectives[Math.floor(rng() * vocab.adjectives.length)];
    const noun = vocab.nouns[Math.floor(rng() * vocab.nouns.length)];
    const routeSegment = i === tarpitIndex ? "t" : "d";
    const href = `${prefix}/${routeSegment}/${childToken}`;
    links.push({
      href,
      label: `${adj}-${noun}-${childToken.slice(0, 6)}`,
      code: childToken.slice(0, 8),
    });
  }

  let bodyInner: string;
  if (template === "article") {
    const navItems = links
      .map(
        (l) =>
          `<a class="${classPrefix}-link" href="${escapeHtml(l.href)}" rel="nofollow noopener">${escapeHtml(l.label)}</a>`
      )
      .join("\n      ");
    bodyInner = `<article class="${classPrefix}-article" data-ref="${escapeHtml(refCode)}">
    <header class="${classPrefix}-hdr">
      <h1>${escapeHtml(headingBase)} · ${escapeHtml(cleanToken.slice(0, 8))}</h1>
      <p class="${classPrefix}-meta">Edition ${revision} · Digest <code>${escapeHtml(checksum)}</code></p>
    </header>
    <section class="${classPrefix}-body">
      <p>Compiled reference slice ${escapeHtml(refCode)} containing ${linkCount} linked segments.</p>
      <nav class="${classPrefix}-refs" aria-label="Related entries">
      ${navItems}
      </nav>
    </section>
  </article>`;
  } else if (template === "archive") {
    const rows = links
      .map(
        (l, idx) =>
          `<tr class="${classPrefix}-row"><td>${idx + 1}</td><td><a href="${escapeHtml(l.href)}" rel="nofollow noopener">${escapeHtml(l.label)}</a></td><td><code>${escapeHtml(l.code)}</code></td></tr>`
      )
      .join("\n        ");
    bodyInner = `<div class="${classPrefix}-archive" data-ledger="${escapeHtml(refCode)}">
    <h2 class="${classPrefix}-title">${escapeHtml(headingBase)} [Rev ${revision}]</h2>
    <table class="${classPrefix}-table">
      <thead><tr><th>#</th><th>Segment</th><th>Checksum</th></tr></thead>
      <tbody>
        ${rows}
      </tbody>
    </table>
    <footer class="${classPrefix}-foot">Root digest: ${escapeHtml(checksum)}</footer>
  </div>`;
  } else if (template === "directory") {
    const items = links
      .map(
        (l) =>
          `<li class="${classPrefix}-node"><a href="${escapeHtml(l.href)}" rel="nofollow noopener">${escapeHtml(l.label)}</a> <small>[${escapeHtml(l.code)}]</small></li>`
      )
      .join("\n      ");
    bodyInner = `<section class="${classPrefix}-directory" data-tree="${escapeHtml(refCode)}">
    <div class="${classPrefix}-bar">
      <h1>${escapeHtml(headingBase)}</h1>
      <span>Shard ${escapeHtml(cleanToken.slice(0, 8))} · r${revision}</span>
    </div>
    <ol class="${classPrefix}-list">
      ${items}
    </ol>
  </section>`;
  } else {
    const cards = links
      .map(
        (l) =>
          `<figure class="${classPrefix}-card"><figcaption>${escapeHtml(l.label)}</figcaption><a href="${escapeHtml(l.href)}" rel="nofollow noopener">Inspect ${escapeHtml(l.code)}</a></figure>`
      )
      .join("\n      ");
    bodyInner = `<main class="${classPrefix}-catalog" data-cat="${escapeHtml(refCode)}">
    <h1 class="${classPrefix}-heading">${escapeHtml(headingBase)} (${revision})</h1>
    <p class="${classPrefix}-sub">Signature <code>${escapeHtml(checksum)}</code></p>
    <div class="${classPrefix}-grid">
      ${cards}
    </div>
  </main>`;
  }

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="robots" content="noindex, nofollow" />
  <title>${escapeHtml(headingBase)} · ${escapeHtml(refCode)}</title>
</head>
<body class="${classPrefix}-page">
  ${bodyInner}
</body>
</html>`;
}

export function buildLevel1Response(
  prefix: string,
  seedInput: string,
  options: DecoyBuildOptions = {}
): DefenseResponse {
  const stealth = options.stealth === true;
  const seedStr = options.polymorphicSeed
    ? `L1::${options.polymorphicSeed}`
    : `L1::${seedInput}`;
  const rng = createSeededRng(fnv1a32(seedStr));
  const token = nextToken(rng);
  const nextHref = `${prefix}/d/${token}`;

  const classAttr = options.polymorphicSeed
    ? ` class="lg${options.polymorphicSeed.slice(0, 6)}-notice"`
    : "";

  const body = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="robots" content="noindex, nofollow" />
  <title>Archive Index Notice</title>
</head>
<body>
  <main${classAttr}>
    <h1>Restricted Directory Reference</h1>
    <p>Automated traversal of non-public archive indices is logged.</p>
    <p><a href="${escapeHtml(nextHref)}" rel="nofollow noopener">Continue to index shard ${escapeHtml(token.slice(0, 6))}</a></p>
  </main>
</body>
</html>`;

  return {
    status: 200,
    headers: baseHeaders("L1", "text/html; charset=utf-8", stealth),
    body,
  };
}

/**
 * Deterministic zero-DB HTML decoy generator.
 * - Without polymorphicSeed (v0.1.0 default): seeded exclusively from the URL token.
 * - With polymorphicSeed (v0.2.0 Moving Target Defense): seeded from HMAC(siteSecret, epoch + actorFingerprint + token)
 *   so HTML template, CSS classes, vocabulary, link density, and child tokens diverge across epochs and actors.
 */
export function buildDeterministicDecoyResponse(
  prefix: string,
  token: string,
  level: 2 | 3,
  saturated = false,
  options: DecoyBuildOptions = {}
): DefenseResponse {
  const cleanToken = sanitizeToken(token);
  const stealth = options.stealth === true;

  let body: string;
  if (options.polymorphicSeed) {
    body = buildPolymorphicHtml(prefix, cleanToken, options.polymorphicSeed);
  } else {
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

    body = `<!doctype html>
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
  }

  const defenseHeader = level === 3 ? (saturated ? "L3-Saturated" : "L3") : "L2";
  const headers = baseHeaders(defenseHeader, "text/html; charset=utf-8", stealth);
  if (level === 3 && !stealth) {
    headers["x-labyrinth-tarpit"] = saturated ? "bypassed" : "active";
  }

  return {
    status: 200,
    headers,
    body,
  };
}

/**
 * Convenience async helper that derives the HMAC polymorphic seed and builds a polymorphic decoy page.
 */
export async function buildPolymorphicDecoyResponse(
  options: PolymorphicDecoyOptions
): Promise<DefenseResponse> {
  const polymorphicSeed = await computePolymorphicSeed(
    options.siteSecret,
    options.epoch,
    options.actorFingerprint,
    options.token
  );
  return buildDeterministicDecoyResponse(
    options.prefix,
    options.token,
    options.level,
    options.saturated ?? false,
    {
      stealth: options.stealth,
      polymorphicSeed,
    }
  );
}

export function buildLevel4QuarantineResponse(
  status: 403 | 429 = 403,
  options: Pick<DecoyBuildOptions, "stealth"> = {}
): DefenseResponse {
  const stealth = options.stealth === true;
  const headers = baseHeaders("L4-Quarantined", "application/json; charset=utf-8", stealth);
  if (status === 429) {
    headers["retry-after"] = "3600";
  }
  const payload = stealth
    ? { error: "Access restricted" }
    : {
        error: "Access restricted",
        code: "LABYRINTH_QUARANTINE",
        level: 4,
      };
  return {
    status,
    headers,
    body: JSON.stringify(payload),
  };
}

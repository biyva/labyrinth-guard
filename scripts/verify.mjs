import assert from "node:assert/strict";
import http from "node:http";
import {
  LabyrinthGuard,
  MemoryThreatStore,
  PrismaThreatStore,
  appendRobotsTxtDisallow,
  createAbuseIpdbReporter,
  createCanaryLinkProps,
  createCloudflareListReporter,
  createFetchDefenseHandler,
  createNextDefenseHandler,
  createNextDefenseMiddleware,
  createNodeDefenseMiddleware,
  exportThreatReportCsv,
  exportThreatReportJson,
  generateRobotsTxtDisallow,
  renderCanaryHtml,
  getActiveCanaryPath,
  getActiveDisallowPaths,
  isRotatingTrapPath,
  buildPolymorphicDecoyResponse,
} from "../dist/esm/index.js";

let passed = 0;
let failed = 0;

async function test(name, fn) {
  const start = performance.now();
  try {
    await fn();
    const ms = (performance.now() - start).toFixed(1);
    console.log(`  PASS  ${name} (${ms}ms)`);
    passed += 1;
  } catch (err) {
    console.error(`  FAIL  ${name}`);
    console.error("       ", err instanceof Error ? err.stack : err);
    failed += 1;
  }
}

function makeCtx(overrides = {}) {
  return {
    method: "GET",
    pathname: "/",
    ip: "203.0.113.10",
    userAgent: "Mozilla/5.0",
    headers: {},
    ...overrides,
  };
}

console.log("\nlabyrinth-guard verification & benchmark proof suite\n");

// 1. Allowlist bypass
await test("1. Allowlist bypasses health, auth, webhooks, robots.txt, static assets, authenticated users, and Googlebot", async () => {
  const guard = new LabyrinthGuard({
    salt: "test-salt-1234",
    isAuthenticated: (ctx) => ctx.headers["x-session"] === "valid-member",
  });

  const safePaths = [
    "/api/health",
    "/api/auth/session",
    "/api/webhooks/billing",
    "/robots.txt",
    "/sitemap.xml",
    "/_next/static/chunk.js",
    "/logo.webp",
  ];
  for (const pathname of safePaths) {
    const res = await guard.evaluate(makeCtx({ pathname }));
    assert.equal(res.action, "allow", `Expected ${pathname} to be allowed`);
    assert.equal(res.bypassedReason, "safe-path");
  }

  // Authenticated user even on canary/maze path is never trapped
  const authed = await guard.evaluate(
    makeCtx({ pathname: "/_m/c", headers: { "x-session": "valid-member" } })
  );
  assert.equal(authed.action, "allow");
  assert.equal(authed.bypassedReason, "authenticated");

  // Compliant crawlers (Googlebot, Bingbot) on normal/API paths are never trapped
  const googlebot = await guard.evaluate(
    makeCtx({
      pathname: "/blog/post-1",
      userAgent: "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
    })
  );
  assert.equal(googlebot.action, "allow");
  assert.equal(googlebot.bypassedReason, "compliant-crawler");

  const bingbot = await guard.evaluate(
    makeCtx({
      pathname: "/api/public-catalog",
      userAgent: "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)",
    })
  );
  assert.equal(bingbot.action, "allow");
  assert.equal(bingbot.bypassedReason, "compliant-crawler");

  assert.equal(await guard.store.size(), 0, "Allowlisted traffic must never create ThreatRecords");
});

// 2. Full L1 -> L2 -> L3 -> L4 escalation
await test("2. Full L1 -> L2 -> L3 -> L4 escalation with expected headers & noindex", async () => {
  const guard = new LabyrinthGuard({
    salt: "test-salt-escalation",
    tarpitMinDelayMs: 30,
    tarpitMaxDelayMs: 40,
  });

  const ip = "198.51.100.42";

  // Hit 1: Canary -> L1 Startle
  const r1 = await guard.evaluate(makeCtx({ ip, pathname: "/_m/c", userAgent: "ScraperBot/1.0" }));
  assert.equal(r1.action, "deflect");
  assert.equal(r1.level, 1);
  assert.equal(r1.response.headers["x-labyrinth-defense"], "L1");
  assert.match(r1.response.headers["x-robots-tag"], /noindex, nofollow/);
  const l2Match = r1.response.body.match(/href="(\/_m\/d\/[a-f0-9]+)"/);
  assert.ok(l2Match, "L1 response should embed hidden L2 decoy link");

  // Hit 2: Follow L2 decoy link -> L2 Decoy
  const r2 = await guard.evaluate(makeCtx({ ip, pathname: l2Match[1], userAgent: "ScraperBot/1.0" }));
  assert.equal(r2.action, "deflect");
  assert.equal(r2.level, 2);
  assert.equal(r2.response.headers["x-labyrinth-defense"], "L2");
  const l3Match = r2.response.body.match(/href="(\/_m\/t\/[a-f0-9]+)"/);
  assert.ok(l3Match, "L2 decoy should embed deeper L3 tarpit link");

  // Hit 3: Follow L3 tarpit link -> L3 Slow Tarpit
  const tStart = performance.now();
  const r3 = await guard.evaluate(makeCtx({ ip, pathname: l3Match[1], userAgent: "ScraperBot/1.0" }));
  const elapsed = performance.now() - tStart;
  assert.equal(r3.action, "deflect");
  assert.equal(r3.level, 3);
  assert.equal(r3.tarpitApplied, true);
  assert.equal(r3.response.headers["x-labyrinth-defense"], "L3");
  assert.ok(elapsed >= 25, `Expected L3 tarpit delay >= 25ms, got ${elapsed.toFixed(1)}ms`);

  // Hit 4: Continue into maze -> L4 Fast Quarantine
  const r4 = await guard.evaluate(makeCtx({ ip, pathname: "/_m/t/deadbeef0001", userAgent: "ScraperBot/1.0" }));
  assert.equal(r4.action, "deflect");
  assert.equal(r4.level, 4);
  assert.equal(r4.response.status, 403);
  assert.equal(r4.response.headers["x-labyrinth-defense"], "L4-Quarantined");
  assert.equal(r4.record.quarantined, true);

  // Hit 5: Even normal public pages now immediately deflect at L4 without tarpit delay
  const qStart = performance.now();
  const r5 = await guard.evaluate(makeCtx({ ip, pathname: "/pricing", userAgent: "ScraperBot/1.0" }));
  const qElapsed = performance.now() - qStart;
  assert.equal(r5.action, "deflect");
  assert.equal(r5.level, 4);
  assert.equal(r5.response.status, 403);
  assert.ok(qElapsed < 50, `L4 quarantine must be fast, took ${qElapsed.toFixed(1)}ms`);
});

// 3. Deterministic zero-DB decoy loop stability
await test("3. Deterministic zero-DB decoy loop renders identical HTML for identical tokens", async () => {
  const guard = new LabyrinthGuard({ salt: "test-salt-det" });

  // Escalate two separate actors to L2 and hit the same token
  const ipA = "198.51.100.101";
  const ipB = "198.51.100.102";
  await guard.evaluate(makeCtx({ ip: ipA, pathname: "/_m/c" }));
  await guard.evaluate(makeCtx({ ip: ipB, pathname: "/_m/c" }));

  const a = await guard.evaluate(makeCtx({ ip: ipA, pathname: "/_m/d/abc123456789" }));
  const b = await guard.evaluate(makeCtx({ ip: ipB, pathname: "/_m/d/abc123456789" }));
  const c = await guard.evaluate(makeCtx({ ip: ipA, pathname: "/_m/d/fff999888777" }));

  assert.equal(a.level, 2);
  assert.equal(b.level, 2);
  assert.equal(a.response.body, b.response.body, "Same token must produce identical deterministic HTML");
  assert.notEqual(a.response.body, c.response.body, "Different tokens must produce distinct HTML");
});

// 4. Exploit probes & unauthenticated API hammering
await test("4. Exploit probes (/.env, /wp-login.php) and rapid unauthenticated API hammering escalate", async () => {
  const guard = new LabyrinthGuard({
    salt: "test-salt-probes",
    apiHammerWindowMs: 5000,
    apiHammerThreshold: 5,
    tarpitMinDelayMs: 5,
    tarpitMaxDelayMs: 10,
  });

  const probeIp = "203.0.113.77";
  const p1 = await guard.evaluate(makeCtx({ ip: probeIp, pathname: "/.env" }));
  assert.equal(p1.action, "deflect");
  assert.equal(p1.level, 1);

  const p2 = await guard.evaluate(makeCtx({ ip: probeIp, pathname: "/wp-login.php" }));
  assert.equal(p2.action, "deflect");
  assert.equal(p2.level, 2);

  // API hammering
  const hammerIp = "203.0.113.88";
  for (let i = 0; i < 4; i++) {
    const ok = await guard.evaluate(makeCtx({ ip: hammerIp, pathname: "/api/items" }));
    assert.equal(ok.action, "allow");
  }
  const burst = await guard.evaluate(makeCtx({ ip: hammerIp, pathname: "/api/items" }));
  assert.equal(burst.action, "deflect");
  assert.equal(burst.level, 1);
  assert.ok(burst.record.reasons.includes("api-hammer"));
});

// 5. Strict memory bound (LRU eviction)
await test("5. MemoryThreatStore enforces strict maxEntries LRU bound under 500-actor spike", async () => {
  const store = new MemoryThreatStore({ maxEntries: 100 });
  const guard = new LabyrinthGuard({
    salt: "test-salt-mem",
    store,
    maxEntries: 100,
  });

  for (let i = 0; i < 500; i++) {
    await guard.evaluate(makeCtx({ ip: `10.0.${Math.floor(i / 250)}.${i % 250}`, pathname: "/_m/c" }));
  }

  const size = await store.size();
  assert.equal(size, 100, `Store size must stay strictly capped at 100, got ${size}`);
});

// 6. L3 concurrency semaphore cap under parallel swarm
await test("6. L3 concurrency semaphore strictly caps concurrent tarpits and saturates gracefully", async () => {
  const guard = new LabyrinthGuard({
    salt: "test-salt-sem",
    maxConcurrentTarpits: 4,
    tarpitMinDelayMs: 80,
    tarpitMaxDelayMs: 80,
  });

  // Pre-escalate 20 distinct actors to score 30 (L2) so their next /_m/t/ hit enters L3
  const ips = Array.from({ length: 20 }, (_, i) => `192.0.2.${i + 1}`);
  for (const ip of ips) {
    await guard.evaluate(makeCtx({ ip, pathname: "/_m/c" }));
    await guard.evaluate(makeCtx({ ip, pathname: "/_m/d/seed001" }));
  }

  // Fire all 20 L3 hits simultaneously
  const results = await Promise.all(
    ips.map((ip, idx) => guard.evaluate(makeCtx({ ip, pathname: `/_m/t/tok${idx}` })))
  );

  const tarpitted = results.filter((r) => r.tarpitApplied === true);
  const saturated = results.filter((r) => r.tarpitSaturated === true);
  const metrics = guard.getTarpitMetrics();

  assert.equal(tarpitted.length, 4, `Expected exactly 4 tarpitted requests, got ${tarpitted.length}`);
  assert.equal(saturated.length, 16, `Expected 16 immediately bypassed requests, got ${saturated.length}`);
  assert.equal(metrics.peak, 4, `Peak concurrent tarpits must not exceed 4, got ${metrics.peak}`);
  assert.equal(metrics.active, 0, "All tarpit semaphore slots must be released after completion");
  assert.equal(saturated[0].response.headers["x-labyrinth-defense"], "L3-Saturated");
});

// 7. Strictly Level 4-gated reporting hooks + AbuseIPDB & Cloudflare payload + JSON/CSV export
await test("7. Level 4 reporting gate NEVER fires on L1-L3, fires once on L4, and never stores raw IP", async () => {
  const receivedEvents = [];
  const customReporter = {
    name: "mock-reporter",
    async report(event) {
      receivedEvents.push(event);
      return { reporter: "mock-reporter", ok: true, status: 200 };
    },
  };

  const abuseRequests = [];
  const abuseReporter = createAbuseIpdbReporter({
    apiKey: "test-abuse-key",
    fetchImpl: async (url, init) => {
      abuseRequests.push({ url: String(url), init });
      return new Response(JSON.stringify({ data: { ipAddress: "198.51.100.200" } }), { status: 200 });
    },
  });

  const cfRequests = [];
  const cfReporter = createCloudflareListReporter({
    accountId: "acc_123",
    listId: "list_456",
    apiToken: "tok_789",
    fetchImpl: async (url, init) => {
      cfRequests.push({ url: String(url), init });
      return new Response(JSON.stringify({ success: true }), { status: 200 });
    },
  });

  const guard = new LabyrinthGuard({
    salt: "test-salt-report",
    tarpitMinDelayMs: 5,
    tarpitMaxDelayMs: 5,
    reporters: [customReporter, abuseReporter, cfReporter],
    passRawIpToLevel4Reporters: true,
  });

  const rawIp = "198.51.100.200";
  await guard.evaluate(makeCtx({ ip: rawIp, pathname: "/_m/c" })); // L1
  await guard.evaluate(makeCtx({ ip: rawIp, pathname: "/_m/d/a1" })); // L2
  await guard.evaluate(makeCtx({ ip: rawIp, pathname: "/_m/t/a2" })); // L3
  assert.equal(receivedEvents.length, 0, "Reporters must NEVER fire on L1-L3");
  assert.equal(abuseRequests.length, 0);
  assert.equal(cfRequests.length, 0);

  // L4 hit -> fires once
  const l4 = await guard.evaluate(makeCtx({ ip: rawIp, pathname: "/_m/t/a3" }));
  assert.equal(l4.level, 4);
  assert.equal(receivedEvents.length, 1, "Reporter must fire on L4");
  assert.equal(receivedEvents[0].rawIp, rawIp);
  assert.equal(abuseRequests.length, 1);
  assert.ok(abuseRequests[0].init.body.includes("ip=198.51.100.200"));
  assert.equal(cfRequests.length, 1);
  assert.ok(cfRequests[0].url.includes("accounts/acc_123/rules/lists/list_456/items"));

  // Repeat L4 hit -> deduplicated, does NOT spam reporters
  await guard.evaluate(makeCtx({ ip: rawIp, pathname: "/about" }));
  assert.equal(receivedEvents.length, 1, "L4 reporters must deduplicate repeat hits");

  // Privacy check: raw IP must NEVER appear in ThreatStore or JSON/CSV exports
  const records = await guard.store.list();
  const jsonExport = exportThreatReportJson(records, { minLevel: 4, service: "test-app" });
  const csvExport = exportThreatReportCsv(records, { minLevel: 4 });
  assert.equal(jsonExport.includes(rawIp), false, "Raw IP must never appear in JSON export");
  assert.equal(csvExport.includes(rawIp), false, "Raw IP must never appear in CSV export");
  assert.equal(JSON.parse(jsonExport).count, 1);
  assert.match(csvExport, /^fingerprint,level,highestLevel/);
});

// 8. Framework adapters (Fetch, Next.js, Node HTTP) + PrismaThreatStore + Canary/robots helpers
await test("8. Fetch, Next.js, Node HTTP adapters, PrismaThreatStore, and Canary/robots helpers work end-to-end", async () => {
  // Mock Prisma delegate
  const prismaRows = new Map();
  const mockDelegate = {
    async findUnique({ where }) {
      return prismaRows.get(where.fingerprint) ?? null;
    },
    async upsert({ where, create, update }) {
      const existing = prismaRows.get(where.fingerprint);
      const next = existing ? { ...existing, ...update } : { ...create };
      prismaRows.set(where.fingerprint, next);
      return next;
    },
    async findMany() {
      return Array.from(prismaRows.values());
    },
    async deleteMany({ where } = {}) {
      if (where?.fingerprint) {
        const had = prismaRows.delete(where.fingerprint);
        return { count: had ? 1 : 0 };
      }
      const n = prismaRows.size;
      prismaRows.clear();
      return { count: n };
    },
    async count({ where } = {}) {
      if (!where) return prismaRows.size;
      return Array.from(prismaRows.values()).filter((r) =>
        Object.entries(where).every(([k, v]) => r[k] === v)
      ).length;
    },
  };

  const prismaStore = new PrismaThreatStore(mockDelegate);
  const guard = new LabyrinthGuard({ salt: "test-salt-adapters", store: prismaStore });

  // Fetch / Edge adapter
  const fetchHandler = createFetchDefenseHandler(guard);
  const allowed = await fetchHandler(new Request("https://example.com/api/health"));
  assert.equal(allowed, null);

  const deflected = await fetchHandler(
    new Request("https://example.com/_m/c", {
      headers: { "cf-connecting-ip": "203.0.113.55", "user-agent": "CurlBot" },
    })
  );
  assert.ok(deflected instanceof Response);
  assert.equal(deflected.headers.get("x-labyrinth-defense"), "L1");

  // Next.js App Router handler + middleware
  const nextRoute = createNextDefenseHandler(guard);
  const nextHead = await nextRoute.HEAD(
    new Request("https://example.com/_m/d/tok1", {
      method: "HEAD",
      headers: { "cf-connecting-ip": "203.0.113.55" },
    })
  );
  assert.equal(nextHead.status, 200);
  assert.equal(nextHead.headers.get("x-labyrinth-defense"), "L2");
  assert.equal(await nextHead.text(), "");

  const nextMw = createNextDefenseMiddleware(guard);
  assert.equal(await nextMw(new Request("https://example.com/robots.txt")), null);

  // Node HTTP adapter on real ephemeral localhost server
  const nodeMw = createNodeDefenseMiddleware(guard);
  const server = http.createServer(async (req, res) => {
    const handled = await nodeMw(req, res);
    if (!handled) {
      res.statusCode = 200;
      res.end("ok-app");
    }
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  try {
    const normalRes = await fetch(`http://127.0.0.1:${addr.port}/api/health`);
    assert.equal(await normalRes.text(), "ok-app");

    const trapRes = await fetch(`http://127.0.0.1:${addr.port}/_m/c`, {
      headers: { "x-real-ip": "203.0.113.99" },
    });
    assert.equal(trapRes.headers.get("x-labyrinth-defense"), "L1");
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }

  // PrismaThreatStore stats + release + clear
  const stats = await prismaStore.stats();
  assert.equal(stats.total, 2);
  const all = await prismaStore.list();
  const released = await prismaStore.release(all[0].fingerprint);
  assert.equal(released, true);
  assert.equal(await prismaStore.size(), 1);
  assert.equal(await prismaStore.clear(), 1);
  assert.equal(await prismaStore.size(), 0);

  // Canary & robots.txt helpers
  const canaryProps = createCanaryLinkProps();
  assert.equal(canaryProps.href, "/_m/c");
  assert.equal(canaryProps["aria-hidden"], true);
  assert.equal(canaryProps.tabIndex, -1);
  assert.match(renderCanaryHtml(), /aria-hidden="true"/);
  assert.equal(generateRobotsTxtDisallow("/_m"), "User-agent: *\nDisallow: /_m/\n");
  assert.ok(appendRobotsTxtDisallow("User-agent: *\nAllow: /").includes("Disallow: /_m/"));
});


// 9. HMAC route rotation across epochs, 1-epoch grace window, expired epoch rejection, and dynamic robots.txt sync
await test("9. HMAC route rotation across epochs, grace window acceptance, expired epoch rejection, and dynamic robots.txt sync", async () => {
  const epochMs = 6 * 60 * 60 * 1000; // 6h
  let clock = 1_700_000_000_000;
  const rotConfig = {
    salt: "prod-secret-key-999",
    rotation: {
      enabled: true,
      epochDurationMs: epochMs,
      graceEpochs: 1,
      namespacePrefix: "/_m",
    },
    now: () => clock,
  };
  const guard = new LabyrinthGuard(rotConfig);

  const canaryE0 = await getActiveCanaryPath(rotConfig, clock);
  const disallowE0 = await getActiveDisallowPaths(rotConfig, clock);
  assert.ok(canaryE0.startsWith("/_m/"), "Rotating canary must stay under namespacePrefix");
  assert.notEqual(canaryE0, "/_m/c", "Rotating canary must not use static /_m/c");
  assert.equal(disallowE0.length, 2, "Should disallow current epoch + 1 grace epoch");

  // Advance by 1 epoch (E1)
  const t1 = clock + epochMs;
  const canaryE1 = await getActiveCanaryPath(rotConfig, t1);
  assert.notEqual(canaryE1, canaryE0, "Canary path must rotate across epochs");
  assert.equal(await isRotatingTrapPath(canaryE1, rotConfig, t1), true, "Current epoch E1 must be accepted");
  assert.equal(await isRotatingTrapPath(canaryE0, rotConfig, t1), true, "Previous epoch E0 must be accepted within 1-epoch grace window");

  // Dynamic robots.txt must include both E1 and grace E0 prefixes
  const disallowE1 = await getActiveDisallowPaths(rotConfig, t1);
  const robotsTxt = generateRobotsTxtDisallow(disallowE1);
  const e0Prefix = canaryE0.split("/").slice(0, 3).join("/") + "/";
  const e1Prefix = canaryE1.split("/").slice(0, 3).join("/") + "/";
  assert.ok(robotsTxt.includes(`Disallow: ${e1Prefix}`), "robots.txt must disallow current epoch prefix");
  assert.ok(robotsTxt.includes(`Disallow: ${e0Prefix}`), "robots.txt must disallow grace epoch prefix");

  // Grace window hit in guard.evaluate() traps bot and emits current E1 child links
  clock = t1;
  const graceHit = await guard.evaluate(makeCtx({ ip: "198.51.100.11", pathname: canaryE0, now: t1 }));
  assert.equal(graceHit.action, "deflect");
  assert.equal(graceHit.level, 1);
  assert.ok(graceHit.response.body.includes(e1Prefix + "d/"), "Grace hit should pull bot into active E1 prefix");

  // Advance another epoch (E2): E0 is now expired (2 epochs old) and must be rejected
  const t2 = clock + epochMs;
  clock = t2;
  assert.equal(await isRotatingTrapPath(canaryE0, rotConfig, t2), false, "Expired epoch E0 must be rejected");
  assert.equal(await isRotatingTrapPath(canaryE1, rotConfig, t2), true, "E1 is now grace epoch and accepted");
  const expiredHit = await guard.evaluate(makeCtx({ ip: "198.51.100.12", pathname: canaryE0, now: t2 }));
  assert.equal(expiredHit.action, "allow", "Expired epoch route must not deflect");
  assert.equal(expiredHit.level, 0);
});

// 10. Polymorphic decoy divergence across epochs & actors, deterministic within (epoch, actor, token)
await test("10. Polymorphic decoy HTML diverges across epochs & actors while staying deterministic for same (epoch, actor, token)", async () => {
  const secret = "poly-secret-key-2026";
  const prefix = "/_m/ab12cd34ef";
  const token = "feedbeef1234";

  const aE1_run1 = await buildPolymorphicDecoyResponse({
    prefix,
    token,
    level: 2,
    siteSecret: secret,
    epoch: 100,
    actorFingerprint: "actor_alpha_fp",
  });
  const aE1_run2 = await buildPolymorphicDecoyResponse({
    prefix,
    token,
    level: 2,
    siteSecret: secret,
    epoch: 100,
    actorFingerprint: "actor_alpha_fp",
  });
  const aE2 = await buildPolymorphicDecoyResponse({
    prefix,
    token,
    level: 2,
    siteSecret: secret,
    epoch: 101,
    actorFingerprint: "actor_alpha_fp",
  });
  const bE1 = await buildPolymorphicDecoyResponse({
    prefix,
    token,
    level: 2,
    siteSecret: secret,
    epoch: 100,
    actorFingerprint: "actor_beta_fp",
  });

  // Same (epoch, actor, token) -> 100% deterministic
  assert.equal(aE1_run1.body, aE1_run2.body, "Same (epoch, actor, token) must produce identical HTML");

  // Different epoch -> different HTML & randomized CSS class prefix
  assert.notEqual(aE1_run1.body, aE2.body, "Different epochs must produce divergent polymorphic HTML");
  const clsA1 = aE1_run1.body.match(/class="(lg[a-f0-9]{6})-page"/);
  const clsA2 = aE2.body.match(/class="(lg[a-f0-9]{6})-page"/);
  const clsB1 = bE1.body.match(/class="(lg[a-f0-9]{6})-page"/);
  assert.ok(clsA1 && clsA2 && clsB1, "Polymorphic decoys must include HMAC-derived CSS class prefixes");
  assert.notEqual(clsA1[1], clsA2[1], "CSS class prefix must rotate across epochs");
  assert.notEqual(clsA1[1], clsB1[1], "CSS class prefix must diverge across distinct actors");
  assert.notEqual(aE1_run1.body, bE1.body, "Different actors must see structurally different decoy pages");
});

// 11. Stealth mode suppresses X-Labyrinth-Defense on L1-L4 while preserving store state and L4 reporting
await test("11. Stealth mode suppresses tell-tale defense headers on L1-L4 while preserving ThreatStore & L4 reporters", async () => {
  const reported = [];
  const guard = new LabyrinthGuard({
    salt: "test-salt-stealth",
    stealth: true,
    tarpitMinDelayMs: 5,
    tarpitMaxDelayMs: 5,
    reporters: [
      {
        name: "stealth-reporter",
        async report(ev) {
          reported.push(ev);
          return { reporter: "stealth-reporter", ok: true, status: 200 };
        },
      },
    ],
  });

  const ip = "203.0.113.211";
  const s1 = await guard.evaluate(makeCtx({ ip, pathname: "/_m/c" }));
  const s2 = await guard.evaluate(makeCtx({ ip, pathname: "/_m/d/tok1" }));
  const s3 = await guard.evaluate(makeCtx({ ip, pathname: "/_m/t/tok2" }));
  const s4 = await guard.evaluate(makeCtx({ ip, pathname: "/_m/t/tok3" }));

  for (const [idx, res] of [s1, s2, s3, s4].entries()) {
    assert.equal(res.level, idx + 1);
    assert.equal(res.response.headers["x-labyrinth-defense"], undefined, `L${idx + 1} must omit x-labyrinth-defense in stealth mode`);
    assert.equal(res.response.headers["x-labyrinth-tarpit"], undefined, `L${idx + 1} must omit x-labyrinth-tarpit in stealth mode`);
    assert.match(res.response.headers["x-robots-tag"], /noindex, nofollow/);
  }

  // L4 JSON body must not leak LABYRINTH_QUARANTINE or level number in stealth mode
  const l4Json = JSON.parse(s4.response.body);
  assert.equal(l4Json.code, undefined);
  assert.equal(l4Json.level, undefined);

  // Full internal ThreatStore visibility & L4 reporter still work
  const stored = await guard.store.get(s4.fingerprint);
  assert.ok(stored);
  assert.equal(stored.level, 4);
  assert.equal(stored.quarantined, true);
  assert.equal(reported.length, 1, "Level 4 reporter must still fire in stealth mode");
});

// 12. Slow-burn multi-day persistence accumulates into Level 4 quarantine without rate bursts
await test("12. Slow-burn multi-day persistence (1 probe/day across epochs) escalates to Level 4 quarantine", async () => {
  const dayMs = 24 * 60 * 60 * 1000;
  let clock = 1_700_000_000_000;

  const guard = new LabyrinthGuard({
    salt: "test-salt-slowburn",
    tarpitMinDelayMs: 5,
    tarpitMaxDelayMs: 5,
    slowBurn: {
      enabled: true,
      ttlMs: 30 * dayMs,
      driftThresholdHits: 4,
      epochWindowMs: dayMs,
    },
    now: () => clock,
  });

  const patientIp = "198.51.100.250";

  // Day 1: 1 quiet canary probe (score 15 -> L1)
  const d1 = await guard.evaluate(makeCtx({ ip: patientIp, pathname: "/_m/c", now: clock }));
  assert.equal(d1.level, 1);
  assert.equal(d1.record.distinctEpochs, 1);

  // Day 2: 1 quiet probe 24h later
  clock += dayMs;
  const d2 = await guard.evaluate(makeCtx({ ip: patientIp, pathname: "/_m/c", now: clock }));
  assert.equal(d2.record.distinctEpochs, 2);
  assert.ok(d2.record.reasons.includes("slow_burn_persistence"));

  // Day 5: 1 quiet probe 3 days later (well past 24h default TTL, preserved by 30d slow-burn TTL)
  clock += 3 * dayMs;
  const d3 = await guard.evaluate(makeCtx({ ip: patientIp, pathname: "/_m/c", now: clock }));
  assert.equal(d3.record.distinctEpochs, 3);
  assert.equal(d3.record.quarantined, false);

  // Day 9: 4th distinct day probe -> triggers Level 4 quarantine via slow_burn_persistence
  clock += 4 * dayMs;
  const d4 = await guard.evaluate(makeCtx({ ip: patientIp, pathname: "/_m/c", now: clock }));
  assert.equal(d4.level, 4, "4th distinct-day probe must escalate to Level 4 quarantine");
  assert.equal(d4.record.quarantined, true);
  assert.equal(d4.record.distinctEpochs, 4);
  assert.ok(d4.record.reasons.includes("slow_burn_persistence"));
  assert.equal(d4.response.status, 403);
});

console.log(`\nSummary: ${passed} passed, ${failed} failed.\n`);
if (failed > 0) process.exit(1);

import {
  DEFAULT_COMPLIANT_CRAWLERS,
  DEFAULT_EXPLOIT_PATHS,
  DEFAULT_SAFE_PATHS,
  isCompliantCrawler,
  isExploitProbe,
  isSafePath,
} from "./allowlist.js";
import {
  buildDeterministicDecoyResponse,
  buildLevel1Response,
  buildLevel4QuarantineResponse,
} from "./decoy.js";
import { computeFingerprint } from "./fingerprint.js";
import { normalizePrefix } from "./helpers.js";
import { TarpitSemaphore, boundedSleep } from "./semaphore.js";
import type {
  DefenseEvaluation,
  DefenseLevel,
  DefenseRequestContext,
  LabyrinthGuardConfig,
  Level4ReportEvent,
  ReportResult,
  ThreatRecord,
  ThreatReporter,
  ThreatStore,
} from "./types.js";
import { MemoryThreatStore } from "../storage/memory.js";

const MAX_TRAIL_LENGTH = 12;
const MAX_REASONS_LENGTH = 10;

export class LabyrinthGuard {
  public readonly prefix: string;
  public readonly store: ThreatStore;
  private readonly salt: string;
  private readonly safePaths: string[];
  private readonly exploitPaths: string[];
  private readonly compliantCrawlers: string[];
  private readonly isAuthenticated?: (ctx: DefenseRequestContext) => boolean | Promise<boolean>;
  private readonly tarpitMinDelayMs: number;
  private readonly tarpitMaxDelayMs: number;
  private readonly semaphore: TarpitSemaphore;
  private readonly quarantineStatus: 403 | 429;
  private readonly apiHammerWindowMs: number;
  private readonly apiHammerThreshold: number;
  private readonly maxEntries: number;
  private readonly thresholds: { l1: number; l2: number; l3: number; l4: number };
  private readonly reporters: ThreatReporter[];
  private readonly passRawIpToLevel4Reporters: boolean;
  private readonly onReporterError?: (reporterName: string, error: unknown) => void;

  /** Bounded sliding window for unauthenticated API hammering detection. */
  private readonly apiWindow = new Map<string, number[]>();

  constructor(config: LabyrinthGuardConfig) {
    if (!config.salt || config.salt.trim().length < 4) {
      throw new Error("LabyrinthGuard requires a non-empty salt (at least 4 characters).");
    }
    this.salt = config.salt;
    this.prefix = normalizePrefix(config.prefix ?? "/_m");
    this.maxEntries = Math.max(10, config.maxEntries ?? 4000);
    this.store =
      config.store ??
      new MemoryThreatStore({
        maxEntries: this.maxEntries,
        ttlMs: config.ttlMs ?? 24 * 60 * 60 * 1000,
      });

    const baseSafe = config.safePaths ? [...config.safePaths] : [...DEFAULT_SAFE_PATHS];
    if (config.extraSafePaths) {
      baseSafe.push(...config.extraSafePaths);
    }
    this.safePaths = baseSafe;

    this.exploitPaths = [...DEFAULT_EXPLOIT_PATHS, ...(config.extraExploitPaths ?? [])];
    this.compliantCrawlers = config.compliantCrawlers
      ? [...config.compliantCrawlers]
      : [...DEFAULT_COMPLIANT_CRAWLERS];
    this.isAuthenticated = config.isAuthenticated;

    this.tarpitMinDelayMs = Math.max(0, config.tarpitMinDelayMs ?? 1500);
    this.tarpitMaxDelayMs = Math.max(this.tarpitMinDelayMs, config.tarpitMaxDelayMs ?? 2500);
    this.semaphore = new TarpitSemaphore(config.maxConcurrentTarpits ?? 6);
    this.quarantineStatus = config.quarantineStatus ?? 403;
    this.apiHammerWindowMs = Math.max(1000, config.apiHammerWindowMs ?? 10_000);
    this.apiHammerThreshold = Math.max(2, config.apiHammerThreshold ?? 25);

    this.thresholds = {
      l1: config.thresholds?.l1 ?? 10,
      l2: config.thresholds?.l2 ?? 25,
      l3: config.thresholds?.l3 ?? 45,
      l4: config.thresholds?.l4 ?? 70,
    };

    this.reporters = config.reporters ?? [];
    this.passRawIpToLevel4Reporters = config.passRawIpToLevel4Reporters === true;
    this.onReporterError = config.onReporterError;
  }

  public isMazePath(pathname: string): boolean {
    return pathname === this.prefix || pathname.startsWith(this.prefix + "/");
  }

  public getTarpitMetrics(): { active: number; peak: number; max: number } {
    return {
      active: this.semaphore.getActive(),
      peak: this.semaphore.getPeak(),
      max: this.semaphore.getMax(),
    };
  }

  private scoreToLevel(score: number): DefenseLevel {
    if (score >= this.thresholds.l4) return 4;
    if (score >= this.thresholds.l3) return 3;
    if (score >= this.thresholds.l2) return 2;
    if (score >= this.thresholds.l1) return 1;
    return 0;
  }

  private recordApiHit(fingerprint: string, now: number): number {
    const cutoff = now - this.apiHammerWindowMs;
    const existing = this.apiWindow.get(fingerprint);
    const filtered = existing ? existing.filter((ts) => ts >= cutoff) : [];
    filtered.push(now);

    if (this.apiWindow.has(fingerprint)) {
      this.apiWindow.delete(fingerprint);
    }
    this.apiWindow.set(fingerprint, filtered);

    while (this.apiWindow.size > this.maxEntries) {
      const oldestKey = this.apiWindow.keys().next().value;
      if (oldestKey === undefined) break;
      this.apiWindow.delete(oldestKey);
    }

    return filtered.length;
  }

  private extractDecoyToken(pathname: string): string {
    const remainder = pathname.slice(this.prefix.length).replace(/^\/+/, "");
    const parts = remainder.split("/");
    if (parts.length >= 2 && (parts[0] === "d" || parts[0] === "t")) {
      return parts[1] || "root";
    }
    return remainder || "root";
  }

  private async triggerLevel4Reporters(
    record: ThreatRecord,
    rawIp: string
  ): Promise<ReportResult[]> {
    if (this.reporters.length === 0) return [];

    const event: Level4ReportEvent = {
      fingerprint: record.fingerprint,
      ...(this.passRawIpToLevel4Reporters ? { rawIp } : {}),
      level: 4,
      score: record.score,
      hitCount: record.hitCount,
      userAgent: record.userAgent,
      country: record.country,
      edgeRay: record.edgeRay,
      pathTrail: [...record.pathTrail],
      reasons: [...record.reasons],
      timestamp: new Date().toISOString(),
    };

    const settled = await Promise.all(
      this.reporters.map(async (reporter): Promise<ReportResult> => {
        try {
          return await reporter.report(event);
        } catch (error) {
          this.onReporterError?.(reporter.name, error);
          return {
            reporter: reporter.name,
            ok: false,
            detail: error instanceof Error ? error.message : String(error),
          };
        }
      })
    );

    return settled;
  }

  public async evaluate(ctx: DefenseRequestContext): Promise<DefenseEvaluation> {
    const pathname = ctx.pathname || "/";
    const inMaze = this.isMazePath(pathname);

    // 1. Verified-safe paths (health, auth, webhooks, robots.txt, sitemap, static assets)
    if (!inMaze && isSafePath(pathname, this.safePaths)) {
      return { action: "allow", level: 0, bypassedReason: "safe-path" };
    }

    // 2. Authenticated members/users are never scored or trapped
    if (this.isAuthenticated) {
      const authed = await this.isAuthenticated(ctx);
      if (authed) {
        return { action: "allow", level: 0, bypassedReason: "authenticated" };
      }
    }

    // 3. Compliant crawlers obeying robots.txt on normal paths pass through untouched
    if (!inMaze && isCompliantCrawler(ctx.userAgent, this.compliantCrawlers)) {
      return { action: "allow", level: 0, bypassedReason: "compliant-crawler" };
    }

    const fingerprint = await computeFingerprint(ctx.ip, this.salt);
    const existing = await this.store.get(fingerprint);
    const nowIso = new Date().toISOString();

    // 4. Already-quarantined actors get immediate lightweight Level 4 deflection
    if (existing?.quarantined) {
      const updated: ThreatRecord = {
        ...existing,
        hitCount: existing.hitCount + 1,
        lastSeenAt: nowIso,
        pathTrail: [...existing.pathTrail, pathname].slice(-MAX_TRAIL_LENGTH),
      };
      await this.store.upsert(updated);
      return {
        action: "deflect",
        level: 4,
        fingerprint,
        record: updated,
        response: buildLevel4QuarantineResponse(this.quarantineStatus),
      };
    }

    // 5. Behavioral scoring
    let deltaScore = 0;
    const newReasons: string[] = [];

    if (inMaze) {
      const sub = pathname.slice(this.prefix.length);
      if (sub === "" || sub === "/" || sub === "/c" || sub === "/canary") {
        deltaScore += 15;
        newReasons.push("canary-hit");
      } else if (sub.startsWith("/d/")) {
        deltaScore += 15;
        newReasons.push("decoy-traversal");
      } else if (sub.startsWith("/t/")) {
        deltaScore += 25;
        newReasons.push("tarpit-traversal");
      } else {
        deltaScore += 20;
        newReasons.push("maze-probe");
      }
    } else if (isExploitProbe(pathname, this.exploitPaths)) {
      deltaScore += 20;
      newReasons.push("exploit-probe");
    } else if (pathname.toLowerCase().startsWith("/api/")) {
      const count = this.recordApiHit(fingerprint, Date.now());
      if (count >= this.apiHammerThreshold) {
        deltaScore += 15;
        newReasons.push("api-hammer");
      }
    }

    if (deltaScore === 0) {
      return { action: "allow", level: 0, fingerprint };
    }

    const nextScore = (existing?.score ?? 0) + deltaScore;
    let nextLevel = this.scoreToLevel(nextScore);
    if (inMaze && nextLevel === 0) {
      nextLevel = 1;
    }

    const previouslyReported = Boolean(existing?.reportedAt);
    const quarantined = nextLevel === 4;

    const mergedReasons = Array.from(
      new Set([...(existing?.reasons ?? []), ...newReasons])
    ).slice(-MAX_REASONS_LENGTH);

    const record: ThreatRecord = {
      fingerprint,
      level: nextLevel,
      highestLevel: Math.max(existing?.highestLevel ?? 0, nextLevel) as DefenseLevel,
      score: nextScore,
      hitCount: (existing?.hitCount ?? 0) + 1,
      quarantined,
      userAgent: (ctx.userAgent || "unknown").slice(0, 256),
      country: ctx.country ?? existing?.country,
      edgeRay: ctx.edgeRay ?? existing?.edgeRay,
      pathTrail: [...(existing?.pathTrail ?? []), pathname].slice(-MAX_TRAIL_LENGTH),
      reasons: mergedReasons,
      firstSeenAt: existing?.firstSeenAt ?? nowIso,
      lastSeenAt: nowIso,
      reportedAt: existing?.reportedAt,
    };

    // Level 4: Fast quarantine + strictly gated opt-in reporters
    if (nextLevel === 4) {
      let reportResults: ReportResult[] | undefined;
      if (!previouslyReported && this.reporters.length > 0) {
        record.reportedAt = nowIso;
        await this.store.upsert(record);
        reportResults = await this.triggerLevel4Reporters(record, ctx.ip);
      } else {
        await this.store.upsert(record);
      }

      return {
        action: "deflect",
        level: 4,
        fingerprint,
        record,
        response: buildLevel4QuarantineResponse(this.quarantineStatus),
        reportResults,
      };
    }

    await this.store.upsert(record);

    // Level 1: Quiet startle + hidden link to Level 2
    if (nextLevel === 1) {
      return {
        action: "deflect",
        level: 1,
        fingerprint,
        record,
        response: buildLevel1Response(this.prefix, `${fingerprint}:${pathname}`),
      };
    }

    const token = this.extractDecoyToken(pathname);

    // Level 2: Deterministic zero-DB decoy loop
    if (nextLevel === 2) {
      return {
        action: "deflect",
        level: 2,
        fingerprint,
        record,
        response: buildDeterministicDecoyResponse(this.prefix, token, 2),
      };
    }

    // Level 3: Concurrency-capped slow tarpit (falls back immediately if saturated)
    const acquired = this.semaphore.tryAcquire();
    if (!acquired) {
      return {
        action: "deflect",
        level: 3,
        tarpitApplied: false,
        tarpitSaturated: true,
        fingerprint,
        record,
        response: buildDeterministicDecoyResponse(this.prefix, token, 3, true),
      };
    }

    try {
      const span = this.tarpitMaxDelayMs - this.tarpitMinDelayMs;
      const delayMs = this.tarpitMinDelayMs + (span > 0 ? Math.floor(Math.random() * (span + 1)) : 0);
      await boundedSleep(delayMs, ctx.signal);
    } finally {
      this.semaphore.release();
    }

    return {
      action: "deflect",
      level: 3,
      tarpitApplied: true,
      tarpitSaturated: false,
      fingerprint,
      record,
      response: buildDeterministicDecoyResponse(this.prefix, token, 3, false),
    };
  }
}

export function createLabyrinthGuard(config: LabyrinthGuardConfig): LabyrinthGuard {
  return new LabyrinthGuard(config);
}

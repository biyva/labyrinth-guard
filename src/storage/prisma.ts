import type {
  DefenseLevel,
  ThreatListOptions,
  ThreatRecord,
  ThreatStats,
  ThreatStore,
} from "../core/types.js";

/**
 * Structural Prisma delegate interface matching the additive ThreatActor model
 * in examples/prisma/schema.prisma. Zero runtime dependency on @prisma/client.
 */
export interface PrismaThreatActorRow {
  fingerprint: string;
  level: number;
  highestLevel: number;
  score: number;
  hitCount: number;
  quarantined: boolean;
  userAgent: string;
  country: string | null;
  edgeRay: string | null;
  pathTrailJson: string;
  reasonsJson: string;
  firstSeenAt: Date | string;
  lastSeenAt: Date | string;
  reportedAt: Date | string | null;
  distinctEpochs?: number;
  lastEpoch?: number | null;
}

export interface PrismaThreatActorDelegate {
  findUnique(args: { where: { fingerprint: string } }): Promise<PrismaThreatActorRow | null>;
  upsert(args: {
    where: { fingerprint: string };
    create: Omit<PrismaThreatActorRow, "firstSeenAt" | "lastSeenAt" | "reportedAt"> & {
      firstSeenAt: Date;
      lastSeenAt: Date;
      reportedAt: Date | null;
    };
    update: Partial<
      Omit<PrismaThreatActorRow, "fingerprint" | "firstSeenAt" | "lastSeenAt" | "reportedAt"> & {
        lastSeenAt: Date;
        reportedAt: Date | null;
      }
    >;
  }): Promise<PrismaThreatActorRow>;
  findMany(args?: {
    where?: Record<string, unknown>;
    orderBy?: Record<string, "asc" | "desc">;
    take?: number;
  }): Promise<PrismaThreatActorRow[]>;
  deleteMany(args?: { where?: Record<string, unknown> }): Promise<{ count: number }>;
  count(args?: { where?: Record<string, unknown> }): Promise<number>;
}

export interface PrismaThreatStoreOptions {
  /** Optional retention TTL in milliseconds (e.g. 30-90 days for slow-burn memory). When omitted, records do not auto-expire on read. */
  ttlMs?: number;
  /** Optional clock provider (ms since epoch) for deterministic time simulation. */
  now?: () => number;
}

function parseJsonArray(raw: string): string[] {
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.map(String) : [];
  } catch {
    return [];
  }
}

function toIso(value: Date | string): string {
  return value instanceof Date ? value.toISOString() : new Date(value).toISOString();
}

function rowToRecord(row: PrismaThreatActorRow): ThreatRecord {
  const clampLevel = (n: number): DefenseLevel =>
    (n <= 0 ? 0 : n >= 4 ? 4 : Math.floor(n)) as DefenseLevel;
  const record: ThreatRecord = {
    fingerprint: row.fingerprint,
    level: clampLevel(row.level),
    highestLevel: clampLevel(row.highestLevel),
    score: row.score,
    hitCount: row.hitCount,
    quarantined: Boolean(row.quarantined),
    userAgent: row.userAgent,
    country: row.country ?? undefined,
    edgeRay: row.edgeRay ?? undefined,
    pathTrail: parseJsonArray(row.pathTrailJson),
    reasons: parseJsonArray(row.reasonsJson),
    firstSeenAt: toIso(row.firstSeenAt),
    lastSeenAt: toIso(row.lastSeenAt),
    reportedAt: row.reportedAt ? toIso(row.reportedAt) : undefined,
  };
  if (typeof row.distinctEpochs === "number") {
    record.distinctEpochs = row.distinctEpochs;
  }
  if (typeof row.lastEpoch === "number") {
    record.lastEpoch = row.lastEpoch;
  }
  return record;
}

/**
 * Pluggable Prisma ThreatStore adapter (SQLite, Postgres, or MySQL).
 * Pass prisma.threatActor from your generated PrismaClient.
 */
export class PrismaThreatStore implements ThreatStore {
  private readonly delegate: PrismaThreatActorDelegate;
  private readonly ttlMs?: number;
  private readonly nowProvider: () => number;

  constructor(delegate: PrismaThreatActorDelegate, options: PrismaThreatStoreOptions = {}) {
    this.delegate = delegate;
    this.ttlMs =
      options.ttlMs !== undefined ? Math.max(1000, Math.floor(options.ttlMs)) : undefined;
    this.nowProvider = options.now ?? (() => Date.now());
  }

  private isExpired(lastSeenIso: string): boolean {
    if (this.ttlMs === undefined) return false;
    const age = this.nowProvider() - new Date(lastSeenIso).getTime();
    return age > this.ttlMs;
  }

  async get(fingerprint: string): Promise<ThreatRecord | null> {
    const row = await this.delegate.findUnique({ where: { fingerprint } });
    if (!row) return null;
    const record = rowToRecord(row);
    if (this.isExpired(record.lastSeenAt)) {
      await this.delegate.deleteMany({ where: { fingerprint } });
      return null;
    }
    return record;
  }

  async upsert(record: ThreatRecord): Promise<ThreatRecord> {
    const pathTrailJson = JSON.stringify(record.pathTrail);
    const reasonsJson = JSON.stringify(record.reasons);
    const firstSeenAt = new Date(record.firstSeenAt);
    const lastSeenAt = new Date(record.lastSeenAt);
    const reportedAt = record.reportedAt ? new Date(record.reportedAt) : null;

    const createPayload: Omit<PrismaThreatActorRow, "firstSeenAt" | "lastSeenAt" | "reportedAt"> & {
      firstSeenAt: Date;
      lastSeenAt: Date;
      reportedAt: Date | null;
    } = {
      fingerprint: record.fingerprint,
      level: record.level,
      highestLevel: record.highestLevel,
      score: record.score,
      hitCount: record.hitCount,
      quarantined: record.quarantined,
      userAgent: record.userAgent,
      country: record.country ?? null,
      edgeRay: record.edgeRay ?? null,
      pathTrailJson,
      reasonsJson,
      firstSeenAt,
      lastSeenAt,
      reportedAt,
    };

    const updatePayload: Partial<
      Omit<PrismaThreatActorRow, "fingerprint" | "firstSeenAt" | "lastSeenAt" | "reportedAt"> & {
        lastSeenAt: Date;
        reportedAt: Date | null;
      }
    > = {
      level: record.level,
      highestLevel: record.highestLevel,
      score: record.score,
      hitCount: record.hitCount,
      quarantined: record.quarantined,
      userAgent: record.userAgent,
      country: record.country ?? null,
      edgeRay: record.edgeRay ?? null,
      pathTrailJson,
      reasonsJson,
      lastSeenAt,
      reportedAt,
    };

    if (record.distinctEpochs !== undefined) {
      createPayload.distinctEpochs = record.distinctEpochs;
      updatePayload.distinctEpochs = record.distinctEpochs;
    }
    if (record.lastEpoch !== undefined) {
      createPayload.lastEpoch = record.lastEpoch;
      updatePayload.lastEpoch = record.lastEpoch;
    }

    const row = await this.delegate.upsert({
      where: { fingerprint: record.fingerprint },
      create: createPayload,
      update: updatePayload,
    });
    return rowToRecord(row);
  }

  async list(options: ThreatListOptions = {}): Promise<ThreatRecord[]> {
    const where: Record<string, unknown> = {};
    if (options.minLevel !== undefined) {
      where.level = { gte: options.minLevel };
    }
    if (options.quarantinedOnly) {
      where.quarantined = true;
    }
    const rows = await this.delegate.findMany({
      where,
      orderBy: { lastSeenAt: "desc" },
      take: options.limit,
    });
    return rows.map(rowToRecord).filter((r) => !this.isExpired(r.lastSeenAt));
  }

  async release(fingerprint: string): Promise<boolean> {
    const res = await this.delegate.deleteMany({ where: { fingerprint } });
    return res.count > 0;
  }

  async clear(options: { maxLevel?: DefenseLevel } = {}): Promise<number> {
    const where: Record<string, unknown> = {};
    if (options.maxLevel !== undefined) {
      where.level = { lte: options.maxLevel };
    }
    const res = await this.delegate.deleteMany({ where });
    return res.count;
  }

  /**
   * Deletes expired ThreatActor rows when ttlMs is configured (e.g. 30-90 day retention window).
   */
  async pruneExpired(): Promise<number> {
    if (this.ttlMs === undefined) return 0;
    const cutoff = new Date(this.nowProvider() - this.ttlMs);
    const res = await this.delegate.deleteMany({
      where: { lastSeenAt: { lt: cutoff } },
    });
    return res.count;
  }

  async stats(): Promise<ThreatStats> {
    const [total, l1, l2, l3, l4, quarantined] = await Promise.all([
      this.delegate.count(),
      this.delegate.count({ where: { level: 1 } }),
      this.delegate.count({ where: { level: 2 } }),
      this.delegate.count({ where: { level: 3 } }),
      this.delegate.count({ where: { level: 4 } }),
      this.delegate.count({ where: { quarantined: true } }),
    ]);
    return { total, l1, l2, l3, l4, quarantined };
  }

  async size(): Promise<number> {
    return this.delegate.count();
  }
}

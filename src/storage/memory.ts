import type {
  DefenseLevel,
  ThreatListOptions,
  ThreatRecord,
  ThreatStats,
  ThreatStore,
} from "../core/types.js";

export const DEFAULT_MEMORY_TTL_MS = 24 * 60 * 60 * 1000; // 24 hours
export const DEFAULT_SLOW_BURN_TTL_MS = 30 * 24 * 60 * 60 * 1000; // 30 days
export const MAX_SLOW_BURN_TTL_MS = 90 * 24 * 60 * 60 * 1000; // 90 days

export interface MemoryThreatStoreOptions {
  /** Maximum actors retained in memory before LRU eviction. Default: 4000 */
  maxEntries?: number;
  /** Time-to-live for each entry in milliseconds. Default: 24h (supports up to 90d for slow-burn memory). */
  ttlMs?: number;
  /** Optional clock provider (ms since epoch) for deterministic time simulation. */
  now?: () => number;
}

interface StoredEntry {
  record: ThreatRecord;
  expiresAt: number;
}

/**
 * Strictly bounded, zero-dependency in-memory LRU + TTL ThreatStore.
 * Guarantees constant upper memory bound even under bot-swarm traffic spikes,
 * and supports multi-week (30-90 day) TTL windows for slow-burn persistence tracking.
 */
export class MemoryThreatStore implements ThreatStore {
  private readonly maxEntries: number;
  private readonly ttlMs: number;
  private readonly nowProvider: () => number;
  private readonly map = new Map<string, StoredEntry>();

  constructor(options: MemoryThreatStoreOptions = {}) {
    this.maxEntries = Math.max(10, Math.floor(options.maxEntries ?? 4000));
    this.ttlMs = Math.max(1000, Math.floor(options.ttlMs ?? DEFAULT_MEMORY_TTL_MS));
    this.nowProvider = options.now ?? (() => Date.now());
  }

  private pruneExpired(now: number): void {
    for (const [key, entry] of this.map) {
      if (entry.expiresAt <= now) {
        this.map.delete(key);
      }
    }
  }

  async get(fingerprint: string): Promise<ThreatRecord | null> {
    const entry = this.map.get(fingerprint);
    if (!entry) return null;
    if (entry.expiresAt <= this.nowProvider()) {
      this.map.delete(fingerprint);
      return null;
    }
    this.map.delete(fingerprint);
    this.map.set(fingerprint, entry);
    return {
      ...entry.record,
      pathTrail: [...entry.record.pathTrail],
      reasons: [...entry.record.reasons],
    };
  }

  async upsert(record: ThreatRecord): Promise<ThreatRecord> {
    const now = this.nowProvider();
    const copy: ThreatRecord = {
      ...record,
      pathTrail: [...record.pathTrail],
      reasons: [...record.reasons],
    };

    if (this.map.has(record.fingerprint)) {
      this.map.delete(record.fingerprint);
    }
    this.map.set(record.fingerprint, {
      record: copy,
      expiresAt: now + this.ttlMs,
    });

    if (this.map.size > this.maxEntries) {
      this.pruneExpired(now);
      while (this.map.size > this.maxEntries) {
        const oldestKey = this.map.keys().next().value;
        if (oldestKey === undefined) break;
        this.map.delete(oldestKey);
      }
    }

    return {
      ...copy,
      pathTrail: [...copy.pathTrail],
      reasons: [...copy.reasons],
    };
  }

  async list(options: ThreatListOptions = {}): Promise<ThreatRecord[]> {
    const now = this.nowProvider();
    this.pruneExpired(now);

    let items = Array.from(this.map.values()).map((e) => ({
      ...e.record,
      pathTrail: [...e.record.pathTrail],
      reasons: [...e.record.reasons],
    }));

    if (options.minLevel !== undefined) {
      items = items.filter((r) => r.level >= options.minLevel!);
    }
    if (options.quarantinedOnly) {
      items = items.filter((r) => r.quarantined);
    }

    items.sort((a, b) => b.lastSeenAt.localeCompare(a.lastSeenAt));

    if (options.limit !== undefined && options.limit >= 0) {
      items = items.slice(0, options.limit);
    }
    return items;
  }

  async release(fingerprint: string): Promise<boolean> {
    return this.map.delete(fingerprint);
  }

  async clear(options: { maxLevel?: DefenseLevel } = {}): Promise<number> {
    if (options.maxLevel === undefined) {
      const count = this.map.size;
      this.map.clear();
      return count;
    }
    let removed = 0;
    for (const [key, entry] of this.map) {
      if (entry.record.level <= options.maxLevel) {
        this.map.delete(key);
        removed += 1;
      }
    }
    return removed;
  }

  async stats(): Promise<ThreatStats> {
    this.pruneExpired(this.nowProvider());
    const stats: ThreatStats = { total: 0, l1: 0, l2: 0, l3: 0, l4: 0, quarantined: 0 };
    for (const { record } of this.map.values()) {
      stats.total += 1;
      if (record.level === 1) stats.l1 += 1;
      else if (record.level === 2) stats.l2 += 1;
      else if (record.level === 3) stats.l3 += 1;
      else if (record.level === 4) stats.l4 += 1;
      if (record.quarantined) stats.quarantined += 1;
    }
    return stats;
  }

  async size(): Promise<number> {
    this.pruneExpired(this.nowProvider());
    return this.map.size;
  }
}

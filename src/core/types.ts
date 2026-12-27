export type DefenseLevel = 0 | 1 | 2 | 3 | 4;

export interface DefenseRequestContext {
  method: string;
  pathname: string;
  url?: string;
  ip: string;
  userAgent: string;
  headers: Record<string, string | undefined>;
  country?: string;
  edgeRay?: string;
  signal?: AbortSignal;
  /** Optional timestamp override (ms since epoch) for deterministic testing. */
  now?: number;
}

export interface ThreatRecord {
  fingerprint: string;
  level: DefenseLevel;
  highestLevel: DefenseLevel;
  score: number;
  hitCount: number;
  quarantined: boolean;
  userAgent: string;
  country?: string;
  edgeRay?: string;
  pathTrail: string[];
  reasons: string[];
  firstSeenAt: string;
  lastSeenAt: string;
  reportedAt?: string;
  /** Number of distinct behavioral/rotation epochs in which this actor triggered a probe. */
  distinctEpochs?: number;
  /** Most recent epoch index in which this actor triggered a probe. */
  lastEpoch?: number;
}

export interface ThreatStats {
  total: number;
  l1: number;
  l2: number;
  l3: number;
  l4: number;
  quarantined: number;
}

export interface ThreatListOptions {
  minLevel?: DefenseLevel;
  quarantinedOnly?: boolean;
  limit?: number;
}

export interface ThreatStore {
  get(fingerprint: string): Promise<ThreatRecord | null>;
  upsert(record: ThreatRecord): Promise<ThreatRecord>;
  list(options?: ThreatListOptions): Promise<ThreatRecord[]>;
  release(fingerprint: string): Promise<boolean>;
  clear(options?: { maxLevel?: DefenseLevel }): Promise<number>;
  stats(): Promise<ThreatStats>;
  size(): Promise<number>;
}

export interface Level4ReportEvent {
  fingerprint: string;
  /** Only populated transiently if passRawIpToLevel4Reporters is explicitly enabled. Never stored. */
  rawIp?: string;
  level: 4;
  score: number;
  hitCount: number;
  userAgent: string;
  country?: string;
  edgeRay?: string;
  pathTrail: string[];
  reasons: string[];
  timestamp: string;
}

export interface ReportResult {
  reporter: string;
  ok: boolean;
  status?: number;
  detail?: string;
}

export interface ThreatReporter {
  name: string;
  report(event: Level4ReportEvent): Promise<ReportResult>;
}

export interface DefenseResponse {
  status: number;
  headers: Record<string, string>;
  body: string;
}

export interface DefenseEvaluation {
  action: "allow" | "deflect";
  level: DefenseLevel;
  bypassedReason?: string;
  tarpitApplied?: boolean;
  tarpitSaturated?: boolean;
  fingerprint?: string;
  record?: ThreatRecord;
  response?: DefenseResponse;
  reportResults?: ReportResult[];
}

export interface RotationConfig {
  /** Enable rotating HMAC-SHA256 trap routes. Default: false (preserves v0.1.0 static prefix). */
  enabled?: boolean;
  /** Rotation epoch duration in milliseconds. Default: 6 * 60 * 60 * 1000 (6 hours). */
  epochDurationMs?: number;
  /** Number of previous epochs still accepted during rotation boundaries. Default: 1. */
  graceEpochs?: number;
  /** Leading namespace prefix for rotated routes (e.g. "/_m" -> "/_m/<hmac>/..."). Default: config.prefix or "/_m". */
  namespacePrefix?: string;
  /** Optional dedicated HMAC secret for route rotation. Defaults to config.salt. */
  secret?: string;
}

export interface RotatingTrapMatch {
  epoch: number;
  isGraceEpoch: boolean;
  epochPrefix: string;
  kind: "canary" | "decoy" | "tarpit" | "probe";
  token?: string;
}

export interface SlowBurnConfig {
  /** Enable slow-burn multi-week behavioral memory. Default: true when slowBurn object is supplied. */
  enabled?: boolean;
  /** Record retention TTL in milliseconds. Default: 30 days (configurable up to 90 days). */
  ttlMs?: number;
  /** Number of distinct epochs/days with probes required to trigger slow-burn Level 4 quarantine. Default: 4. */
  driftThresholdHits?: number;
  /** Epoch bucket duration (ms) used when rotation is disabled. Default: 6 hours (or rotation.epochDurationMs). */
  epochWindowMs?: number;
  /** Bonus threat score added each time an actor returns in a new epoch. Default: 10. */
  bonusScorePerEpoch?: number;
}

export interface DecoyBuildOptions {
  /** Omit tell-tale X-Labyrinth-* headers when true. Default: false. */
  stealth?: boolean;
  /** Optional HMAC-SHA256 hex seed enabling polymorphic HTML templates, classes, vocabulary, and link graphs. */
  polymorphicSeed?: string;
}

export interface PolymorphicDecoyOptions {
  prefix: string;
  token: string;
  level: 2 | 3;
  siteSecret: string;
  epoch: number | string;
  actorFingerprint: string;
  saturated?: boolean;
  stealth?: boolean;
}

export interface LabyrinthGuardConfig {
  /** Secret salt for SHA-256 IP fingerprinting (and default HMAC secret for Moving Target Defense). Always set a strong env secret in production. */
  salt: string;
  /** Prefix for invisible canary and decoy maze routes. Default: "/_m" */
  prefix?: string;
  /** Pluggable ThreatStore (defaults to bounded in-memory MemoryThreatStore). */
  store?: ThreatStore;
  /** Maximum entries for default memory store and sliding window map. Default: 4000 */
  maxEntries?: number;
  /** TTL for default memory store records in milliseconds. Default: 24h (or slowBurn.ttlMs when slowBurn is enabled). */
  ttlMs?: number;
  /** Replace default safe paths (defaults include /api/health, /api/auth/*, /api/webhooks/*, /robots.txt, /sitemap.xml, /_next/*). */
  safePaths?: string[];
  /** Additional safe paths appended to defaults. */
  extraSafePaths?: string[];
  /** Additional exploit path patterns to score. */
  extraExploitPaths?: string[];
  /** Custom allowlist callback for authenticated members/users (never scored or trapped). */
  isAuthenticated?: (ctx: DefenseRequestContext) => boolean | Promise<boolean>;
  /** Override compliant crawler user-agent tokens. */
  compliantCrawlers?: string[];
  /** Minimum delay (ms) for Level 3 tarpit. Default: 1500 */
  tarpitMinDelayMs?: number;
  /** Maximum delay (ms) for Level 3 tarpit. Default: 2500 */
  tarpitMaxDelayMs?: number;
  /** Strict concurrency ceiling for active Level 3 tarpits. Default: 6 */
  maxConcurrentTarpits?: number;
  /** HTTP status code for Level 4 quarantine. Default: 403 */
  quarantineStatus?: 403 | 429;
  /** Sliding window duration (ms) for unauthenticated API hammering detection. Default: 10000 */
  apiHammerWindowMs?: number;
  /** Request threshold in window for unauthenticated API hammering. Default: 25 */
  apiHammerThreshold?: number;
  /** Custom score thresholds for L1-L4. */
  thresholds?: {
    l1?: number;
    l2?: number;
    l3?: number;
    l4?: number;
  };
  /** Opt-in Level 4-only threat reporters (never invoked on L1-L3). */
  reporters?: ThreatReporter[];
  /** Explicitly opt in to passing transient raw IP to Level 4 reporters. Raw IP is NEVER persisted in ThreatStore. Default: false */
  passRawIpToLevel4Reporters?: boolean;
  /** Optional error hook for reporter failures (never blocks request handling). */
  onReporterError?: (reporterName: string, error: unknown) => void;
  /** Rotating HMAC-derived trap routes (v0.2.0 Moving Target Defense). */
  rotation?: RotationConfig;
  /** Enable polymorphic decoy HTML structure seeded by HMAC(secret, epoch + actor + token). Defaults to true when rotation.enabled is true, false otherwise. */
  polymorphic?: boolean;
  /** Suppress tell-tale X-Labyrinth-Defense / X-Labyrinth-Tarpit response headers and quarantine codes in production. Default: false. */
  stealth?: boolean;
  /** Slow-burn multi-week behavioral memory (default 30d TTL, configurable up to 90d). */
  slowBurn?: SlowBurnConfig;
  /** Optional clock provider (ms since epoch) for deterministic time simulation in tests. */
  now?: () => number;
}

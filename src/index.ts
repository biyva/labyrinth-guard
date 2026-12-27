export { LabyrinthGuard, createLabyrinthGuard } from "./core/engine.js";
export { computeFingerprint, createSeededRng, fnv1a32 } from "./core/fingerprint.js";
export {
  DEFAULT_COMPLIANT_CRAWLERS,
  DEFAULT_EXPLOIT_PATHS,
  DEFAULT_SAFE_PATHS,
  DEFAULT_STATIC_EXTENSIONS,
  isCompliantCrawler,
  isExploitProbe,
  isSafePath,
  isStaticAssetPath,
  matchesPathPattern,
} from "./core/allowlist.js";
export {
  appendRobotsTxtDisallow,
  createCanaryLinkProps,
  generateRobotsTxtDisallow,
  normalizePrefix,
  renderCanaryHtml,
  type CanaryLinkOptions,
  type CanaryLinkProps,
} from "./core/helpers.js";
export {
  buildDeterministicDecoyResponse,
  buildLevel1Response,
  buildLevel4QuarantineResponse,
} from "./core/decoy.js";
export { TarpitSemaphore, boundedSleep } from "./core/semaphore.js";
export type {
  DefenseEvaluation,
  DefenseLevel,
  DefenseRequestContext,
  DefenseResponse,
  LabyrinthGuardConfig,
  Level4ReportEvent,
  ReportResult,
  ThreatListOptions,
  ThreatRecord,
  ThreatReporter,
  ThreatStats,
  ThreatStore,
} from "./core/types.js";

export {
  MemoryThreatStore,
  PrismaThreatStore,
  type MemoryThreatStoreOptions,
  type PrismaThreatActorDelegate,
  type PrismaThreatActorRow,
} from "./storage/index.js";

export {
  createFetchDefenseHandler,
  createNextDefenseHandler,
  createNextDefenseMiddleware,
  createNodeDefenseMiddleware,
  extractIpFromHeaders,
  requestToDefenseContext,
  type FetchAdapterOptions,
  type NodeAdapterOptions,
} from "./adapters/index.js";

export {
  createAbuseIpdbReporter,
  createCloudflareListReporter,
  exportThreatReportCsv,
  exportThreatReportJson,
  type AbuseIpdbReporterOptions,
  type CloudflareListReporterOptions,
  type ThreatReportExportOptions,
} from "./reporting/index.js";

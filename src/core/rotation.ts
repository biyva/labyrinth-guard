import { normalizePrefix } from "./helpers.js";
import type { LabyrinthGuardConfig, RotatingTrapMatch, RotationConfig } from "./types.js";

export const DEFAULT_EPOCH_DURATION_MS = 6 * 60 * 60 * 1000; // 6 hours
export const DEFAULT_GRACE_EPOCHS = 1;

const textEncoder = new TextEncoder();

export interface RotationHelperConfig {
  salt: string;
  prefix?: string;
  rotation?: RotationConfig;
}

function bytesToHex(bytes: Uint8Array): string {
  let hex = "";
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, "0");
  }
  return hex;
}

/**
 * Computes an HMAC-SHA256 hex digest using the standard Web Crypto API
 * (works identically in Node 18+, Next.js Edge, Cloudflare Workers, Deno, and Bun).
 */
export async function computeHmacHex(secret: string, message: string): Promise<string> {
  const key = await globalThis.crypto.subtle.importKey(
    "raw",
    textEncoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await globalThis.crypto.subtle.sign("HMAC", key, textEncoder.encode(message));
  return bytesToHex(new Uint8Array(sig));
}

function resolveRotationSecret(config: RotationHelperConfig | LabyrinthGuardConfig): string {
  const secret = config.rotation?.secret ?? config.salt;
  if (!secret || secret.trim().length < 4) {
    throw new Error("Rotating trap routes require a non-empty salt or rotation.secret.");
  }
  return secret;
}

export function resolveEpochDurationMs(rotation?: RotationConfig): number {
  return Math.max(1000, Math.floor(rotation?.epochDurationMs ?? DEFAULT_EPOCH_DURATION_MS));
}

export function resolveGraceEpochs(rotation?: RotationConfig): number {
  return Math.max(0, Math.floor(rotation?.graceEpochs ?? DEFAULT_GRACE_EPOCHS));
}

export function resolveNamespacePrefix(config: RotationHelperConfig | LabyrinthGuardConfig): string {
  return normalizePrefix(config.rotation?.namespacePrefix ?? config.prefix ?? "/_m");
}

/**
 * Returns the integer epoch index for a given timestamp.
 */
export function getRotationEpoch(
  config: RotationHelperConfig | LabyrinthGuardConfig,
  now = Date.now()
): number {
  const duration = resolveEpochDurationMs(config.rotation);
  return Math.floor(now / duration);
}

/**
 * Derives the rotating route tag for a specific epoch using HMAC-SHA256(secret, epoch).
 */
export async function deriveEpochTag(secret: string, epochIndex: number): Promise<string> {
  const digest = await computeHmacHex(secret, `labyrinth:route-prefix::${epochIndex}`);
  return digest.slice(0, 10);
}

/**
 * Derives the rotating canary leaf segment for a specific epoch using HMAC-SHA256(secret, epoch).
 */
export async function deriveCanarySegment(secret: string, epochIndex: number): Promise<string> {
  const digest = await computeHmacHex(secret, `labyrinth:canary-seg::${epochIndex}`);
  return `c-${digest.slice(0, 6)}`;
}

/**
 * Returns the active route prefix for the given timestamp.
 * When rotation.enabled is false, returns the static normalized prefix (e.g. "/_m").
 * When rotation.enabled is true, returns "<namespacePrefix>/<hmacTag>" (e.g. "/_m/a1b2c3d4e5").
 */
export async function getActiveEpochPrefix(
  config: RotationHelperConfig | LabyrinthGuardConfig,
  now = Date.now()
): Promise<string> {
  const ns = resolveNamespacePrefix(config);
  if (!config.rotation?.enabled) {
    return ns;
  }
  const secret = resolveRotationSecret(config);
  const epoch = getRotationEpoch(config, now);
  const tag = await deriveEpochTag(secret, epoch);
  return `${ns}/${tag}`;
}

/**
 * Returns the active hidden canary URL path to embed in HTML pages.
 * When rotation.enabled is false, returns "<prefix>/c".
 * When rotation.enabled is true, returns "<namespacePrefix>/<hmacTag>/<canarySeg>".
 */
export async function getActiveCanaryPath(
  config: RotationHelperConfig | LabyrinthGuardConfig,
  now = Date.now()
): Promise<string> {
  const ns = resolveNamespacePrefix(config);
  if (!config.rotation?.enabled) {
    return `${ns}/c`;
  }
  const secret = resolveRotationSecret(config);
  const epoch = getRotationEpoch(config, now);
  const [tag, canarySeg] = await Promise.all([
    deriveEpochTag(secret, epoch),
    deriveCanarySegment(secret, epoch),
  ]);
  return `${ns}/${tag}/${canarySeg}`;
}

/**
 * Returns the list of robots.txt Disallow paths (current epoch + graceEpochs previous epochs)
 * so compliant search crawlers NEVER enter active or grace-window rotating traps.
 */
export async function getActiveDisallowPaths(
  config: RotationHelperConfig | LabyrinthGuardConfig,
  now = Date.now()
): Promise<string[]> {
  const ns = resolveNamespacePrefix(config);
  if (!config.rotation?.enabled) {
    return [`${ns}/`];
  }
  const secret = resolveRotationSecret(config);
  const currentEpoch = getRotationEpoch(config, now);
  const grace = resolveGraceEpochs(config.rotation);

  const epochs: number[] = [];
  for (let offset = 0; offset <= grace; offset++) {
    const ep = currentEpoch - offset;
    if (ep >= 0) epochs.push(ep);
  }

  const tags = await Promise.all(epochs.map((ep) => deriveEpochTag(secret, ep)));
  return tags.map((tag) => `${ns}/${tag}/`);
}

/**
 * Matches a request pathname against the current epoch and graceEpochs previous epochs.
 * Returns null for expired epochs or non-trap paths.
 */
export async function matchRotatingTrapPath(
  pathname: string,
  config: RotationHelperConfig | LabyrinthGuardConfig,
  now = Date.now()
): Promise<RotatingTrapMatch | null> {
  if (!config.rotation?.enabled) {
    return null;
  }

  const ns = resolveNamespacePrefix(config);
  if (!pathname.startsWith(ns + "/")) {
    return null;
  }

  const secret = resolveRotationSecret(config);
  const currentEpoch = getRotationEpoch(config, now);
  const grace = resolveGraceEpochs(config.rotation);

  for (let offset = 0; offset <= grace; offset++) {
    const epoch = currentEpoch - offset;
    if (epoch < 0) continue;

    const tag = await deriveEpochTag(secret, epoch);
    const epochPrefix = `${ns}/${tag}`;

    if (pathname === epochPrefix || pathname.startsWith(epochPrefix + "/")) {
      const sub = pathname.slice(epochPrefix.length);
      const canarySeg = await deriveCanarySegment(secret, epoch);

      if (
        sub === "" ||
        sub === "/" ||
        sub === `/${canarySeg}` ||
        sub === "/c" ||
        sub === "/canary"
      ) {
        return {
          epoch,
          isGraceEpoch: offset > 0,
          epochPrefix,
          kind: "canary",
        };
      }

      if (sub.startsWith("/d/")) {
        const token = sub.slice(3).split("/")[0] || "root";
        return {
          epoch,
          isGraceEpoch: offset > 0,
          epochPrefix,
          kind: "decoy",
          token,
        };
      }

      if (sub.startsWith("/t/")) {
        const token = sub.slice(3).split("/")[0] || "root";
        return {
          epoch,
          isGraceEpoch: offset > 0,
          epochPrefix,
          kind: "tarpit",
          token,
        };
      }

      return {
        epoch,
        isGraceEpoch: offset > 0,
        epochPrefix,
        kind: "probe",
        token: sub.replace(/^\/+/, "") || "root",
      };
    }
  }

  return null;
}

/**
 * Returns true if pathname belongs to the current rotation epoch or its configured grace window.
 * Expired epochs and unrelated paths return false.
 */
export async function isRotatingTrapPath(
  pathname: string,
  config: RotationHelperConfig | LabyrinthGuardConfig,
  now = Date.now()
): Promise<boolean> {
  const match = await matchRotatingTrapPath(pathname, config, now);
  return match !== null;
}

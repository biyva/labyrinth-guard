const textEncoder = new TextEncoder();

/**
 * Computes a salted SHA-256 hex fingerprint using the standard Web Crypto API
 * (works identically in Node 18+, Next.js Edge, Cloudflare Workers, Deno, and Bun).
 */
export async function computeFingerprint(ip: string, salt: string): Promise<string> {
  const normalizedIp = (ip || "unknown").trim().toLowerCase();
  const payload = textEncoder.encode(`${salt}::${normalizedIp}`);
  const digest = await globalThis.crypto.subtle.digest("SHA-256", payload);
  const bytes = new Uint8Array(digest);
  let hex = "";
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, "0");
  }
  return hex.slice(0, 32);
}

/**
 * Fast, deterministic non-cryptographic 32-bit FNV-1a hash for zero-DB decoy seeding.
 */
export function fnv1a32(input: string): number {
  let hash = 0x811c9dc5;
  for (let i = 0; i < input.length; i++) {
    hash ^= input.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193);
  }
  return hash >>> 0;
}

/**
 * Deterministic xorshift32 PRNG seeded from a 32-bit unsigned integer.
 */
export function createSeededRng(seed: number): () => number {
  let state = (seed >>> 0) || 0x9e3779b9;
  return () => {
    state ^= state << 13;
    state ^= state >>> 17;
    state ^= state << 5;
    return (state >>> 0) / 0x100000000;
  };
}

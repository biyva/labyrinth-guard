import type { LabyrinthGuard } from "../core/engine.js";
import type { DefenseRequestContext } from "../core/types.js";

export interface FetchAdapterOptions {
  /** Custom IP extractor (defaults to cf-connecting-ip, x-real-ip, x-forwarded-for). */
  getIp?: (request: Request) => string;
}

export function extractIpFromHeaders(headers: Headers): string {
  const cfIp = headers.get("cf-connecting-ip");
  if (cfIp) return cfIp.trim();
  const realIp = headers.get("x-real-ip");
  if (realIp) return realIp.trim();
  const forwarded = headers.get("x-forwarded-for");
  if (forwarded) return forwarded.split(",")[0].trim();
  return "0.0.0.0";
}

export function requestToDefenseContext(
  request: Request,
  options: FetchAdapterOptions = {}
): DefenseRequestContext {
  const url = new URL(request.url);
  const headerObj: Record<string, string | undefined> = {};
  request.headers.forEach((value, key) => {
    headerObj[key.toLowerCase()] = value;
  });

  return {
    method: request.method,
    pathname: url.pathname,
    url: request.url,
    ip: options.getIp ? options.getIp(request) : extractIpFromHeaders(request.headers),
    userAgent: request.headers.get("user-agent") ?? "",
    headers: headerObj,
    country: request.headers.get("cf-ipcountry") ?? request.headers.get("x-vercel-ip-country") ?? undefined,
    edgeRay: request.headers.get("cf-ray") ?? request.headers.get("fly-request-id") ?? undefined,
    signal: request.signal,
  };
}

/**
 * Standard Web Fetch / Cloudflare Workers / Edge adapter.
 * Returns a Response when deflected, or null when the request should pass through to your app.
 */
export function createFetchDefenseHandler(
  engine: LabyrinthGuard,
  options: FetchAdapterOptions = {}
): (request: Request) => Promise<Response | null> {
  return async (request: Request): Promise<Response | null> => {
    const ctx = requestToDefenseContext(request, options);
    const result = await engine.evaluate(ctx);
    if (result.action === "allow" || !result.response) {
      return null;
    }
    return new Response(result.response.body, {
      status: result.response.status,
      headers: result.response.headers,
    });
  };
}

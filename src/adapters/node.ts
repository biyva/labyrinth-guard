import type { IncomingMessage, ServerResponse } from "node:http";
import type { LabyrinthGuard } from "../core/engine.js";
import type { DefenseRequestContext } from "../core/types.js";

export interface NodeAdapterOptions {
  /** Custom IP extractor for Node HTTP / Express requests. */
  getIp?: (req: IncomingMessage) => string;
}

function getHeader(req: IncomingMessage, name: string): string | undefined {
  const raw = req.headers[name.toLowerCase()];
  if (Array.isArray(raw)) return raw[0];
  return raw;
}

function extractNodeIp(req: IncomingMessage): string {
  const cfIp = getHeader(req, "cf-connecting-ip");
  if (cfIp) return cfIp.trim();
  const realIp = getHeader(req, "x-real-ip");
  if (realIp) return realIp.trim();
  const forwarded = getHeader(req, "x-forwarded-for");
  if (forwarded) return forwarded.split(",")[0].trim();
  return req.socket?.remoteAddress ?? "0.0.0.0";
}

/**
 * Node.js HTTP & Express-compatible middleware.
 * Calls next() when allowed; writes the defensive response directly when deflected.
 */
export function createNodeDefenseMiddleware(
  engine: LabyrinthGuard,
  options: NodeAdapterOptions = {}
): (req: IncomingMessage, res: ServerResponse, next?: (err?: unknown) => void) => Promise<boolean> {
  return async (
    req: IncomingMessage,
    res: ServerResponse,
    next?: (err?: unknown) => void
  ): Promise<boolean> => {
    try {
      const host = getHeader(req, "host") ?? "localhost";
      const parsed = new URL(req.url ?? "/", `http://${host}`);
      const headers: Record<string, string | undefined> = {};
      for (const [k, v] of Object.entries(req.headers)) {
        headers[k.toLowerCase()] = Array.isArray(v) ? v.join(", ") : v;
      }

      const controller = new AbortController();
      req.once("close", () => controller.abort());

      const ctx: DefenseRequestContext = {
        method: req.method ?? "GET",
        pathname: parsed.pathname,
        url: parsed.toString(),
        ip: options.getIp ? options.getIp(req) : extractNodeIp(req),
        userAgent: getHeader(req, "user-agent") ?? "",
        headers,
        country: getHeader(req, "cf-ipcountry") ?? getHeader(req, "x-vercel-ip-country"),
        edgeRay: getHeader(req, "cf-ray") ?? getHeader(req, "fly-request-id"),
        signal: controller.signal,
      };

      const evaluation = await engine.evaluate(ctx);
      if (evaluation.action === "allow" || !evaluation.response) {
        if (next) next();
        return false;
      }

      res.statusCode = evaluation.response.status;
      for (const [key, value] of Object.entries(evaluation.response.headers)) {
        res.setHeader(key, value);
      }
      if (req.method === "HEAD") {
        res.end();
      } else {
        res.end(evaluation.response.body);
      }
      return true;
    } catch (error) {
      if (next) next(error);
      else throw error;
      return false;
    }
  };
}

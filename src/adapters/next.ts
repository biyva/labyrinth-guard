import type { LabyrinthGuard } from "../core/engine.js";
import { createFetchDefenseHandler, type FetchAdapterOptions } from "./fetch.js";

/**
 * Next.js App Router catch-all route handler for app/_m/[[...slug]]/route.ts.
 * Handles GET, HEAD, and POST inside the decoy maze with zero external dependencies.
 */
export function createNextDefenseHandler(
  engine: LabyrinthGuard,
  options: FetchAdapterOptions = {}
): {
  GET: (request: Request) => Promise<Response>;
  HEAD: (request: Request) => Promise<Response>;
  POST: (request: Request) => Promise<Response>;
} {
  const fetchHandler = createFetchDefenseHandler(engine, options);

  const handle = async (request: Request): Promise<Response> => {
    const res = await fetchHandler(request);
    if (res) {
      if (request.method === "HEAD") {
        return new Response(null, { status: res.status, headers: res.headers });
      }
      return res;
    }
    return new Response("Not Found", {
      status: 404,
      headers: { "x-robots-tag": "noindex, nofollow" },
    });
  };

  return {
    GET: handle,
    HEAD: handle,
    POST: handle,
  };
}

/**
 * Next.js middleware.ts helper.
 * Returns a Response when deflected, or null when you should return NextResponse.next().
 */
export function createNextDefenseMiddleware(
  engine: LabyrinthGuard,
  options: FetchAdapterOptions = {}
): (request: Request) => Promise<Response | null> {
  return createFetchDefenseHandler(engine, options);
}

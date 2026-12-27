import type { Level4ReportEvent, ReportResult, ThreatReporter } from "../core/types.js";

export interface AbuseIpdbReporterOptions {
  /** AbuseIPDB v2 API key. */
  apiKey: string;
  /** AbuseIPDB category IDs. Default: [19, 21] (Bad Web Bot, Web App Attack). */
  categories?: number[];
  /** Optional prefix for the report comment. */
  commentPrefix?: string;
  /** Optional custom fetch implementation (defaults to globalThis.fetch). */
  fetchImpl?: typeof fetch;
}

/**
 * Opt-in Level 4-only AbuseIPDB reporter.
 * Uses transient raw IP from the Level 4 event (requires passRawIpToLevel4Reporters: true);
 * raw IPs are never stored in ThreatStore.
 */
export function createAbuseIpdbReporter(options: AbuseIpdbReporterOptions): ThreatReporter {
  const categories = options.categories && options.categories.length > 0 ? options.categories : [19, 21];
  const prefix = options.commentPrefix ?? "labyrinth-guard Level 4 confirmed hostile automation";
  const fetchFn = options.fetchImpl ?? globalThis.fetch;

  return {
    name: "abuseipdb",
    async report(event: Level4ReportEvent): Promise<ReportResult> {
      if (event.level !== 4) {
        return { reporter: "abuseipdb", ok: false, detail: "Skipped: strictly Level 4 only" };
      }
      if (!event.rawIp || event.rawIp === "0.0.0.0") {
        return {
          reporter: "abuseipdb",
          ok: false,
          detail: "Skipped: rawIp unavailable (enable passRawIpToLevel4Reporters to report IPs)",
        };
      }

      const comment = `${prefix} | fp=${event.fingerprint.slice(0, 12)} | score=${event.score} | hits=${event.hitCount} | reasons=${event.reasons.join(",")}`.slice(
        0,
        1000
      );

      const body = new URLSearchParams({
        ip: event.rawIp,
        categories: categories.join(","),
        comment,
      });

      const response = await fetchFn("https://api.abuseipdb.com/api/v2/report", {
        method: "POST",
        headers: {
          Key: options.apiKey,
          Accept: "application/json",
          "Content-Type": "application/x-www-form-urlencoded",
        },
        body: body.toString(),
      });

      return {
        reporter: "abuseipdb",
        ok: response.ok,
        status: response.status,
        detail: response.ok ? "Reported to AbuseIPDB" : `HTTP ${response.status}`,
      };
    },
  };
}

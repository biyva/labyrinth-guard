import type { Level4ReportEvent, ReportResult, ThreatReporter } from "../core/types.js";

export interface CloudflareListReporterOptions {
  /** Cloudflare Account ID. */
  accountId: string;
  /** Cloudflare Custom IP List ID. */
  listId: string;
  /** Cloudflare API Token with Account Filter Lists:Edit permission. */
  apiToken: string;
  /** Optional comment prefix attached to each pushed IP item. */
  commentPrefix?: string;
  /** Optional custom fetch implementation (defaults to globalThis.fetch). */
  fetchImpl?: typeof fetch;
}

/**
 * Opt-in Level 4-only Cloudflare Custom IP List reporter.
 * Pushes confirmed Level 4 repeat offenders into a Cloudflare IP List for edge blocking.
 */
export function createCloudflareListReporter(
  options: CloudflareListReporterOptions
): ThreatReporter {
  const prefix = options.commentPrefix ?? "labyrinth-guard L4";
  const fetchFn = options.fetchImpl ?? globalThis.fetch;

  return {
    name: "cloudflare-ip-list",
    async report(event: Level4ReportEvent): Promise<ReportResult> {
      if (event.level !== 4) {
        return {
          reporter: "cloudflare-ip-list",
          ok: false,
          detail: "Skipped: strictly Level 4 only",
        };
      }
      if (!event.rawIp || event.rawIp === "0.0.0.0") {
        return {
          reporter: "cloudflare-ip-list",
          ok: false,
          detail: "Skipped: rawIp unavailable (enable passRawIpToLevel4Reporters to push IPs)",
        };
      }

      const url = `https://api.cloudflare.com/client/v4/accounts/${encodeURIComponent(
        options.accountId
      )}/rules/lists/${encodeURIComponent(options.listId)}/items`;

      const comment = `${prefix} fp=${event.fingerprint.slice(0, 12)} reasons=${event.reasons.join(",")}`.slice(
        0,
        500
      );

      const response = await fetchFn(url, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${options.apiToken}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify([{ ip: event.rawIp, comment }]),
      });

      return {
        reporter: "cloudflare-ip-list",
        ok: response.ok,
        status: response.status,
        detail: response.ok ? "Pushed to Cloudflare IP List" : `HTTP ${response.status}`,
      };
    },
  };
}

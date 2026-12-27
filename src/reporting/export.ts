import type { ThreatRecord } from "../core/types.js";

export interface ThreatReportExportOptions {
  /** Only export records at or above this level. Default: 4 (strictly confirmed L4 offenders). */
  minLevel?: 1 | 2 | 3 | 4;
  /** Optional label identifying the origin service. */
  service?: string;
}

function csvEscape(value: string | number | boolean | undefined): string {
  const str = value === undefined ? "" : String(value);
  if (/[",\n\r]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

/**
 * Exports privacy-preserving threat records (salted SHA-256 fingerprints, never raw IPs)
 * as a structured JSON report for manual review or ASN abuse-desk escalation.
 */
export function exportThreatReportJson(
  records: ThreatRecord[],
  options: ThreatReportExportOptions = {}
): string {
  const minLevel = options.minLevel ?? 4;
  const filtered = records.filter((r) => r.level >= minLevel);

  return JSON.stringify(
    {
      schema: "labyrinth-guard.threat-report.v1",
      generatedAt: new Date().toISOString(),
      service: options.service ?? "unspecified",
      minLevel,
      count: filtered.length,
      actors: filtered.map((r) => ({
        fingerprint: r.fingerprint,
        level: r.level,
        highestLevel: r.highestLevel,
        score: r.score,
        hitCount: r.hitCount,
        quarantined: r.quarantined,
        country: r.country ?? null,
        edgeRay: r.edgeRay ?? null,
        userAgent: r.userAgent,
        reasons: r.reasons,
        pathTrail: r.pathTrail,
        firstSeenAt: r.firstSeenAt,
        lastSeenAt: r.lastSeenAt,
        reportedAt: r.reportedAt ?? null,
      })),
    },
    null,
    2
  );
}

/**
 * Exports privacy-preserving threat records as RFC 4180 CSV.
 */
export function exportThreatReportCsv(
  records: ThreatRecord[],
  options: ThreatReportExportOptions = {}
): string {
  const minLevel = options.minLevel ?? 4;
  const filtered = records.filter((r) => r.level >= minLevel);

  const header = [
    "fingerprint",
    "level",
    "highestLevel",
    "score",
    "hitCount",
    "quarantined",
    "country",
    "edgeRay",
    "userAgent",
    "reasons",
    "pathTrail",
    "firstSeenAt",
    "lastSeenAt",
    "reportedAt",
  ];

  const lines = [header.join(",")];
  for (const r of filtered) {
    lines.push(
      [
        csvEscape(r.fingerprint),
        csvEscape(r.level),
        csvEscape(r.highestLevel),
        csvEscape(r.score),
        csvEscape(r.hitCount),
        csvEscape(r.quarantined),
        csvEscape(r.country),
        csvEscape(r.edgeRay),
        csvEscape(r.userAgent),
        csvEscape(r.reasons.join(";")),
        csvEscape(r.pathTrail.join(" -> ")),
        csvEscape(r.firstSeenAt),
        csvEscape(r.lastSeenAt),
        csvEscape(r.reportedAt),
      ].join(",")
    );
  }

  return lines.join("\n") + "\n";
}

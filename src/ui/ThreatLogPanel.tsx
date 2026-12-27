import React from "react";
import type { ThreatRecord, ThreatStats } from "../core/types.js";

export interface ThreatLogPanelProps {
  records: ThreatRecord[];
  stats: ThreatStats;
  onRelease?: (fingerprint: string) => void | Promise<void>;
  onClear?: () => void | Promise<void>;
  title?: string;
}

const LEVEL_BADGE_COLORS: Record<number, { bg: string; fg: string; label: string }> = {
  1: { bg: "#fef3c7", fg: "#92400e", label: "L1 Startle" },
  2: { bg: "#ffedd5", fg: "#9a3412", label: "L2 Decoy" },
  3: { bg: "#fee2e2", fg: "#991b1b", label: "L3 Tarpit" },
  4: { bg: "#7f1d1d", fg: "#ffffff", label: "L4 Quarantine" },
};

/**
 * Lightweight, dependency-free React Threat Log dashboard component.
 * Displays L1-L4 counters, salted SHA-256 actor cards (never raw IPs),
 * and one-click Release / Clear controls.
 */
export function ThreatLogPanel({
  records,
  stats,
  onRelease,
  onClear,
  title = "Labyrinth Guard · Threat Log",
}: ThreatLogPanelProps): React.ReactElement {
  return (
    <section
      style={{
        fontFamily: "system-ui, -apple-system, sans-serif",
        border: "1px solid #e5e7eb",
        borderRadius: 12,
        padding: 20,
        background: "#ffffff",
        color: "#111827",
      }}
    >
      <header
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          gap: 12,
          marginBottom: 16,
          flexWrap: "wrap",
        }}
      >
        <div>
          <h2 style={{ margin: 0, fontSize: 18, fontWeight: 600 }}>{title}</h2>
          <p style={{ margin: "4px 0 0", fontSize: 13, color: "#6b7280" }}>
            Privacy-first salted SHA-256 actor fingerprints · {stats.total} active record
            {stats.total === 1 ? "" : "s"}
          </p>
        </div>
        {onClear ? (
          <button
            type="button"
            onClick={() => void onClear()}
            style={{
              padding: "8px 12px",
              borderRadius: 8,
              border: "1px solid #d1d5db",
              background: "#f9fafb",
              color: "#111827",
              fontSize: 13,
              fontWeight: 500,
              cursor: "pointer",
            }}
          >
            Clear logs
          </button>
        ) : null}
      </header>

      <div
        style={{
          display: "grid",
          gridTemplateColumns: "repeat(auto-fit, minmax(110px, 1fr))",
          gap: 10,
          marginBottom: 18,
        }}
      >
        {[
          { label: "L1 Startle", value: stats.l1 },
          { label: "L2 Decoy", value: stats.l2 },
          { label: "L3 Tarpit", value: stats.l3 },
          { label: "L4 Quarantine", value: stats.l4 },
        ].map((card) => (
          <div
            key={card.label}
            style={{
              border: "1px solid #e5e7eb",
              borderRadius: 8,
              padding: "10px 12px",
              background: "#f9fafb",
            }}
          >
            <div style={{ fontSize: 12, color: "#6b7280" }}>{card.label}</div>
            <div style={{ fontSize: 22, fontWeight: 700, marginTop: 2 }}>{card.value}</div>
          </div>
        ))}
      </div>

      {records.length === 0 ? (
        <div
          style={{
            padding: 24,
            textAlign: "center",
            color: "#6b7280",
            fontSize: 14,
            border: "1px dashed #d1d5db",
            borderRadius: 8,
          }}
        >
          No threat actors recorded.
        </div>
      ) : (
        <div style={{ overflowX: "auto" }}>
          <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 13 }}>
            <thead>
              <tr style={{ textAlign: "left", borderBottom: "1px solid #e5e7eb", color: "#6b7280" }}>
                <th style={{ padding: "8px 6px" }}>Fingerprint</th>
                <th style={{ padding: "8px 6px" }}>Level</th>
                <th style={{ padding: "8px 6px" }}>Hits / Score</th>
                <th style={{ padding: "8px 6px" }}>Reasons</th>
                <th style={{ padding: "8px 6px" }}>Last Seen</th>
                {onRelease ? <th style={{ padding: "8px 6px" }}>Action</th> : null}
              </tr>
            </thead>
            <tbody>
              {records.map((rec) => {
                const badge = LEVEL_BADGE_COLORS[rec.level] ?? {
                  bg: "#f3f4f6",
                  fg: "#374151",
                  label: `L${rec.level}`,
                };
                return (
                  <tr key={rec.fingerprint} style={{ borderBottom: "1px solid #f3f4f6" }}>
                    <td style={{ padding: "10px 6px", fontFamily: "monospace" }}>
                      {rec.fingerprint.slice(0, 12)}…
                      {rec.country ? ` (${rec.country})` : ""}
                    </td>
                    <td style={{ padding: "10px 6px" }}>
                      <span
                        style={{
                          display: "inline-block",
                          padding: "2px 8px",
                          borderRadius: 999,
                          fontSize: 12,
                          fontWeight: 600,
                          background: badge.bg,
                          color: badge.fg,
                        }}
                      >
                        {badge.label}
                      </span>
                    </td>
                    <td style={{ padding: "10px 6px" }}>
                      {rec.hitCount} / {rec.score}
                    </td>
                    <td style={{ padding: "10px 6px", color: "#4b5563" }}>
                      {rec.reasons.join(", ") || "—"}
                    </td>
                    <td style={{ padding: "10px 6px", color: "#6b7280" }}>
                      {rec.lastSeenAt}
                    </td>
                    {onRelease ? (
                      <td style={{ padding: "10px 6px" }}>
                        <button
                          type="button"
                          onClick={() => void onRelease(rec.fingerprint)}
                          style={{
                            padding: "4px 10px",
                            borderRadius: 6,
                            border: "1px solid #d1d5db",
                            background: "#ffffff",
                            fontSize: 12,
                            cursor: "pointer",
                          }}
                        >
                          Release
                        </button>
                      </td>
                    ) : null}
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

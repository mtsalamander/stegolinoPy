/**
 * The findings table: a free-text filter over every cell, header-click
 * sorting, and row selection — each row keeps its original index so the
 * detail drawer can fetch it by REST index. Rows are windowed through
 * useVirtualRows; the summary cell truncates with a title tooltip, the full
 * text staying one click away in the drawer. The empty state distinguishes
 * "no scan yet", "the scan produced nothing", and "the filter matched
 * nothing", the same three strings the GUI uses.
 */
import { useMemo, useRef } from "react";
import { useI18n } from "../i18n";
import type { FindingSummary } from "../api";
import { useVirtualRows } from "../state/useVirtualRows";

export type SortKey = "module" | "target" | "severity" | "summary" | "osi";

export interface SortState {
  key: SortKey;
  desc: boolean;
}

export const SEV_TEXT: Record<string, string> = {
  info: "text-sev-info",
  low: "text-sev-low",
  medium: "text-sev-medium",
  high: "text-sev-high",
};

const SEVERITY_RANK: Record<string, number> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
};

export function targetLabel(finding: FindingSummary): string {
  return finding.target.port === null
    ? finding.target.host
    : `${finding.target.host}:${finding.target.port}`;
}

interface Row {
  finding: FindingSummary;
  index: number;
}

interface FindingsTableProps {
  findings: FindingSummary[];
  hasJob: boolean;
  filterText: string;
  onFilterText: (text: string) => void;
  severity: string | null;
  sort: SortState;
  onSort: (key: SortKey) => void;
  selectedIndex: number | null;
  onSelect: (index: number) => void;
}

export function FindingsTable({
  findings,
  hasJob,
  filterText,
  onFilterText,
  severity,
  sort,
  onSort,
  selectedIndex,
  onSelect,
}: FindingsTableProps) {
  const { t } = useI18n();

  const filtering = filterText.trim() !== "" || severity !== null;

  const rows = useMemo<Row[]>(() => {
    const needle = filterText.trim().toLowerCase();
    const matched = findings
      .map((finding, index) => ({ finding, index }))
      .filter(({ finding }) => {
        if (severity !== null && finding.severity !== severity) {
          return false;
        }
        if (needle === "") {
          return true;
        }
        const haystack = [
          finding.module,
          targetLabel(finding),
          finding.severity,
          finding.summary,
          finding.osi_layer === null ? "" : String(finding.osi_layer),
        ]
          .join(" ")
          .toLowerCase();
        return haystack.includes(needle);
      });
    const dir = sort.desc ? -1 : 1;
    return matched.sort((a, b) => {
      switch (sort.key) {
        case "module":
          return dir * a.finding.module.localeCompare(b.finding.module);
        case "summary":
          return dir * a.finding.summary.localeCompare(b.finding.summary);
        case "target":
          return (
            dir * targetLabel(a.finding).localeCompare(targetLabel(b.finding))
          );
        case "severity":
          return (
            dir *
            ((SEVERITY_RANK[a.finding.severity] ?? 99) -
              (SEVERITY_RANK[b.finding.severity] ?? 99))
          );
        case "osi": {
          const av = a.finding.osi_layer;
          const bv = b.finding.osi_layer;
          if (av === null || bv === null) {
            // Rows without an OSI layer always sort last.
            return av === null ? 1 : -1;
          }
          return dir * (av - bv);
        }
      }
    });
  }, [findings, filterText, severity, sort]);

  const scrollRef = useRef<HTMLDivElement>(null);
  const virtual = useVirtualRows(
    scrollRef,
    rows.length,
    `${filterText}|${severity ?? ""}|${sort.key}|${sort.desc}`,
  );

  let empty: string | null = null;
  if (rows.length === 0) {
    if (!hasJob) {
      empty = t("no_findings_yet");
    } else if (filtering) {
      empty = t("filter_no_matches");
    } else {
      empty = t("empty_table_placeholder");
    }
  }

  const headers: Array<{ key: SortKey; label: string }> = [
    { key: "module", label: t("module") },
    { key: "target", label: t("target") },
    { key: "severity", label: t("severity") },
    { key: "summary", label: t("summary") },
    { key: "osi", label: t("osi_layer_col") },
  ];

  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center gap-2">
        <label className="text-sm text-muted" htmlFor="findings-filter">
          {t("filter_label")}
        </label>
        <input
          id="findings-filter"
          className="w-full max-w-xs rounded-md border border-edge bg-canvas px-2 py-1 text-sm text-ink placeholder:text-muted focus:border-accent focus:outline-none"
          placeholder={t("filter_placeholder")}
          value={filterText}
          onChange={(event) => onFilterText(event.target.value)}
        />
        {filtering && hasJob && (
          <span className="text-xs text-muted">
            {t("findings_shown_of_total", {
              shown: rows.length,
              total: findings.length,
            })}
          </span>
        )}
      </div>
      <div
        ref={scrollRef}
        onScroll={virtual.onScroll}
        className="max-h-[60vh] overflow-auto rounded-lg border border-edge"
      >
        <table className="w-full border-collapse text-sm">
          <thead>
            <tr className="text-left text-xs text-muted">
              {headers.map((header) => (
                <th
                  key={header.key}
                  className="sticky top-0 z-10 bg-card px-3 py-2 font-medium shadow-[0_1px_0_0_var(--color-edge)]"
                >
                  <button
                    type="button"
                    className="hover:text-ink"
                    onClick={() => onSort(header.key)}
                  >
                    {header.label}
                    {sort.key === header.key ? (sort.desc ? " ↓" : " ↑") : ""}
                  </button>
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {virtual.topPad > 0 && (
              <tr aria-hidden="true">
                <td className="p-0" colSpan={5} style={{ height: virtual.topPad }} />
              </tr>
            )}
            {rows.slice(virtual.start, virtual.end).map(({ finding, index }, offset) => {
              const position = virtual.start + offset;
              // The last rendered row drops its border: it would float above the spacer or double the container edge.
              return (
                <tr
                  key={index}
                  className={`h-9 cursor-pointer whitespace-nowrap hover:bg-edge/40 ${
                    position === virtual.end - 1 ? "" : "border-b border-edge/50"
                  } ${index === selectedIndex ? "bg-accent-soft" : ""}`}
                  onClick={() => onSelect(index)}
                >
                  <td className="px-3 py-1.5 text-ink">{finding.module}</td>
                  <td className="px-3 py-1.5 text-ink">{targetLabel(finding)}</td>
                  <td
                    className={`px-3 py-1.5 ${
                      SEV_TEXT[finding.severity] ?? "text-ink"
                    }`}
                  >
                    {finding.severity}
                  </td>
                  <td className="px-3 py-1.5 text-muted">
                    <div className="max-w-80 truncate" title={finding.summary}>
                      {finding.summary}
                    </div>
                  </td>
                  <td className="px-3 py-1.5 text-muted">
                    {finding.osi_layer ?? "—"}
                  </td>
                </tr>
              );
            })}
            {virtual.bottomPad > 0 && (
              <tr aria-hidden="true">
                <td className="p-0" colSpan={5} style={{ height: virtual.bottomPad }} />
              </tr>
            )}
          </tbody>
        </table>
        {empty !== null && (
          <p className="px-3 py-4 text-center text-sm text-muted">{empty}</p>
        )}
      </div>
    </div>
  );
}

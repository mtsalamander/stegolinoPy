/**
 * The CVE dashboard: every NVD hit this installation has recorded, merged
 * with the live job's own cve findings. The hero banner carries the severity
 * badges that filter the record table; the detail pane mirrors the GUI's CVE
 * dialog field for field (gui_cve.cve_detail_fields).
 *
 * The merge dedupes on CVE id + target: a finished live scan is also written
 * to history, so without it every CVE would show twice — once badged "live
 * scan", once "scan history". One row per CVE per service is the dashboard's
 * cardinality (it answers "which CVEs has this installation ever recorded"),
 * and the live row wins because it carries the fresher facts.
 *
 * The record table is windowed through useVirtualRows; switching the
 * severity badge resets the scroll, the way any filter change would.
 */
import { useEffect, useMemo, useRef, useState } from "react";
import { api, type CveHit, type CveRecord, type FindingSummary } from "../api";
import { describeApiError, useI18n, type Translate } from "../i18n";
import { useVirtualRows } from "../state/useVirtualRows";
import { SEV_TEXT } from "./FindingsTable";

/** Badge order, high first — exactly the GUI's CveHeroBanner.SEVERITIES. */
const SEVERITIES = ["high", "medium", "low", "info"] as const;

/**
 * Solid pill fills, as the GUI draws them. The label is `text-canvas` rather
 * than the GUI's literal white: --color-canvas flips with the theme, so the
 * badge stays readable in both (white on the dark fills is only ~2.8:1).
 */
const SEV_FILL: Record<string, string> = {
  info: "bg-sev-info",
  low: "bg-sev-low",
  medium: "bg-sev-medium",
  high: "bg-sev-high",
};

const DASH = "—";

export interface CveRow {
  /** The dedupe key, and React's row key. */
  key: string;
  source: "live" | "history";
  /** The scan that recorded a history row; null for a live finding. */
  scanId: number | null;
  host: string;
  port: number | null;
  /** Bare IANA service name; "" when the row carries no port. */
  service: string;
  severity: string;
  summary: string;
  product: string;
  version: string;
  cpe: string;
  /** The NVD record, or null for the cve module's bookkeeping rows. */
  hit: CveRecord | null;
}

function asText(value: unknown): string {
  return typeof value === "string" ? value : "";
}

/** A record field, rendered the way the GUI renders it: a dash when absent. */
function orDash(value: unknown): string {
  return typeof value === "string" && value !== "" ? value : DASH;
}

/** The NVD record only when it carries an id — the GUI's own branch test. */
function asRecord(value: unknown): CveRecord | null {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return null;
  }
  const id = (value as { id?: unknown }).id;
  return typeof id === "string" && id !== "" ? (value as CveRecord) : null;
}

function rowKey(id: string, host: string, port: number | null): string {
  return `${id}|${host}|${port}`;
}

/**
 * Live findings first (in scan order), then the history rows the live set does
 * not already cover — newest scan first, the order findings_for_module returns.
 */
export function cveRows(live: FindingSummary[], history: CveHit[]): CveRow[] {
  const rows = new Map<string, CveRow>();
  for (const finding of live) {
    if (finding.module !== "cve") {
      continue;
    }
    const hit = asRecord(finding.data["cve"]);
    const key = rowKey(
      hit?.id ?? finding.key,
      finding.target.host,
      finding.target.port,
    );
    rows.set(key, {
      key,
      source: "live",
      scanId: null,
      host: finding.target.host,
      port: finding.target.port,
      service: asText(finding.data["service"]),
      severity: finding.severity,
      summary: finding.summary,
      product: asText(finding.data["product"]),
      version: asText(finding.data["version"]),
      cpe: asText(finding.data["cpe"]),
      hit,
    });
  }
  for (const entry of history) {
    const key = rowKey(entry.cve.id, entry.host, entry.port);
    if (rows.has(key)) {
      continue; // the live row wins
    }
    rows.set(key, {
      key,
      source: "history",
      scanId: entry.scan_id,
      host: entry.host,
      port: entry.port,
      service: entry.service,
      severity: entry.severity,
      summary: entry.summary,
      product: entry.product,
      version: entry.version,
      cpe: entry.cpe,
      hit: entry.cve,
    });
  }
  return [...rows.values()];
}

/** "https: Hypertext Transfer Protocol over TLS/SSL" — describe_port()'s shape. */
function serviceLabel(service: string, t: Translate): string {
  return service === ""
    ? t("no_port_target")
    : `${service}: ${t(`svc.${service}`)}`;
}

/** "443: https: Hypertext Transfer Protocol over TLS/SSL". */
export function portText(
  port: number | null,
  service: string,
  t: Translate,
): string {
  const label = serviceLabel(service, t);
  return port === null ? label : `${port}: ${label}`;
}

function scoreText(hit: CveRecord | null, t: Translate): string {
  const score = hit?.base_score;
  return typeof score === "number" ? score.toFixed(1) : t("cve.severity_unknown");
}

/** The provenance badge; a history row also names the scan that recorded it. */
function sourceText(row: CveRow, t: Translate): string {
  const scan = row.scanId === null ? "" : ` #${row.scanId}`;
  return t(row.source === "live" ? "cve_source_live" : "cve_source_history") + scan;
}

export interface CveDetail {
  fields: Array<[string, string]>;
  noticeTitle: string;
  notice: string;
}

/** The GUI's cve_detail_fields(): 13 fields with a record, 3 without one. */
export function detailFields(row: CveRow, t: Translate): CveDetail {
  const target = row.port === null ? row.host : `${row.host}:${row.port}`;
  const service = serviceLabel(row.service, t);
  const port = portText(row.port, row.service, t);
  const hit = row.hit;
  if (hit === null) {
    return {
      fields: [
        [t("cve.dialog.target"), target],
        [t("cve.dialog.port"), port],
        [t("summary"), row.summary],
      ],
      noticeTitle: t("cve.dialog.no_data"),
      notice: t("cve.dialog.no_data_hint"),
    };
  }
  const version = row.version;
  // A cve finding always carries a port (modules/cve.py returns nothing for a
  // portless target), so the dash below only ever reaches a hand-edited row.
  const portParam = row.port ?? DASH;
  const notice = version
    ? t("cve.dialog.justification.text", {
        target,
        port: portParam,
        service,
        product: row.product || DASH,
        version,
        cpe: row.cpe || DASH,
      })
    : t("cve.dialog.justification.text.noversion", {
        target,
        port: portParam,
        service,
        product: row.product || DASH,
      });
  return {
    fields: [
      [t("cve.dialog.id"), hit.id],
      [t("cve.dialog.severity"), hit.severity || t("cve.severity_unknown")],
      [t("cve.dialog.score"), scoreText(hit, t)],
      [t("cve.dialog.published"), orDash(hit.published)],
      [t("cve.dialog.modified"), orDash(hit.last_modified)],
      [t("cve.dialog.status"), orDash(hit.status)],
      [t("cve.dialog.source"), orDash(hit.source)],
      [t("cve.dialog.description"), orDash(hit.description)],
      [t("cve.dialog.target"), target],
      [t("cve.dialog.port"), port],
      [t("cve.dialog.product"), row.product || DASH],
      [t("cve.dialog.version"), version || t("cve.severity_unknown")],
      [t("cve.dialog.cpe"), row.cpe || DASH],
    ],
    noticeTitle: t("cve.dialog.justification"),
    notice,
  };
}

export function CveView({ findings }: { findings: FindingSummary[] }) {
  const { t } = useI18n();
  const [hits, setHits] = useState<CveHit[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [severity, setSeverity] = useState<string | null>(null);
  const [selected, setSelected] = useState<string | null>(null);

  const load = async (): Promise<void> => {
    try {
      const res = await api.cveHits();
      setHits(res.hits);
    } catch (err) {
      setError(describeApiError(err, t));
    }
  };

  useEffect(() => {
    void load();
    // The initial load runs once; switching back to this tab remounts it.
  }, []);

  const rows = useMemo(() => cveRows(findings, hits ?? []), [findings, hits]);
  // The selected row is looked up in the filtered list, so a row the badges
  // exclude drops its pane on its own — no extra state, and the GUI loses
  // Treeview selection across a re-render the same way.
  const visible =
    severity === null ? rows : rows.filter((row) => row.severity === severity);
  const active = visible.find((row) => row.key === selected) ?? null;

  const scrollRef = useRef<HTMLDivElement>(null);
  const virtual = useVirtualRows(scrollRef, visible.length, severity);

  const headers = [
    t("cve_source_col"),
    t("cve.dialog.severity"),
    t("cve.dialog.id"),
    t("cve.dialog.score"),
    t("cve.dialog.status"),
    t("summary"),
  ];
  const empty = rows.length === 0 ? t("cve.no_hits") : t("filter_no_matches");
  const detail = active === null ? null : detailFields(active, t);
  const toggle = (key: string): void =>
    setSelected((prev) => (prev === key ? null : key));

  return (
    <section className="space-y-3">
      <div className="rounded-lg border border-edge bg-card p-5">
        <div className="flex flex-wrap items-center gap-2">
          <span aria-hidden="true">🛡</span>
          <span className="text-sm text-ink">{t("cve.hero.tagline")}</span>
        </div>
        <div className="mt-3 flex flex-wrap gap-2">
          {SEVERITIES.map((sev) => (
            <button
              key={sev}
              type="button"
              aria-pressed={severity === sev}
              className={`rounded-md px-3 py-1 text-xs font-bold text-canvas ${SEV_FILL[sev]} ${
                severity === sev ? "ring-2 ring-ink" : ""
              }`}
              onClick={() =>
                setSeverity((prev) => (prev === sev ? null : sev))
              }
            >
              {sev}
            </button>
          ))}
        </div>
      </div>
      {error !== null && <p className="text-sm text-danger">{error}</p>}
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
                  key={header}
                  scope="col"
                  className="sticky top-0 z-10 bg-card px-3 py-2 font-medium shadow-[0_1px_0_0_var(--color-edge)]"
                >
                  {header}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {virtual.topPad > 0 && (
              <tr aria-hidden="true">
                <td className="p-0" colSpan={6} style={{ height: virtual.topPad }} />
              </tr>
            )}
            {visible.slice(virtual.start, virtual.end).map((row, offset) => {
              const position = virtual.start + offset;
              // The last rendered row drops its border: it would float above the spacer or double the container edge.
              return (
                <tr
                  key={row.key}
                  className={`h-9 cursor-pointer whitespace-nowrap hover:bg-edge/40 focus-visible:outline-2 focus-visible:outline-accent ${
                    position === virtual.end - 1 ? "" : "border-b border-edge/50"
                  } ${row.key === selected ? "bg-accent-soft" : ""}`}
                  tabIndex={0}
                  aria-selected={row.key === selected}
                  onClick={() => toggle(row.key)}
                  onKeyDown={(event) => {
                    if (event.key === "Enter" || event.key === " ") {
                      event.preventDefault();
                      toggle(row.key);
                    }
                  }}
                >
                  <td className="px-3 py-1.5">
                    <span
                      className={`rounded px-1.5 py-0.5 text-xs ${
                        row.source === "live"
                          ? "bg-accent-soft text-accent-bright"
                          : "bg-edge/40 text-muted"
                      }`}
                    >
                      {sourceText(row, t)}
                    </span>
                  </td>
                  <td
                    className={`px-3 py-1.5 ${
                      SEV_TEXT[row.severity] ?? "text-ink"
                    }`}
                  >
                    {row.severity}
                  </td>
                  <td className="px-3 py-1.5 text-ink">{row.hit?.id ?? DASH}</td>
                  <td className="px-3 py-1.5 text-ink">{scoreText(row.hit, t)}</td>
                  <td className="px-3 py-1.5 text-muted">
                    {orDash(row.hit?.status)}
                  </td>
                  <td className="px-3 py-1.5 text-muted">
                    <div className="max-w-80 truncate" title={row.summary}>
                      {row.summary}
                    </div>
                  </td>
                </tr>
              );
            })}
            {virtual.bottomPad > 0 && (
              <tr aria-hidden="true">
                <td className="p-0" colSpan={6} style={{ height: virtual.bottomPad }} />
              </tr>
            )}
          </tbody>
        </table>
        {hits !== null && visible.length === 0 && (
          <p className="px-3 py-4 text-center text-sm text-muted">{empty}</p>
        )}
      </div>
      {detail === null ? (
        <p className="rounded-lg border border-edge bg-card p-5 text-sm text-muted">
          {t("cve.pane.select_hint")}
        </p>
      ) : (
        <section className="rounded-lg border border-edge bg-card p-5">
          <dl className="grid gap-x-4 gap-y-2 sm:grid-cols-2 xl:grid-cols-3">
            {detail.fields.map(([label, value]) => (
              <div key={label}>
                <dt className="text-xs font-semibold text-muted">{label}:</dt>
                <dd className="text-xs break-words text-ink">{value}</dd>
              </div>
            ))}
          </dl>
          <div className="mt-4 rounded-md bg-canvas p-3">
            <h3 className="text-xs font-semibold text-muted">
              {detail.noticeTitle}
            </h3>
            <p className="mt-1 text-xs break-words text-ink">
              {detail.notice}
            </p>
          </div>
        </section>
      )}
    </section>
  );
}

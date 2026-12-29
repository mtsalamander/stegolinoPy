/**
 * The history view: the recorded scans table with refresh, a two-scan
 * compare (new vs. resolved findings), and a single-scan delete behind
 * a confirm dialog — the same operations as the GUI's history window.
 */
import { useEffect, useState } from "react";
import {
  api,
  type FindingJson,
  type HistoryDiffResponse,
  type HistoryRecord,
} from "../api";
import { describeApiError, useI18n } from "../i18n";
import { ConfirmDialog } from "./ConfirmDialog";
import { SEV_TEXT, targetLabel } from "./FindingsTable";

interface Banner {
  tone: "error" | "info";
  text: string;
}

interface DiffState {
  ids: [number, number];
  result: HistoryDiffResponse;
}

function DiffFinding({ finding }: { finding: FindingJson }) {
  return (
    <li className="text-xs text-muted">
      <span className={SEV_TEXT[finding.severity] ?? "text-ink"}>
        [{finding.severity}]
      </span>{" "}
      {finding.module} → {targetLabel(finding)} — {finding.summary}
    </li>
  );
}

export function HistoryView() {
  const { t } = useI18n();
  const [scans, setScans] = useState<HistoryRecord[] | null>(null);
  const [selected, setSelected] = useState<ReadonlySet<number>>(new Set());
  const [banner, setBanner] = useState<Banner | null>(null);
  const [diff, setDiff] = useState<DiffState | null>(null);
  const [pendingDelete, setPendingDelete] = useState<HistoryRecord | null>(
    null,
  );
  const [busy, setBusy] = useState(false);

  const load = async (): Promise<void> => {
    setBusy(true);
    try {
      const res = await api.listHistory();
      setScans(res.scans);
      setSelected(new Set());
      setDiff(null);
    } catch (err) {
      setBanner({ tone: "error", text: describeApiError(err, t) });
    } finally {
      setBusy(false);
    }
  };

  useEffect(() => {
    void load();
    // The initial load runs once; the Refresh button re-runs it on demand.
  }, []);

  const toggle = (id: number): void => {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) {
        next.delete(id);
      } else {
        next.add(id);
      }
      return next;
    });
  };

  const compare = async (): Promise<void> => {
    if (selected.size !== 2) {
      setBanner({ tone: "error", text: t("history_need_two") });
      return;
    }
    const sorted = [...selected].sort((a, b) => a - b);
    const oldId = sorted[0];
    const newId = sorted[1];
    try {
      const result = await api.historyDiff(oldId, newId);
      setDiff({ ids: [oldId, newId], result });
      setBanner(null);
    } catch (err) {
      setBanner({ tone: "error", text: describeApiError(err, t) });
    }
  };

  const askDelete = (): void => {
    if (selected.size !== 1) {
      setBanner({ tone: "error", text: t("history_need_one") });
      return;
    }
    const id = [...selected][0];
    setPendingDelete(scans?.find((scan) => scan.id === id) ?? null);
  };

  const confirmDelete = async (): Promise<void> => {
    if (pendingDelete === null) {
      return;
    }
    const id = pendingDelete.id;
    setPendingDelete(null);
    try {
      await api.deleteHistory(id);
      setBanner({ tone: "info", text: t("history_deleted", { id }) });
      await load();
    } catch (err) {
      setBanner({ tone: "error", text: describeApiError(err, t) });
    }
  };

  const buttonCls =
    "rounded-md border border-edge px-3 py-1.5 text-sm text-ink hover:border-accent hover:text-accent-bright disabled:opacity-50";

  return (
    <section className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <button
          type="button"
          className={buttonCls}
          disabled={busy}
          onClick={() => void load()}
        >
          {t("history_refresh")}
        </button>
        <button
          type="button"
          className={buttonCls}
          disabled={busy}
          onClick={() => void compare()}
        >
          {t("history_compare")}
        </button>
        <button
          type="button"
          className="rounded-md border border-danger/60 px-3 py-1.5 text-sm text-danger hover:bg-danger/10 disabled:opacity-50"
          disabled={busy}
          onClick={askDelete}
        >
          {t("history_delete")}
        </button>
      </div>
      {banner !== null && (
        <p
          className={`text-sm ${
            banner.tone === "error" ? "text-danger" : "text-sev-low"
          }`}
        >
          {banner.text}
        </p>
      )}
      <div className="overflow-x-auto rounded-lg border border-edge">
        <table className="w-full border-collapse text-sm">
          <thead>
            <tr className="border-b border-edge text-left text-xs text-muted">
              <th className="px-3 py-2" />
              <th className="px-3 py-2 font-medium">
                {t("history_col_id")}
              </th>
              <th className="px-3 py-2 font-medium">
                {t("history_col_started")}
              </th>
              <th className="px-3 py-2 font-medium">
                {t("history_col_duration")}
              </th>
              <th className="px-3 py-2 font-medium">
                {t("history_col_targets")}
              </th>
              <th className="px-3 py-2 font-medium">
                {t("history_col_findings")}
              </th>
            </tr>
          </thead>
          <tbody>
            {(scans ?? []).map((scan) => (
              <tr
                key={scan.id}
                className="border-b border-edge/50 last:border-b-0"
              >
                <td className="px-3 py-1.5">
                  <input
                    type="checkbox"
                    className="accent-accent"
                    checked={selected.has(scan.id)}
                    onChange={() => toggle(scan.id)}
                  />
                </td>
                <td className="px-3 py-1.5 text-ink">#{scan.id}</td>
                <td className="px-3 py-1.5 text-muted">
                  {new Date(scan.started_at * 1000).toLocaleString()}
                </td>
                <td className="px-3 py-1.5 text-muted">
                  {scan.finished_at === null
                    ? "—"
                    : `${(scan.finished_at - scan.started_at).toFixed(1)}s`}
                </td>
                <td className="px-3 py-1.5 text-muted">{scan.n_targets}</td>
                <td className="px-3 py-1.5 text-muted">{scan.n_findings}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {scans !== null && scans.length === 0 && (
          <p className="px-3 py-4 text-center text-sm text-muted">
            {t("history_empty")}
          </p>
        )}
      </div>
      {diff !== null && (
        <section className="rounded-lg border border-edge bg-card p-5">
          <h2 className="text-sm font-semibold text-ink">
            {t("history_diff_title", { old: diff.ids[0], new: diff.ids[1] })}
          </h2>
          <div className="mt-3 grid gap-4 sm:grid-cols-2">
            <div>
              <h3 className="text-xs font-semibold text-sev-info">
                {t("history_diff_new", { count: diff.result.new.length })}
              </h3>
              <ul className="mt-1 space-y-1">
                {diff.result.new.map((finding, position) => (
                  <DiffFinding key={position} finding={finding} />
                ))}
              </ul>
            </div>
            <div>
              <h3 className="text-xs font-semibold text-sev-low">
                {t("history_diff_resolved", {
                  count: diff.result.resolved.length,
                })}
              </h3>
              <ul className="mt-1 space-y-1">
                {diff.result.resolved.map((finding, position) => (
                  <DiffFinding key={position} finding={finding} />
                ))}
              </ul>
            </div>
          </div>
        </section>
      )}
      {pendingDelete !== null && (
        <ConfirmDialog
          title={t("history_delete")}
          body={t("history_confirm_delete", { id: pendingDelete.id })}
          confirmLabel={t("history_delete")}
          onConfirm={() => void confirmDelete()}
          onCancel={() => setPendingDelete(null)}
        />
      )}
    </section>
  );
}

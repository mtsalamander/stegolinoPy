/**
 * The live progress readout: one status line plus a thin bar, driven by
 * the job's status and counters. Running shows the scanned/total + ETA
 * line, cancelling shows the cancelling text, a finished job shows the
 * scan-done line, and a feed that dropped and is reconnecting says so —
 * the same strings the GUI's status bar uses.
 */
import { useI18n } from "../i18n";
import type { Job } from "../api";
import type { FeedStatus } from "../ws";

interface ProgressPanelProps {
  job: Job;
  feedStatus: FeedStatus | null;
}

export function ProgressPanel({ job, feedStatus }: ProgressPanelProps) {
  const { t } = useI18n();
  const { done, total, elapsed } = job.progress;
  const pct = total > 0 ? Math.round((done / total) * 100) : 0;
  const eta = done > 0 ? Math.round((elapsed / done) * (total - done)) : 0;

  let line: string;
  if (job.status === "running") {
    line = t("scan_progress", { done, total, pct, eta });
  } else if (job.status === "cancelling") {
    line = t("cancelling");
  } else if (job.status === "done") {
    const finished =
      job.finished_at !== null ? job.finished_at - job.started_at : elapsed;
    line = t("scan_done", { done, total, elapsed: finished });
  } else if (job.status === "cancelled") {
    line = t("web_scan_cancelled");
  } else {
    line = job.error === null ? "" : t(job.error);
  }

  return (
    <section className="rounded-lg border border-edge bg-card p-5">
      <div className="flex items-center justify-between gap-3 text-sm">
        <span className={job.status === "error" ? "text-danger" : "text-ink"}>
          {line}
        </span>
        {feedStatus === "reconnecting" && (
          <span className="shrink-0 text-xs text-sev-low">
            {t("web_ws_reconnecting")}
          </span>
        )}
      </div>
      {(job.status === "running" || job.status === "cancelling") && (
        <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-edge">
          <div
            className="h-full rounded-full bg-accent transition-all"
            style={{ width: `${pct}%` }}
          />
        </div>
      )}
    </section>
  );
}

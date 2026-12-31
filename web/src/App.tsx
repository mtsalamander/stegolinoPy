/**
 * The app shell: brand bar (title, tagline, live server version, mascot,
 * theme toggle, connection dot, language picker), Scan / Devices / CVE /
 * Flow / Scan history tabs, and their views. The scan view composes the
 * form, live progress, the pipeline-stage strip, exports, severity chips,
 * findings table, and detail drawer; devices sweeps networks, CVE merges
 * the live findings with the recorded history, Flow animates a module's
 * protocol steps, and the history view lists, imports, exports, compares,
 * and deletes recorded scans.
 */
import { useEffect, useMemo, useState } from "react";
import { ApiError, api, type FindingSummary } from "./api";
import { useI18n } from "./i18n";
import { CveView } from "./components/CveView";
import { DevicesView } from "./components/DevicesView";
import { ExportBar } from "./components/ExportBar";
import { FindingDetail } from "./components/FindingDetail";
import {
  FindingsTable,
  type SortKey,
  type SortState,
} from "./components/FindingsTable";
import { FlowView } from "./components/FlowView";
import { HistoryView } from "./components/HistoryView";
import { PipelineStages } from "./components/PipelineStages";
import { LanguageSelect } from "./components/LanguageSelect";
import { MascotBuddy } from "./components/MascotBuddy";
import { ProgressPanel } from "./components/ProgressPanel";
import { ScanForm } from "./components/ScanForm";
import { SeverityChips, type Severity } from "./components/SeverityChips";
import { ThemeToggle } from "./components/ThemeToggle";
import { useScanJob } from "./state/useScanJob";

type Connection =
  | { state: "loading" }
  | { state: "up"; version: string }
  | { state: "down"; message: string };

type View = "scan" | "devices" | "cve" | "flow" | "history";

export default function App() {
  const { t } = useI18n();
  const [connection, setConnection] = useState<Connection>({ state: "loading" });
  const [view, setView] = useState<View>("scan");
  const [activeJobId, setActiveJobId] = useState<string | null>(null);
  const [severity, setSeverity] = useState<Severity | null>(null);
  const [filterText, setFilterText] = useState("");
  const [sort, setSort] = useState<SortState>({ key: "module", desc: false });
  const [selectedIndex, setSelectedIndex] = useState<number | null>(null);
  const { job, findings, feedStatus } = useScanJob(activeJobId);

  useEffect(() => {
    let alive = true;
    api
      .health()
      .then((health) => {
        if (alive) {
          setConnection({ state: "up", version: health.version });
        }
      })
      .catch((err: unknown) => {
        if (alive) {
          setConnection({
            state: "down",
            message: err instanceof ApiError ? err.message : String(err),
          });
        }
      });
    return () => {
      alive = false;
    };
  }, []);

  // A reload restores the newest job so the live view survives a refresh.
  useEffect(() => {
    let alive = true;
    api
      .listScans()
      .then((res) => {
        if (alive && res.jobs.length > 0) {
          setActiveJobId(res.jobs[0].id);
        }
      })
      .catch(() => {
        // Server unreachable: the connection banner already says so.
      });
    return () => {
      alive = false;
    };
  }, []);

  const jobRunning =
    job !== null && (job.status === "running" || job.status === "cancelling");

  const severityCounts = useMemo(() => {
    const counts: Record<string, number> = {};
    for (const finding of findings) {
      counts[finding.severity] = (counts[finding.severity] ?? 0) + 1;
    }
    return counts;
  }, [findings]);

  const selectedFinding: FindingSummary | undefined =
    selectedIndex === null ? undefined : findings[selectedIndex];

  const onSort = (key: SortKey): void => {
    setSort((prev) =>
      prev.key === key ? { key, desc: !prev.desc } : { key, desc: false },
    );
  };

  const onStarted = (jobId: string): void => {
    setActiveJobId(jobId);
    setSeverity(null);
    setFilterText("");
    setSort({ key: "module", desc: false });
    setSelectedIndex(null);
    setView("scan");
  };

  const dotClass =
    connection.state === "up"
      ? "bg-sev-info"
      : connection.state === "down"
        ? "bg-danger"
        : "bg-muted";

  const tabs: Array<{ id: View; label: string }> = [
    { id: "scan", label: t("tab_scan") },
    { id: "devices", label: t("tab_devices") },
    { id: "cve", label: t("tab_cve") },
    { id: "flow", label: t("flow") },
    { id: "history", label: t("history_window_title") },
  ];

  return (
    <div className="flex min-h-screen flex-col bg-canvas text-ink">
      <header className="flex items-center justify-between gap-3 border-b border-edge bg-card px-6 py-3">
        <h1 className="flex items-baseline gap-3 text-lg font-semibold tracking-tight">
          {t("app_title")}
          {connection.state === "up" && (
            <span className="rounded-full bg-accent-soft px-2 py-0.5 text-xs font-normal text-accent-bright">
              v{connection.version}
            </span>
          )}
        </h1>
        <div className="flex items-center gap-4">
          <span className="hidden text-xs text-muted md:inline">
            {t("tagline")}
          </span>
          <MascotBuddy highCount={severityCounts.high ?? 0} />
          <ThemeToggle />
          <span className={`h-2.5 w-2.5 shrink-0 rounded-full ${dotClass}`} />
          <LanguageSelect />
        </div>
      </header>
      {connection.state === "down" && (
        <p className="border-b border-edge bg-card px-6 py-2 text-sm text-danger">
          {connection.message}
        </p>
      )}
      <nav className="flex gap-1 border-b border-edge bg-card px-6">
        {tabs.map((tab) => (
          <button
            key={tab.id}
            type="button"
            className={`border-b-2 px-3 py-2 text-sm ${
              view === tab.id
                ? "border-accent text-ink"
                : "border-transparent text-muted hover:text-ink"
            }`}
            onClick={() => setView(tab.id)}
          >
            {tab.label}
          </button>
        ))}
      </nav>
      <main className="mx-auto w-full max-w-5xl flex-1 px-6 py-6">
        {view === "scan" && (
          <div className="space-y-4">
            <ScanForm
              activeJobId={activeJobId}
              jobRunning={jobRunning}
              onStarted={onStarted}
            />
            {job !== null && (
              <ProgressPanel job={job} feedStatus={feedStatus} />
            )}
            <PipelineStages jobId={activeJobId} running={jobRunning} />
            <div className="space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <SeverityChips
                  counts={severityCounts}
                  active={severity}
                  onToggle={(next) =>
                    setSeverity((prev) => (prev === next ? null : next))
                  }
                />
                <ExportBar jobId={activeJobId} />
              </div>
              <FindingsTable
                findings={findings}
                hasJob={job !== null}
                filterText={filterText}
                onFilterText={setFilterText}
                severity={severity}
                sort={sort}
                onSort={onSort}
                selectedIndex={selectedIndex}
                onSelect={setSelectedIndex}
              />
            </div>
            {activeJobId !== null &&
              selectedIndex !== null &&
              selectedFinding !== undefined && (
                <FindingDetail
                  jobId={activeJobId}
                  finding={selectedFinding}
                  index={selectedIndex}
                  onClose={() => setSelectedIndex(null)}
                />
              )}
          </div>
        )}
        {view === "devices" && <DevicesView />}
        {view === "cve" && <CveView findings={findings} />}
        {view === "flow" && <FlowView />}
        {view === "history" && <HistoryView />}
      </main>
    </div>
  );
}

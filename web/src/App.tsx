/**
 * The app shell: brand bar (title, tagline, live server version, mascot,
 * theme toggle, connection dot, language picker), Scan / Devices / CVE /
 * Flow / Scan history tabs, and their views. The scan view composes the
 * form, live progress, the pipeline-stage strip, exports, severity chips,
 * findings table, and detail drawer; devices sweeps networks, CVE merges
 * the live findings with the recorded history, Flow animates a module's
 * protocol steps, and the history view lists, imports, exports, compares,
 * and deletes recorded scans. A password-protected server fronts the views
 * with a login gate until this browser holds a valid session.
 */
import { useCallback, useEffect, useMemo, useState } from "react";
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
import { LoginOverlay } from "./components/LoginOverlay";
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

type Auth = { state: "checking" } | { state: "ok" } | { state: "required" };

export default function App() {
  const { t } = useI18n();
  const [connection, setConnection] = useState<Connection>({ state: "loading" });
  const [auth, setAuth] = useState<Auth>({ state: "checking" });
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

  // The boot probe: is this browser signed in? An unconfigured server answers
  // 200 and stays auth-free; a configured one with a valid session answers 200
  // too. Anything else — a 401 from a locked server, or an unreachable one —
  // fails closed to "required" and shows the login gate, so gated content is
  // never rendered on an unconfirmed session.
  const reprobe = useCallback((): void => {
    api
      .session()
      .then(
        () => setAuth({ state: "ok" }),
        () => setAuth({ state: "required" }),
      );
  }, []);

  useEffect(() => {
    reprobe();
  }, [reprobe]);

  // Expiry hardening: a feed that ends — a finished job or a rejected
  // reconnect — re-probes over REST, the reliable check, so a dead cookie
  // flips the gate instead of leaving gated content on screen. A pre-accept
  // WS close code never reaches a browser in production, so this deliberately
  // does not rely on one. Harmless on a normal completion: the re-probe just
  // confirms the session is still good.
  useEffect(() => {
    if (auth.state === "ok" && feedStatus === "ended") {
      reprobe();
    }
  }, [auth.state, feedStatus, reprobe]);

  // A reload restores the newest job so the live view survives a refresh —
  // but only once signed in: /api/scans is gated, so probing it while
  // locked would just 401.
  useEffect(() => {
    if (auth.state !== "ok") {
      return;
    }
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
  }, [auth.state]);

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

  // Sign out: clear the cookie, then re-probe — a configured server locks the
  // gate again; an unconfigured one simply stays authenticated.
  const onSignOut = (): void => {
    setAuth({ state: "checking" });
    void api.logout().catch(() => undefined).then(reprobe);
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
          {auth.state === "ok" && (
            <button
              type="button"
              id="web-logout"
              className="rounded-md border border-edge px-2 py-1 text-sm leading-none text-muted hover:border-accent hover:text-accent-bright"
              onClick={onSignOut}
            >
              {t("web_auth_logout")}
            </button>
          )}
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
        {auth.state === "required" ? (
          <LoginOverlay onUnlocked={reprobe} />
        ) : auth.state === "checking" ? (
          <p className="text-sm text-muted">{t("web_auth_checking")}</p>
        ) : (
          <>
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
          </>
        )}
      </main>
    </div>
  );
}
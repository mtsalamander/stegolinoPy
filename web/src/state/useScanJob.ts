/**
 * Live job state for one scan: wraps a ScanFeed keyed on the job id and
 * merges WebSocket events with REST refetches. The snapshot event seeds
 * the job; findings stream in per probe, deduped by composite identity
 * against the authoritative REST list; progress and status events mutate
 * the job in place; done, error, and any resync (seq gap or reconnect)
 * trigger a full REST refetch.
 */
import { useEffect, useState } from "react";
import { api, type FindingSummary, type Job } from "../api";
import { ScanFeed, type FeedStatus } from "../ws";

export interface ScanJobState {
  job: Job | null;
  findings: FindingSummary[];
  feedStatus: FeedStatus | null;
}

function identity(finding: FindingSummary): string {
  return [
    finding.module,
    finding.target.host,
    finding.target.port ?? "",
    finding.severity,
    finding.summary,
  ].join("|");
}

export function useScanJob(jobId: string | null): ScanJobState {
  const [state, setState] = useState<ScanJobState>({
    job: null,
    findings: [],
    feedStatus: null,
  });

  useEffect(() => {
    if (jobId === null) {
      setState({ job: null, findings: [], feedStatus: null });
      return;
    }
    let alive = true;
    const seen = new Set<string>();
    setState({ job: null, findings: [], feedStatus: "connecting" });

    const adopt = (findings: FindingSummary[]): void => {
      seen.clear();
      for (const finding of findings) {
        seen.add(identity(finding));
      }
    };

    const refreshFindings = async (): Promise<void> => {
      try {
        const res = await api.getFindings(jobId);
        if (!alive) {
          return;
        }
        adopt(res.findings);
        setState((prev) => ({ ...prev, findings: res.findings }));
      } catch {
        // Server unreachable or the job vanished: the feed's own reconnect
        // logic reports liveness, so the last known list stands.
      }
    };

    const refreshAll = async (): Promise<void> => {
      try {
        const [jobRes, findingsRes] = await Promise.all([
          api.getScan(jobId),
          api.getFindings(jobId),
        ]);
        if (!alive) {
          return;
        }
        adopt(findingsRes.findings);
        setState((prev) => ({
          ...prev,
          job: jobRes.job,
          findings: findingsRes.findings,
        }));
      } catch {
        // Same reasoning as refreshFindings.
      }
    };

    const feed = new ScanFeed(jobId, {
      onEvent: (event) => {
        switch (event.type) {
          case "snapshot":
            setState((prev) => ({ ...prev, job: event.job }));
            void refreshFindings();
            break;
          case "progress":
            setState((prev) =>
              prev.job === null
                ? prev
                : {
                    ...prev,
                    job: {
                      ...prev.job,
                      progress: {
                        done: event.done,
                        total: event.total,
                        elapsed: event.elapsed,
                      },
                    },
                  },
            );
            break;
          case "status":
            setState((prev) =>
              prev.job === null
                ? prev
                : { ...prev, job: { ...prev.job, status: event.status } },
            );
            break;
          case "finding": {
            const finding: FindingSummary = {
              ...event.finding,
              duration_s: event.duration,
            };
            // Dedupe outside the updater: StrictMode double-invokes updaters.
            if (seen.has(identity(finding))) {
              break;
            }
            seen.add(identity(finding));
            setState((prev) => ({
              ...prev,
              findings: [...prev.findings, finding],
            }));
            break;
          }
          case "done":
            setState((prev) =>
              prev.job === null
                ? prev
                : {
                    ...prev,
                    job: {
                      ...prev.job,
                      status: event.status,
                      history_id: event.history_id,
                      n_findings: event.n_findings,
                    },
                  },
            );
            void refreshAll();
            break;
          case "error":
            setState((prev) =>
              prev.job === null
                ? prev
                : {
                    ...prev,
                    job: {
                      ...prev.job,
                      status: "error",
                      error: event.message,
                    },
                  },
            );
            void refreshAll();
            break;
        }
      },
      onResync: () => {
        void refreshAll();
      },
      onStatus: (next) => {
        setState((prev) => ({ ...prev, feedStatus: next }));
      },
    });
    feed.start();
    return () => {
      alive = false;
      feed.close();
    };
  }, [jobId]);

  return state;
}

/**
 * The finding drawer: slides in from the right and shows the selected
 * finding's full JSON, hexdump, OSI layer tree, and (when the probe saw
 * frames) the frame tree — fetched on demand from the detail endpoint.
 * Escape or the × button closes it.
 */
import { useEffect, useState } from "react";
import {
  api,
  type FindingDetailResponse,
  type FindingSummary,
  type LayerNode,
} from "../api";
import { describeApiError, useI18n } from "../i18n";
import { targetLabel } from "./FindingsTable";

interface FindingDetailProps {
  jobId: string;
  finding: FindingSummary;
  index: number;
  onClose: () => void;
}

interface DetailState {
  loading: boolean;
  detail: FindingDetailResponse | null;
  error: string | null;
}

function LayerTree({ node }: { node: LayerNode }) {
  return (
    <details open className="ml-3 border-l border-edge/60 pl-3">
      <summary className="cursor-pointer text-sm font-medium text-ink">
        {node.name}
      </summary>
      {node.fields.map((field, position) => (
        <p
          key={position}
          className="mt-1 text-xs text-muted"
          title={`offset ${field.offset}, length ${field.length}`}
        >
          <span className="text-ink">{field.name}:</span>{" "}
          <span className="break-all">{field.value}</span>
        </p>
      ))}
      {node.children.map((child, position) => (
        <LayerTree key={position} node={child} />
      ))}
    </details>
  );
}

export function FindingDetail({
  jobId,
  finding,
  index,
  onClose,
}: FindingDetailProps) {
  const { t } = useI18n();
  const [state, setState] = useState<DetailState>({
    loading: true,
    detail: null,
    error: null,
  });

  useEffect(() => {
    let alive = true;
    setState({ loading: true, detail: null, error: null });
    api
      .getFindingDetail(jobId, index)
      .then((detail) => {
        if (alive) {
          setState({ loading: false, detail, error: null });
        }
      })
      .catch((err: unknown) => {
        if (!alive) {
          return;
        }
        setState({ loading: false, detail: null, error: describeApiError(err, t) });
      });
    return () => {
      alive = false;
    };
    // The fetch depends on the job and index only; a language switch must
    // not re-request it (t is read lazily in the error path above).
  }, [jobId, index]);

  useEffect(() => {
    const onKey = (event: KeyboardEvent): void => {
      if (event.key === "Escape") {
        onClose();
      }
    };
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("keydown", onKey);
    };
  }, [onClose]);

  const title = t("finding_row_header", {
    severity: finding.severity,
    module: finding.module,
    target: targetLabel(finding),
  });

  return (
    <aside className="fixed inset-y-0 right-0 z-40 flex w-full max-w-xl flex-col border-l border-edge bg-card shadow-2xl">
      <div className="flex items-center justify-between gap-3 border-b border-edge px-4 py-3">
        <h2 className="truncate text-sm font-semibold text-ink">{title}</h2>
        <button
          type="button"
          aria-label={t("web_close")}
          className="text-lg leading-none text-muted hover:text-ink"
          onClick={onClose}
        >
          ×
        </button>
      </div>
      <div className="flex-1 space-y-4 overflow-y-auto px-4 py-3">
        {state.loading && <p className="text-sm text-muted">…</p>}
        {state.error !== null && (
          <p className="text-sm text-danger">{state.error}</p>
        )}
        {state.detail !== null && (
          <>
            <section>
              <h3 className="text-xs font-semibold text-muted">
                {t("json")}
              </h3>
              <pre className="mt-1 overflow-x-auto rounded-md bg-canvas p-3 text-xs text-ink">
                {JSON.stringify(state.detail.finding, null, 2)}
              </pre>
            </section>
            <section>
              <h3 className="text-xs font-semibold text-muted">
                {t("web_hexdump")}
              </h3>
              {state.detail.hexdump !== "" ? (
                <pre className="mt-1 overflow-x-auto rounded-md bg-canvas p-3 text-xs text-ink">
                  {state.detail.hexdump}
                </pre>
              ) : (
                <p className="mt-1 text-xs text-muted">
                  {t("no_data_captured")}
                </p>
              )}
            </section>
            <section>
              <h3 className="text-xs font-semibold text-muted">
                {t("osi_model_prefix")}
              </h3>
              {state.detail.osi !== null ? (
                <div className="mt-1">
                  <LayerTree node={state.detail.osi} />
                </div>
              ) : (
                <p className="mt-1 text-xs text-muted">
                  {t("no_data_captured")}
                </p>
              )}
            </section>
            {state.detail.frames !== null && (
              <section>
                <h3 className="text-xs font-semibold text-muted">
                  {t("frames")}
                </h3>
                <div className="mt-1">
                  <LayerTree node={state.detail.frames} />
                </div>
              </section>
            )}
          </>
        )}
      </div>
    </aside>
  );
}

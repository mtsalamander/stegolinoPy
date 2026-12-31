/**
 * The analysis-pipeline strip: the seven stages of a scan job — targets,
 * engine, modules, capture, parser, findings, GUI — as one card each, with
 * the stage icon, the translated label, and the live token line. The server
 * computes the raw token params (pipeline.stage_token_params, served by GET
 * /api/pipeline/stages); the client joins list params with ", " — or
 * t("none") when empty — exactly as pipeline.render_stage_token() does, so
 * both UIs show identical text. While the job runs the strip polls the
 * endpoint; with no job selected it shows the web_pipeline_needs_job hint.
 */
import { useEffect, useState } from "react";
import { api, type PipelineStage, type PipelineToken } from "../api";
import { describeApiError, useI18n, type Translate } from "../i18n";

const POLL_MS = 1500;

/**
 * The token line under each stage card. The params arrive raw — counts as
 * numbers, name lists as arrays — so the join happens here, mirroring the
 * GUI's render_stage_token(): ", " between list entries, t("none") when a
 * list is empty.
 */
function renderToken(token: PipelineToken, t: Translate): string {
  const params: Record<string, string | number> = {};
  for (const [name, value] of Object.entries(token.params)) {
    params[name] = Array.isArray(value)
      ? value.join(", ") || t("none")
      : String(value);
  }
  return t(token.key, params);
}

interface PipelineStagesProps {
  jobId: string | null;
  running: boolean;
}

export function PipelineStages({ jobId, running }: PipelineStagesProps) {
  const { t } = useI18n();
  const [stages, setStages] = useState<PipelineStage[] | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (jobId === null) {
      setStages(null);
      setError(null);
      return;
    }
    let alive = true;
    const poll = async (): Promise<void> => {
      try {
        const res = await api.pipelineStages(jobId);
        if (!alive) {
          return;
        }
        setStages(res.stages);
        setError(null);
      } catch (err) {
        if (alive) {
          setError(describeApiError(err, t));
        }
      }
    };
    void poll();
    // A running job's findings accumulate, so the token lines evolve; a
    // settled job needs exactly the one fetch above.
    const timer = running ? window.setInterval(() => void poll(), POLL_MS) : undefined;
    return () => {
      alive = false;
      if (timer !== undefined) {
        window.clearInterval(timer);
      }
    };
  }, [jobId, running, t]);

  return (
    <section className="rounded-lg border border-edge bg-card p-5">
      <h2 className="text-sm font-semibold text-ink">{t("pipeline.title")}</h2>
      {jobId === null ? (
        <p className="mt-2 text-sm text-muted">{t("web_pipeline_needs_job")}</p>
      ) : (
        <div className="mt-3 space-y-2">
          {error !== null && <p className="text-sm text-danger">{error}</p>}
          <div className="flex flex-wrap gap-2">
            {(stages ?? []).map((stage) => (
              <div
                key={stage.id}
                className="min-w-[9rem] flex-1 rounded-md border border-edge px-3 py-2"
              >
                <div className="text-sm font-semibold text-ink">
                  {stage.icon} {t(stage.label_key)}
                </div>
                <div className="mt-0.5 text-xs text-muted">
                  {renderToken(stage.token, t)}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </section>
  );
}
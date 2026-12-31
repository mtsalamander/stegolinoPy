/**
 * The Flow tab container: pick a protocol module and a target host, fetch the
 * module's step tree as i18n refs, and hand it to FlowCanvas with a
 * play/pause transport — the web counterpart of gui_flow's control row
 * (module combo, host entry, transport controls). The steps API takes no
 * port, so no port field; an empty host falls back to the same default the
 * GUI uses when its host entry is blank (gui.py:_open_flow). Under the OS
 * reduce-motion preference the transport button is hidden and the canvas
 * renders a static step transcript instead of the animation.
 */
import { useEffect, useState } from "react";
import { api, type FlowStepJson } from "../api";
import { describeApiError, useI18n } from "../i18n";
import { useReducedMotion } from "../state/useReducedMotion";
import { FlowCanvas } from "./FlowCanvas";

const DEFAULT_HOST = "127.0.0.1";

const INPUT_CLASS =
  "rounded-md border border-edge bg-canvas px-2 py-1 text-sm text-ink focus:border-accent focus:outline-none disabled:opacity-50";

export function FlowView() {
  const { t } = useI18n();
  const reduced = useReducedMotion();
  const [modules, setModules] = useState<string[] | null>(null);
  const [module, setModule] = useState("");
  const [host, setHost] = useState(DEFAULT_HOST);
  const [steps, setSteps] = useState<FlowStepJson[] | null>(null);
  const [playing, setPlaying] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let alive = true;
    api
      .flowModules()
      .then((res) => {
        if (!alive) {
          return;
        }
        setModules(res.modules);
        setModule(res.modules[0] ?? "");
      })
      .catch((err: unknown) => {
        if (alive) {
          setError(describeApiError(err, t));
        }
      });
    return () => {
      alive = false;
    };
    // The fetch runs once on mount; a language switch must not re-request it.
  }, []);

  const show = async (): Promise<void> => {
    if (busy || module === "") {
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const target = host.trim() === "" ? DEFAULT_HOST : host.trim();
      const res = await api.flowSteps(module, target);
      setSteps(res.steps);
      setPlaying(true);
    } catch (err) {
      setSteps(null);
      setError(describeApiError(err, t));
    } finally {
      setBusy(false);
    }
  };

  const transport = steps !== null && steps.length > 0;

  return (
    <section className="space-y-4">
      <div className="rounded-lg border border-edge bg-card p-5">
        <form
          className="space-y-3"
          onSubmit={(event) => {
            event.preventDefault();
            void show();
          }}
        >
          <div className="grid gap-3 sm:grid-cols-2">
            <label className="flex flex-col gap-1 text-sm text-muted">
              <span>{t("web_flow_module")}</span>
              <select
                className={INPUT_CLASS}
                value={module}
                disabled={modules === null || busy}
                onChange={(event) => setModule(event.target.value)}
              >
                {(modules ?? []).map((name) => (
                  <option key={name} value={name}>
                    {name}
                  </option>
                ))}
              </select>
            </label>
            <label className="flex flex-col gap-1 text-sm text-muted">
              <span>{t("web_flow_host")}</span>
              <input
                className={INPUT_CLASS}
                value={host}
                disabled={busy}
                onChange={(event) => setHost(event.target.value)}
              />
            </label>
          </div>
          {error !== null && <p className="text-sm text-danger">{error}</p>}
          <div className="flex items-center gap-3">
            <button
              type="submit"
              className="rounded-md bg-accent px-4 py-1.5 text-sm font-medium text-white hover:bg-accent-bright disabled:opacity-50"
              disabled={modules === null || busy || module === ""}
            >
              {t("web_flow_show")}
            </button>
            {transport && !reduced && (
              <button
                type="button"
                className="rounded-md border border-edge px-4 py-1.5 text-sm text-ink hover:border-accent hover:text-accent-bright disabled:opacity-50"
                onClick={() => setPlaying((prev) => !prev)}
              >
                {playing ? t("pause") : t("play")}
              </button>
            )}
          </div>
        </form>
      </div>
      <FlowCanvas steps={steps ?? []} playing={playing} />
    </section>
  );
}
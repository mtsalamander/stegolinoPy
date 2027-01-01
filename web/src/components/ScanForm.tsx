/**
 * The scan form: target spec, ports, timing, the module checklist, and
 * the policy picker in one card. Start runs the server's validate
 * endpoint first — public addresses pop the confirm dialog (mirroring
 * the GUI's askyesno) — then creates the job; the Self-Test button runs
 * the loopback probe against the checked modules (every module when none
 * is checked — the GUI's fallback). The numeric inputs are checked
 * client-side against the server's limits; every other bound is the
 * server's keyed 400s, rendered here as translated banners.
 */
import { useEffect, useState } from "react";
import {
  api,
  type Limits,
  type ModuleInfo,
  type ScanBody,
  type ValidateResponse,
} from "../api";
import { describeApiError, useI18n } from "../i18n";
import { ConfirmDialog } from "./ConfirmDialog";
import { ModulePicker } from "./ModulePicker";
import { PolicyPicker, type PolicyMode } from "./PolicyPicker";

interface ScanFormProps {
  activeJobId: string | null;
  jobRunning: boolean;
  onStarted: (jobId: string) => void;
}

interface Banner {
  tone: "error" | "info";
  text: string;
}

const INPUT_CLASS =
  "rounded-md border border-edge bg-canvas px-2 py-1 text-sm text-ink focus:border-accent focus:outline-none disabled:opacity-50";

function parsePorts(text: string): string[] | null {
  const parts = text
    .split(",")
    .map((part) => part.trim())
    .filter((part) => part !== "");
  return parts.length === 0 ? null : parts;
}

export function ScanForm({ activeJobId, jobRunning, onStarted }: ScanFormProps) {
  const { t } = useI18n();
  const [spec, setSpec] = useState("");
  const [portsText, setPortsText] = useState("");
  // Mirrors the server's own timeout default (core.models).
  const [timeoutText, setTimeoutText] = useState("2.0");
  const [concurrencyText, setConcurrencyText] = useState("");
  const [modules, setModules] = useState<ModuleInfo[] | null>(null);
  const [limits, setLimits] = useState<Limits | null>(null);
  const [selected, setSelected] = useState<ReadonlySet<string>>(new Set());
  const [helpName, setHelpName] = useState<string | null>(null);
  const [mode, setMode] = useState<PolicyMode>("private");
  const [busy, setBusy] = useState(false);
  const [testing, setTesting] = useState(false);
  const [banner, setBanner] = useState<Banner | null>(null);
  const [pending, setPending] = useState<{
    body: ScanBody;
    validate: ValidateResponse;
  } | null>(null);

  useEffect(() => {
    let alive = true;
    api
      .modules()
      .then((res) => {
        if (!alive) {
          return;
        }
        setModules(res.modules);
        setLimits(res.limits);
        setConcurrencyText(String(res.limits.concurrency_default));
        // Every module starts checked, mirroring the GUI's BooleanVar(value=True).
        setSelected(new Set(res.modules.map((module) => module.name)));
      })
      .catch((err: unknown) => {
        if (alive) {
          setBanner({ tone: "error", text: describeApiError(err, t) });
        }
      });
    return () => {
      alive = false;
    };
    // The fetch runs once on mount; a language switch must not re-request it.
  }, []);

  const submit = async (body: ScanBody): Promise<void> => {
    setBusy(true);
    setBanner(null);
    try {
      const res = await api.createScan(body);
      setPending(null);
      onStarted(res.job.id);
    } catch (err) {
      setPending(null);
      setBanner({ tone: "error", text: describeApiError(err, t) });
    } finally {
      setBusy(false);
    }
  };

  const start = async (): Promise<void> => {
    if (busy || modules === null || limits === null) {
      return;
    }
    const timeout = Number.parseFloat(timeoutText);
    if (
      !Number.isFinite(timeout) ||
      timeout < limits.timeout_min ||
      timeout > limits.timeout_max
    ) {
      setBanner({
        tone: "error",
        text: t("invalid_timeout", {
          lo: limits.timeout_min,
          hi: limits.timeout_max,
        }),
      });
      return;
    }
    const concurrency = Number.parseInt(concurrencyText, 10);
    if (
      !Number.isInteger(concurrency) ||
      concurrency < limits.concurrency_min ||
      concurrency > limits.concurrency_max
    ) {
      setBanner({
        tone: "error",
        text: t("invalid_concurrency", {
          lo: limits.concurrency_min,
          hi: limits.concurrency_max,
        }),
      });
      return;
    }
    const body: ScanBody = {
      spec,
      ports: parsePorts(portsText),
      timeout,
      concurrency,
      modules: modules
        .map((module) => module.name)
        .filter((name) => selected.has(name)),
      policy: { mode, allow: [], deny: [] },
    };
    setBusy(true);
    setBanner(null);
    try {
      const validate = await api.validateScan(body);
      if (validate.public_count > 0) {
        setPending({ body, validate });
        return;
      }
      const res = await api.createScan(body);
      onStarted(res.job.id);
    } catch (err) {
      setBanner({ tone: "error", text: describeApiError(err, t) });
    } finally {
      setBusy(false);
    }
  };

  const cancel = async (): Promise<void> => {
    if (activeJobId === null) {
      return;
    }
    try {
      await api.cancelScan(activeJobId);
      setBanner(null);
    } catch (err) {
      setBanner({ tone: "error", text: describeApiError(err, t) });
    }
  };

  const selfTest = async (): Promise<void> => {
    setTesting(true);
    setBanner(null);
    try {
      // The GUI's fallback: no module checked means every module, which is
      // the server's own null-means-all convention.
      const res = await api.selfTest(selected.size > 0 ? [...selected] : null);
      setBanner(
        res.ok
          ? { tone: "info", text: t("self_test_ok", { count: res.count }) }
          : {
              tone: "error",
              text: t(res.error ?? "web_selftest_failed"),
            },
      );
    } catch (err) {
      setBanner({ tone: "error", text: describeApiError(err, t) });
    } finally {
      setTesting(false);
    }
  };

  const toggleModule = (name: string): void => {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(name)) {
        next.delete(name);
      } else {
        next.add(name);
      }
      return next;
    });
  };

  const shown =
    pending !== null
      ? pending.validate.public_hosts.join(", ") +
        (pending.validate.truncated
          ? t("more_targets", { count: pending.validate.public_count })
          : "")
      : "";

  return (
    <section className="rounded-lg border border-edge bg-card p-5">
      <form
        className="space-y-4"
        onSubmit={(event) => {
          event.preventDefault();
          void start();
        }}
      >
        <div className="grid gap-3 sm:grid-cols-2">
          <label className="flex flex-col gap-1 text-sm text-muted">
            <span>{t("range_label")}</span>
            <input
              className={INPUT_CLASS}
              value={spec}
              disabled={busy || modules === null}
              onChange={(event) => setSpec(event.target.value)}
            />
          </label>
          <label className="flex flex-col gap-1 text-sm text-muted">
            <span>{t("ports_label")}</span>
            <input
              className={INPUT_CLASS}
              value={portsText}
              disabled={busy || modules === null}
              onChange={(event) => setPortsText(event.target.value)}
            />
          </label>
          <label className="flex flex-col gap-1 text-sm text-muted">
            <span>{t("timeout_label")}</span>
            <input
              className={INPUT_CLASS}
              value={timeoutText}
              disabled={busy || modules === null}
              onChange={(event) => setTimeoutText(event.target.value)}
            />
          </label>
          <label className="flex flex-col gap-1 text-sm text-muted">
            <span>{t("concurrency_label")}</span>
            <input
              className={INPUT_CLASS}
              value={concurrencyText}
              disabled={busy || modules === null}
              onChange={(event) => setConcurrencyText(event.target.value)}
            />
          </label>
        </div>
        <fieldset className="space-y-2" disabled={busy || modules === null}>
          <legend className="text-sm text-muted">
            {t("modules_frame")}
          </legend>
          <ModulePicker
            modules={modules ?? []}
            selected={selected}
            helpName={helpName}
            onToggle={toggleModule}
            onHelp={setHelpName}
          />
        </fieldset>
        <fieldset className="space-y-2" disabled={busy}>
          <legend className="text-sm text-muted">{t("policy_label")}</legend>
          <PolicyPicker mode={mode} onMode={setMode} />
        </fieldset>
        {banner !== null && (
          <p
            className={`text-sm ${
              banner.tone === "error" ? "text-danger" : "text-sev-low"
            }`}
          >
            {banner.text}
          </p>
        )}
        <div className="flex gap-2">
          <button
            type="submit"
            disabled={busy || modules === null || jobRunning}
            className="rounded-md bg-accent px-4 py-1.5 text-sm font-medium text-white hover:bg-accent-bright disabled:opacity-50"
          >
            {t("start_scan")}
          </button>
          {jobRunning && (
            <button
              type="button"
              disabled={busy}
              className="rounded-md bg-danger px-4 py-1.5 text-sm font-medium text-white hover:opacity-90 disabled:opacity-50"
              onClick={() => void cancel()}
            >
              {t("stop")}
            </button>
          )}
          <button
            type="button"
            id="scan-selftest"
            disabled={busy || testing}
            className="rounded-md border border-edge px-4 py-1.5 text-sm text-ink hover:border-accent hover:text-accent-bright disabled:opacity-50"
            onClick={() => void selfTest()}
          >
            {testing ? t("self_test_running") : t("self_test")}
          </button>
        </div>
      </form>
      {pending !== null && (
        <ConfirmDialog
          title={t("confirm_scan")}
          body={t("confirm_public_scan", { shown })}
          confirmLabel={t("web_proceed")}
          onConfirm={() => void submit(pending.body)}
          onCancel={() => {
            setPending(null);
            setBanner({ tone: "info", text: t("scan_cancelled_declined") });
          }}
        />
      )}
    </section>
  );
}

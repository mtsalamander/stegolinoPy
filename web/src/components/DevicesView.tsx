/**
 * The device-discovery view: a network form above the live info row, the
 * radial graph and the detail table — the three surfaces the GUI's devices
 * window stacks. Discovery runs server-side under a fixed private
 * restriction policy, so the form carries no policy control (a conscious
 * descope). Graph and table share one selection and a click on the selected
 * device clears it, exactly as DeviceGraphPane._on_pick does.
 */
import { useEffect, useState } from "react";
import { api, type DeviceInfo, type Limits } from "../api";
import { describeApiError, useI18n, type Translate } from "../i18n";
import { useDeviceDiscovery } from "../state/useDeviceDiscovery";
import { DevicesGraph } from "./DevicesGraph";
import { DevicesTable, devicePortsCell, deviceStatusText } from "./DevicesTable";

interface Banner {
  tone: "error" | "info";
  text: string;
}

const INPUT_CLASS =
  "rounded-md border border-edge bg-canvas px-2 py-1 text-sm text-ink focus:border-accent focus:outline-none disabled:opacity-50";

/**
 * One CIDR per whitespace- or comma-separated token. An empty list is not
 * rejected here: the server's keyed 400 (invalid_request, networks) says so
 * in the app's own words, and duplicating that check would fork its reason.
 */
function parseNetworks(text: string): string[] {
  return text
    .split(/[\s,]+/)
    .map((part) => part.trim())
    .filter((part) => part !== "");
}

/** DeviceGraphPane._detail_text: the selected device on one line. */
function detailText(device: DeviceInfo, t: Translate): string {
  const parts = [deviceStatusText(device, t), device.ip];
  if (device.hostname !== "") {
    parts.push(t("summary.rdns_hostname", { hostname: device.hostname }));
  }
  if (device.mac !== "" && device.vendor !== "") {
    parts.push(
      t("summary.mac_vendor", { mac: device.mac, vendor: device.vendor }),
    );
  } else if (device.mac !== "") {
    parts.push(t("summary.mac", { mac: device.mac }));
  } else if (device.vendor !== "") {
    parts.push(device.vendor);
  }
  if (device.ports.length > 0) {
    parts.push(t("devices.open_ports", { ports: devicePortsCell(device) }));
  }
  return parts.join(" — ");
}

/**
 * DeviceGraphPane._info_text: the selected device's detail when there is
 * one, else the book's summary line — or, before the sweep has settled, the
 * empty hint. `settled` stands in for the GUI's _sweep_done flag.
 */
function bookText(
  devices: DeviceInfo[],
  selected: string,
  settled: boolean,
  blocked: number,
  t: Translate,
): string {
  const picked = devices.find((device) => device.ip === selected);
  if (picked !== undefined) {
    return detailText(picked, t);
  }
  let base: string;
  if (devices.length === 0) {
    base = settled ? t("devices.nothing_found") : t("devices.empty_hint");
  } else {
    const live = devices.filter((device) => device.live).length;
    base = t("devices.summary", {
      total: devices.length,
      live,
      arp: devices.length - live,
    });
  }
  return blocked > 0
    ? `${base} — ${t("devices.blocked", { count: blocked })}`
    : base;
}

export function DevicesView() {
  const { t } = useI18n();
  const { job, devices, feedStatus, start } = useDeviceDiscovery();
  const [networksText, setNetworksText] = useState("");
  // Mirrors the server's DevicesIn timeout default; the limits endpoint
  // carries no timeout default, only the bounds.
  const [timeoutText, setTimeoutText] = useState("2.0");
  const [concurrencyText, setConcurrencyText] = useState("");
  const [limits, setLimits] = useState<Limits | null>(null);
  const [selected, setSelected] = useState("");
  const [busy, setBusy] = useState(false);
  const [banner, setBanner] = useState<Banner | null>(null);

  useEffect(() => {
    let alive = true;
    api
      .modules()
      .then((res) => {
        if (!alive) {
          return;
        }
        setLimits(res.limits);
        setConcurrencyText(String(res.limits.concurrency_default));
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

  const running = job !== null && job.status === "running";

  const discover = async (): Promise<void> => {
    if (busy || limits === null || running) {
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
    setBusy(true);
    setBanner(null);
    try {
      await start(parseNetworks(networksText), timeout, concurrency);
    } catch (err) {
      setBanner({ tone: "error", text: describeApiError(err, t) });
    } finally {
      setBusy(false);
    }
  };

  const toggle = (ip: string): void => {
    setSelected((prev) => (ip === prev ? "" : ip));
  };

  const settled = job !== null && job.status !== "running";
  const info = bookText(devices, selected, settled, job?.blocked ?? 0, t);
  const fieldDisabled = busy || limits === null || running;

  return (
    <section className="space-y-4">
      <div className="rounded-lg border border-edge bg-card p-5">
        <form
          className="space-y-3"
          onSubmit={(event) => {
            event.preventDefault();
            void discover();
          }}
        >
          <label className="flex flex-col gap-1 text-sm text-muted">
            <span>{t("web_devices_networks")}</span>
            <input
              className={INPUT_CLASS}
              value={networksText}
              disabled={fieldDisabled}
              onChange={(event) => setNetworksText(event.target.value)}
            />
          </label>
          <div className="grid gap-3 sm:grid-cols-2">
            <label className="flex flex-col gap-1 text-sm text-muted">
              <span>{t("timeout_label")}</span>
              <input
                className={INPUT_CLASS}
                value={timeoutText}
                disabled={fieldDisabled}
                onChange={(event) => setTimeoutText(event.target.value)}
              />
            </label>
            <label className="flex flex-col gap-1 text-sm text-muted">
              <span>{t("concurrency_label")}</span>
              <input
                className={INPUT_CLASS}
                value={concurrencyText}
                disabled={fieldDisabled}
                onChange={(event) => setConcurrencyText(event.target.value)}
              />
            </label>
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
          <div className="flex items-center gap-3">
            <button
              type="submit"
              className="rounded-md bg-accent px-4 py-1.5 text-sm font-medium text-white hover:bg-accent-bright disabled:opacity-50"
              disabled={fieldDisabled}
            >
              {t("web_devices_discover")}
            </button>
            {feedStatus === "reconnecting" && (
              <span className="text-xs text-sev-low">
                {t("web_ws_reconnecting")}
              </span>
            )}
          </div>
        </form>
      </div>
      <p className="text-sm text-ink">{info}</p>
      {job !== null && job.status === "error" && job.error !== null && (
        <p className="text-sm text-danger">{t(job.error)}</p>
      )}
      <DevicesGraph
        devices={devices}
        hub={job?.networks.join(", ") ?? ""}
        selected={selected}
        onPick={toggle}
      />
      <DevicesTable devices={devices} selected={selected} onPick={toggle} />
    </section>
  );
}
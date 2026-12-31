/**
 * The device detail table: one row per discovered device with every known
 * fact, in the GUI's _TABLE_COLUMNS order, zebra-striped and selected in
 * lockstep with the graph. This file is also the home of the cell formatters
 * the graph's <title> tooltips reuse, so a row and its tooltip can never
 * disagree. Ports list bare numbers: the port/service-name lookup is
 * Python-side (services.lookup) and deliberately not exposed over REST.
 */
import type { DeviceInfo } from "../api";
import { useI18n, type Translate } from "../i18n";

/** The GUI's _TABLE_COLUMNS order, one column per known fact. */
const COLUMNS = [
  "status",
  "ip",
  "hostname",
  "mac",
  "vendor",
  "ports",
  "latency",
  "iface",
] as const;

/** The em-dash the GUI substitutes for an empty cell. */
const DASH = "—";

/** "live" / "ARP only", as devices.status.* reads them. */
export function deviceStatusText(device: DeviceInfo, t: Translate): string {
  return device.live ? t("devices.status.live") : t("devices.status.arp");
}

/**
 * The open-ports cell, ascending. toSorted() would be ES2023 and this build
 * targets ES2022, so copy-then-sort is the available spelling.
 */
export function devicePortsCell(device: DeviceInfo): string {
  return [...device.ports].sort((a, b) => a - b).join(", ");
}

/** The sweep's fastest connect time; "" when it was never measured. */
export function deviceLatencyCell(device: DeviceInfo): string {
  return device.latency_ms === null ? "" : `${device.latency_ms.toFixed(1)} ms`;
}

/**
 * Best-effort interface token plus the address-family tag ("en0 · v4").
 * devices._ip_version only tags a parseable literal, but every IP this app can
 * receive comes from ipaddress or the OS ARP table, so the one-line test is
 * exact rather than best-effort.
 */
export function deviceIfaceCell(device: DeviceInfo): string {
  const iface = device.interface === "" ? DASH : device.interface;
  return `${iface} · ${device.ip.includes(":") ? "v6" : "v4"}`;
}

interface DevicesTableProps {
  devices: DeviceInfo[];
  selected: string;
  onPick: (ip: string) => void;
}

export function DevicesTable({ devices, selected, onPick }: DevicesTableProps) {
  const { t } = useI18n();

  return (
    <div className="overflow-x-auto rounded-lg border border-edge">
      <table className="w-full border-collapse text-sm">
        <thead>
          <tr className="border-b border-edge text-left text-xs text-muted">
            {COLUMNS.map((column) => (
              <th key={column} scope="col" className="px-3 py-2 font-medium">
                {t(`devices.col.${column}`)}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {devices.map((device, position) => {
            let rowTone = "";
            if (device.ip === selected) {
              rowTone = "bg-accent-soft";
            } else if (position % 2) {
              rowTone = "bg-edge/10";
            }
            return (
              <tr
                key={device.ip}
                className={`cursor-pointer border-b border-edge/50 last:border-b-0 hover:bg-edge/40 focus-visible:outline-2 focus-visible:outline-accent ${rowTone}`}
                tabIndex={0}
                aria-selected={device.ip === selected}
                onClick={() => onPick(device.ip)}
                onKeyDown={(event) => {
                  if (event.key === "Enter" || event.key === " ") {
                    event.preventDefault();
                    onPick(device.ip);
                  }
                }}
              >
                <td className="px-3 py-1.5">
                  <span
                    className={`rounded border px-1.5 py-0.5 text-xs ${
                      device.live
                        ? "border-sev-info bg-sev-info-tint text-sev-info"
                        : "border-edge text-muted"
                    }`}
                  >
                    {deviceStatusText(device, t)}
                  </span>
                </td>
                <td className="px-3 py-1.5 text-ink">{device.ip}</td>
                <td className="px-3 py-1.5 text-muted">
                  {device.hostname === "" ? DASH : device.hostname}
                </td>
                <td className="px-3 py-1.5 text-muted">
                  {device.mac === "" ? DASH : device.mac}
                </td>
                <td className="px-3 py-1.5 text-muted">
                  {device.vendor === "" ? DASH : device.vendor}
                </td>
                <td className="px-3 py-1.5 text-muted">
                  {devicePortsCell(device) || DASH}
                </td>
                <td className="px-3 py-1.5 text-muted">
                  {deviceLatencyCell(device) || DASH}
                </td>
                <td className="px-3 py-1.5 text-muted">
                  {deviceIfaceCell(device)}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
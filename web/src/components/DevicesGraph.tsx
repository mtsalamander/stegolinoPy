/**
 * The radial device graph as SVG: the network cover at the centre, every
 * discovered device on an ellipse around it, edges painted first so the pills
 * and the hub cover their centre ends. Geometry and colors mirror
 * gui_devices.DeviceGraph._draw / _draw_nodes / _draw_hub. ringPositions is
 * exported pure so the ellipse math is testable without a browser. The pills
 * read the live palette tokens rather than fixed dark constants: this is an
 * interactive dashboard surface like DeviceGraph, not one of the always-dark
 * animation canvases.
 */
import type { DeviceInfo } from "../api";
import { useI18n, type Translate } from "../i18n";
import {
  deviceIfaceCell,
  deviceLatencyCell,
  devicePortsCell,
  deviceStatusText,
} from "./DevicesTable";

const VIEW_W = 940;
const VIEW_H = 520;
const PILL_H = 20;
const PILL_RX = 6;
const HUB_H = 26;
const RING_INSET = 4;
/** A From/To spanning half the IPv4 space yields hundreds of CIDR blocks. */
const HUB_MAX = 80;

export interface RingPosition {
  x: number;
  y: number;
}

/**
 * Ellipse placement for n devices around a (w, h) canvas: the first sits at
 * 12 o'clock and the rest go clockwise by 2pi/n, on an ellipse airy enough not
 * to crowd the cover yet small enough to keep every pill inside the view.
 */
export function ringPositions(n: number, w: number, h: number): RingPosition[] {
  const cx = w / 2;
  const cy = h / 2;
  const rx = Math.max(80, w / 2 - 110);
  const ry = Math.max(60, h / 2 - 70);
  const positions: RingPosition[] = [];
  for (let i = 0; i < n; i++) {
    const angle = -Math.PI / 2 + (2 * Math.PI * i) / n;
    positions.push({
      x: cx + rx * Math.cos(angle),
      y: cy + ry * Math.sin(angle),
    });
  }
  return positions;
}

/**
 * One uniform pill width for the whole graph. SVG cannot measure text without
 * a DOM round-trip, so this spends the same 7 px per character that
 * gui_devices._measure_text falls back to when its Tk font is unrealised.
 */
function pillWidth(devices: DeviceInfo[]): number {
  let longest = 0;
  for (const device of devices) {
    longest = Math.max(longest, device.ip.length);
  }
  return longest * 7 + 20;
}

/** One line per known fact, as DeviceGraph._device_tooltip builds them. */
function tooltipLines(device: DeviceInfo, t: Translate): string[] {
  const lines = [`${device.ip} — ${deviceStatusText(device, t)}`];
  if (device.hostname !== "") {
    lines.push(`${t("devices.col.hostname")}: ${device.hostname}`);
  }
  if (device.mac !== "") {
    lines.push(
      device.vendor !== ""
        ? t("summary.mac_vendor", { mac: device.mac, vendor: device.vendor })
        : t("summary.mac", { mac: device.mac }),
    );
  }
  const ports = devicePortsCell(device);
  if (ports !== "") {
    lines.push(`${t("devices.col.ports")}: ${ports}`);
  }
  const latency = deviceLatencyCell(device);
  if (latency !== "") {
    lines.push(`${t("devices.col.latency")}: ${latency}`);
  }
  lines.push(`${t("devices.col.iface")}: ${deviceIfaceCell(device)}`);
  return lines;
}

interface DevicesGraphProps {
  devices: DeviceInfo[];
  hub: string;
  selected: string;
  onPick: (ip: string) => void;
}

export function DevicesGraph({
  devices,
  hub,
  selected,
  onPick,
}: DevicesGraphProps) {
  const { t } = useI18n();
  const cx = VIEW_W / 2;
  const cy = VIEW_H / 2;
  const positions = ringPositions(devices.length, VIEW_W, VIEW_H);
  const pillW = pillWidth(devices);
  const cover = hub.length > HUB_MAX ? `${hub.slice(0, HUB_MAX - 3)}…` : hub;

  return (
    <svg
      viewBox={`0 0 ${VIEW_W} ${VIEW_H}`}
      className="w-full rounded-lg border border-edge"
    >
      <g stroke="var(--color-edge)" strokeWidth={1}>
        {devices.map((device, index) => (
          <line
            key={device.ip}
            x1={cx}
            y1={cy}
            x2={positions[index].x}
            y2={positions[index].y}
          />
        ))}
      </g>
      {devices.map((device, index) => {
        const { x, y } = positions[index];
        return (
          <g
            key={device.ip}
            className="cursor-pointer focus-visible:outline-2 focus-visible:outline-accent"
            tabIndex={0}
            role="button"
            aria-pressed={device.ip === selected}
            onClick={() => onPick(device.ip)}
            onKeyDown={(event) => {
              if (event.key === "Enter" || event.key === " ") {
                event.preventDefault();
                onPick(device.ip);
              }
            }}
          >
            <title>{tooltipLines(device, t).join("\n")}</title>
            {device.ip === selected && (
              <rect
                x={x - pillW / 2 - RING_INSET}
                y={y - PILL_H / 2 - RING_INSET}
                width={pillW + RING_INSET * 2}
                height={PILL_H + RING_INSET * 2}
                rx={PILL_RX + RING_INSET}
                fill="none"
                stroke="var(--color-ink)"
                strokeWidth={2}
              />
            )}
            <rect
              x={x - pillW / 2}
              y={y - PILL_H / 2}
              width={pillW}
              height={PILL_H}
              rx={PILL_RX}
              fill={device.live ? "var(--color-accent)" : "var(--color-canvas)"}
              stroke={device.live ? "none" : "var(--color-edge)"}
            />
            <text
              x={x}
              y={y}
              textAnchor="middle"
              dominantBaseline="central"
              fontSize={11}
              fill={device.live ? "#ffffff" : "var(--color-muted)"}
            >
              {device.ip}
            </text>
          </g>
        );
      })}
      {cover !== "" && (
        <g>
          <title>{cover}</title>
          <rect
            x={cx - (cover.length * 7 + 28) / 2}
            y={cy - HUB_H / 2}
            width={cover.length * 7 + 28}
            height={HUB_H}
            rx={PILL_RX}
            fill="var(--color-accent)"
          />
          <text
            x={cx}
            y={cy}
            textAnchor="middle"
            dominantBaseline="central"
            fontSize={13}
            fontWeight="bold"
            fill="#ffffff"
          >
            {cover}
          </text>
        </g>
      )}
    </svg>
  );
}
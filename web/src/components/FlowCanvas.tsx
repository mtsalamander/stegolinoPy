/**
 * The protocol-flow animation as SVG: one lane row per protocol family present
 * in the steps, the client endpoint on the left and its peer on the right, and
 * a packet that travels the lane of the step currently playing. Geometry and
 * colors mirror gui_flow._redraw / _draw_endpoint / _run_step / _animate /
 * _finish_step; the caption mirrors gui_flow._log_step.
 *
 * The palette is the tkinter canvas palette in both themes rather than the live
 * tokens: gui_theme keeps CANVAS_BG dark whichever theme is active (#0f172a
 * light, gui_theme.py:69; #020617 dark, gui_theme.py:145), so the animation
 * surface stays a dark island inside the page. The lane colors are the dark
 * palette's map (gui_theme.py:161-170), which is what the GUI draws out of the
 * box because gui_theme publishes dark-first (gui_theme.py:191-199).
 *
 * Two deliberate divergences from the tkinter canvas, both recorded in the
 * Phase 2 plan: the comet trail is three segments because that is what the GUI
 * actually creates (gui_flow.py:404-407) while its _TRAIL_LEN = 6 constant
 * (gui_flow.py:62) is dead code, and the step period is the GUI's real 650 ms
 * travel plus 350 ms inter-step pause (gui_flow.py:416, :450).
 */
import { useEffect, useState } from "react";
import type { FlowStepJson } from "../api";
import { useI18n, type Translate } from "../i18n";
import { useReducedMotion } from "../state/useReducedMotion";

const VIEW_W = 940;
const VIEW_H = 380;
const NODE_W = 110;
const LANE_X0 = 130;
const LANE_X1 = 810;
const LANE_GAP = 46;
const LANE_TOP = 70;
const PACKET_R = 7;
const TRAIL_R = 4;
const TRAIL_LAG = 0.04;
const TRAIL_LEN = 3;
const RIBBON_DY = LANE_GAP / 2;
const TRAVEL_MS = 650;
const PAUSE_MS = 350;
const STEP_MS = TRAVEL_MS + PAUSE_MS;
const PROGRESS_X = VIEW_W / 2 - 160;
const PROGRESS_SPAN = 320;
const PROGRESS_Y = 34;

const CANVAS_BG = "#020617";
const CARD_FILL = "#1e293b";
const BORDER = "#334155";
const MUTED = "#94a3b8";
const ACCENT = "#6366f1";
const PACKET_EDGE = "#ffffff";

/** OSI layer number per protocol lane — flow.py:38-48. */
export const LANE_OSI: Record<string, number> = {
  DNS: 7,
  TCP: 4,
  TLS: 6,
  HTTP: 7,
  ICMP: 3,
  APP: 7,
  UDP: 4,
  ARP: 2,
};

/** Lane badge glyph per protocol lane — flow.py:51-60. */
export const LANE_ICON: Record<string, string> = {
  DNS: "\u{1F50E}",
  TCP: "\u{1F517}",
  TLS: "\u{1F512}",
  HTTP: "\u{1F310}",
  ICMP: "\u{1F4DF}",
  APP: "\u{1F4E6}",
  UDP: "\u{1F4E1}",
  ARP: "\u{1F9ED}",
};

/** Lane stroke color — gui_theme.py:161-170 (the dark palette). */
export const LANE_COLOR: Record<string, string> = {
  DNS: "#a5b4fc",
  TCP: "#6ee7b7",
  TLS: "#fdba74",
  HTTP: "#d8b4fe",
  ICMP: "#94a3b8",
  APP: "#67e8f9",
  UDP: "#5eead4",
  ARP: "#fda4af",
};

/** gui_flow.py:293 falls back to TEXT_MUTED for a lane the palette lacks. */
export function laneColor(lane: string): string {
  return LANE_COLOR[lane] ?? MUTED;
}

/** Lanes in first-appearance order — gui_flow.py:283-288. */
export function laneOrder(steps: FlowStepJson[]): string[] {
  const lanes: string[] = [];
  for (const step of steps) {
    if (!lanes.includes(step.lane)) {
      lanes.push(step.lane);
    }
  }
  return lanes;
}

/**
 * "L7 Application"-style badge, or "" for a lane the OSI map lacks
 * (gui_flow._osi_badge). The hasOwn guard is load-bearing: indexed access on a
 * Record is typed non-optional, so an undefined comparison would not compile.
 */
export function osiBadge(lane: string, t: Translate): string {
  if (!Object.hasOwn(LANE_OSI, lane)) {
    return "";
  }
  const layer = LANE_OSI[lane];
  return `L${layer} ${t(`osi.layer.${layer}.name`)}`;
}

/**
 * True when the client sends. flow.py emits only these four directions, so a
 * client-originated broadcast counts as a client send too — the tkinter canvas
 * splits on the literal "client->server" instead (gui_flow.py:310, :400), which
 * sends arpscan's who-is-at broadcast away from the client box.
 */
export function clientOriginated(directionKey: string): boolean {
  return (
    directionKey === "flow.dir.client_to_server" || directionKey === "flow.dir.client_to_broadcast"
  );
}

/** Travel endpoints as [from, to] — gui_flow.py:400-402. */
export function travelRange(directionKey: string): [number, number] {
  return clientOriginated(directionKey) ? [LANE_X0, LANE_X1] : [LANE_X1, LANE_X0];
}

/** Comet-trail segment i lags the packet by (i + 1) * TRAIL_LAG (gui_flow.py:425). */
export function trailFrac(frac: number, i: number): number {
  return Math.max(0, frac - (i + 1) * TRAIL_LAG);
}

export interface FlowClock {
  /** Index of the step currently animating. */
  index: number;
  /** Milliseconds into that step; >= TRAVEL_MS means the inter-step pause. */
  within: number;
  /** Travel progress in [0, 1], saturated during the pause. */
  frac: number;
  /** Steps finished — the GUI's _lane_done, which drives the progress line. */
  done: number;
}

/**
 * Where the animation stands at `elapsed` milliseconds. The clock wraps, so a
 * running flow replays; the tkinter animator stops at the end instead
 * (gui_flow._play_next) and needs Play pressed again to restart.
 */
export function clockAt(elapsed: number, count: number): FlowClock {
  if (count <= 0) {
    return { index: 0, within: 0, frac: 0, done: 0 };
  }
  const wrapped = elapsed % (count * STEP_MS);
  const index = Math.floor(wrapped / STEP_MS);
  const within = wrapped - index * STEP_MS;
  return {
    index,
    within,
    frac: Math.min(1, within / TRAVEL_MS),
    done: within < TRAVEL_MS ? index : index + 1,
  };
}

/**
 * The right-hand endpoint's name. The GUI hardcodes tr("server")
 * (gui_flow.py:323-326), which is wrong for arpscan/wol/discovery whose peer is
 * a broadcast domain, so the peer is named by what the steps actually say.
 */
export function endpointLabel(steps: FlowStepJson[], t: Translate): string {
  const broadcast = steps.some((s) => s.direction_key === "flow.dir.client_to_broadcast");
  return broadcast ? t("web_flow_endpoint_broadcast") : t("server");
}

/** The caption line for one step — gui_flow._log_step's shape. */
function stepText(step: FlowStepJson, t: Translate): string {
  return `[${step.lane}] ${t(step.label.key, step.label.params)}  (${t(
    step.direction_key,
  )})\n    ${t(step.detail.key, step.detail.params)}`;
}

interface EndpointProps {
  x: number;
  top: number;
  bottom: number;
  label: string;
  color: string;
}

/** gui_flow._draw_endpoint: an oval glow ring, a card-filled box, the name. */
function Endpoint({ x, top, bottom, label, color }: EndpointProps) {
  return (
    <g>
      <ellipse
        cx={x + NODE_W / 2}
        cy={(top + bottom) / 2}
        rx={(NODE_W + 12) / 2}
        ry={(bottom - top + 12) / 2}
        fill="none"
        stroke={color}
        strokeWidth={1}
        strokeOpacity={0.25}
      />
      <rect x={x} y={top} width={NODE_W} height={bottom - top} fill={CARD_FILL} stroke={color} strokeWidth={2} />
      <text
        x={x + NODE_W / 2}
        y={(top + bottom) / 2}
        textAnchor="middle"
        dominantBaseline="central"
        fontSize={11}
        fontWeight="bold"
        fill={color}
      >
        {label}
      </text>
    </g>
  );
}

export interface FlowCanvasProps {
  steps: FlowStepJson[];
  playing: boolean;
}

export function FlowCanvas({ steps, playing }: FlowCanvasProps) {
  const { t } = useI18n();
  const reduced = useReducedMotion();
  const [elapsed, setElapsed] = useState(0);

  useEffect(() => {
    setElapsed(0);
  }, [steps]);

  useEffect(() => {
    if (!playing || reduced || steps.length === 0) {
      return;
    }
    let raf = 0;
    let last = performance.now();
    const frame = (now: number): void => {
      // Clamped so a backgrounded tab cannot jump the animation a whole cycle.
      setElapsed((prev) => prev + Math.min(now - last, STEP_MS));
      last = now;
      raf = requestAnimationFrame(frame);
    };
    raf = requestAnimationFrame(frame);
    return () => cancelAnimationFrame(raf);
  }, [playing, steps, reduced]);

  const lanes = laneOrder(steps);
  const clock = clockAt(elapsed, steps.length);
  const active = steps.length === 0 ? undefined : steps[clock.index];
  const activeY = active === undefined ? LANE_TOP : LANE_TOP + lanes.indexOf(active.lane) * LANE_GAP;
  const progress = steps.length === 0 ? 0 : clock.done / steps.length;
  // Before the first play the canvas shows bare lanes; during the inter-step
  // pause the packet is gone, exactly as gui_flow deletes it at :431-434.
  const traveling = elapsed > 0 && clock.within < TRAVEL_MS;
  const [fromX, toX] = active === undefined ? [LANE_X0, LANE_X0] : travelRange(active.direction_key);
  const packetX = fromX + (toX - fromX) * clock.frac;

  return (
    <div>
      <svg viewBox={`0 0 ${VIEW_W} ${VIEW_H}`} className="w-full rounded-lg border border-edge">
        <rect x={0} y={0} width={VIEW_W} height={VIEW_H} fill={CANVAS_BG} />
        {lanes.length > 0 && (
          <g>
            {lanes.map((lane, i) => {
              const y = LANE_TOP + i * LANE_GAP;
              const color = laneColor(lane);
              const badge = osiBadge(lane, t);
              const laneSteps = steps.filter((s) => s.lane === lane);
              const fwd = laneSteps.filter((s) => clientOriginated(s.direction_key)).length;
              const rev = laneSteps.length - fwd;
              return (
                <g key={lane}>
                  <line
                    x1={LANE_X0}
                    y1={y}
                    x2={LANE_X1}
                    y2={y}
                    stroke={color}
                    strokeWidth={3}
                    strokeDasharray="2 6"
                    strokeOpacity={0.5}
                  />
                  <line x1={LANE_X0} y1={y} x2={LANE_X1} y2={y} stroke={color} strokeWidth={1} strokeDasharray="2 6" />
                  <text
                    x={LANE_X0 + 4}
                    y={y - 10}
                    textAnchor="start"
                    fontSize={9}
                    fontWeight="bold"
                    fill={color}
                  >
                    {`${LANE_ICON[lane] ?? ""} ${lane}`.trim()}
                  </text>
                  {badge !== "" && (
                    <text x={LANE_X0 + 4} y={y + 10} textAnchor="start" fontSize={8} fill={MUTED}>
                      {badge}
                    </text>
                  )}
                  {Array.from({ length: fwd }, (_unused, k) => (
                    <ellipse
                      key={`f${k}`}
                      cx={LANE_X1 - 5 - k * 8}
                      cy={y + RIBBON_DY}
                      rx={3}
                      ry={2}
                      fill={color}
                    />
                  ))}
                  {Array.from({ length: rev }, (_unused, k) => (
                    <ellipse
                      key={`r${k}`}
                      cx={LANE_X0 + 5 + k * 8}
                      cy={y + RIBBON_DY}
                      rx={3}
                      ry={2}
                      fill={color}
                    />
                  ))}
                </g>
              );
            })}
            <Endpoint
              x={20}
              top={LANE_TOP - 34}
              bottom={LANE_TOP + (lanes.length - 1) * LANE_GAP + 34}
              label={t("client")}
              color={laneColor("DNS")}
            />
            <Endpoint
              x={VIEW_W - 20 - NODE_W}
              top={LANE_TOP - 34}
              bottom={LANE_TOP + (lanes.length - 1) * LANE_GAP + 34}
              label={endpointLabel(steps, t)}
              color={laneColor("TCP")}
            />
            {/* The tkinter canvas re-coords its single line, so the bar visibly
                shrinks as steps complete; a track plus a fill is the reading its
                own comment at gui_flow.py:333 describes. */}
            <line
              x1={PROGRESS_X}
              y1={PROGRESS_Y}
              x2={PROGRESS_X + PROGRESS_SPAN}
              y2={PROGRESS_Y}
              stroke={BORDER}
              strokeWidth={3}
            />
            <line
              x1={PROGRESS_X}
              y1={PROGRESS_Y}
              x2={PROGRESS_X + Math.round(PROGRESS_SPAN * progress)}
              y2={PROGRESS_Y}
              stroke={ACCENT}
              strokeWidth={3}
            />
            {traveling && active !== undefined && (
              <g>
                {Array.from({ length: TRAIL_LEN }, (_unused, i) => (
                  <circle
                    key={`t${i}`}
                    cx={fromX + (toX - fromX) * trailFrac(clock.frac, i)}
                    cy={activeY}
                    r={TRAIL_R}
                    fill={laneColor(active.lane)}
                  />
                ))}
                <circle
                  cx={packetX}
                  cy={activeY}
                  r={PACKET_R}
                  fill={laneColor(active.lane)}
                  stroke={PACKET_EDGE}
                  strokeWidth={1}
                />
                <text
                  x={packetX}
                  y={activeY - 16}
                  textAnchor="middle"
                  dominantBaseline="central"
                  fontSize={9}
                  fontWeight="bold"
                  fill={laneColor(active.lane)}
                >
                  {t(active.label.key, active.label.params)}
                </text>
              </g>
            )}
          </g>
        )}
      </svg>
      {steps.length > 0 && (
        <p
          aria-live="polite"
          className="mt-2 whitespace-pre-wrap font-mono text-xs text-muted"
        >
          {reduced
            ? steps.map((step) => stepText(step, t)).join("\n")
            : stepText(steps[clock.index], t)}
        </p>
      )}
    </div>
  );
}
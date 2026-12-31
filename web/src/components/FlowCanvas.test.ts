/**
 * The flow animation's pure geometry and clock, verified against the constants
 * the SVG draws with: lane colors and their fallback, first-appearance lane
 * order, the OSI badge, the client-send direction split, travel endpoints, the
 * comet-trail lag, the wrapping clock, and the broadcast-aware endpoint name.
 * The steps are real FlowStepJson data, not mocks.
 */
import type { FlowStepJson } from "../api";
import { describe, expect, it } from "vitest";
import { fakeTranslate } from "../testUtils";
import {
  clientOriginated,
  clockAt,
  endpointLabel,
  laneColor,
  laneOrder,
  osiBadge,
  travelRange,
  trailFrac,
} from "./FlowCanvas";

function step(lane: string, directionKey: string): FlowStepJson {
  return {
    lane,
    direction: "d",
    direction_key: directionKey,
    label: { key: "l", params: {} },
    detail: { key: "d", params: {} },
  };
}

describe("laneColor", () => {
  it("maps a known lane and falls back for an unknown one", () => {
    expect(laneColor("DNS")).toBe("#a5b4fc");
    expect(laneColor("NOPE")).toBe("#94a3b8");
  });
});

describe("laneOrder", () => {
  it("keeps first-appearance order without duplicates", () => {
    const steps = [step("TCP", "a"), step("DNS", "b"), step("TCP", "c")];
    expect(laneOrder(steps)).toEqual(["TCP", "DNS"]);
  });
});

describe("osiBadge", () => {
  it("builds the badge for a mapped lane and blanks an unmapped one", () => {
    const { t } = fakeTranslate();
    expect(osiBadge("DNS", t)).toBe("L7 osi.layer.7.name");
    expect(osiBadge("ICMP", t)).toBe("L3 osi.layer.3.name");
    expect(osiBadge("NOPE", t)).toBe("");
  });
});

describe("clientOriginated", () => {
  it("counts a client send and a client broadcast as originated", () => {
    expect(clientOriginated("flow.dir.client_to_server")).toBe(true);
    expect(clientOriginated("flow.dir.client_to_broadcast")).toBe(true);
    expect(clientOriginated("flow.dir.server_to_client")).toBe(false);
  });
});

describe("travelRange", () => {
  it("runs left-to-right for a client send and right-to-left otherwise", () => {
    expect(travelRange("flow.dir.client_to_server")).toEqual([130, 810]);
    expect(travelRange("flow.dir.server_to_client")).toEqual([810, 130]);
  });
});

describe("trailFrac", () => {
  it("lags each segment and clamps at zero", () => {
    expect(trailFrac(0.5, 0)).toBeCloseTo(0.46, 6);
    expect(trailFrac(0.5, 1)).toBeCloseTo(0.42, 6);
    expect(trailFrac(0.02, 0)).toBe(0);
  });
});

describe("clockAt", () => {
  it("stands down when there are no steps", () => {
    expect(clockAt(0, 0)).toEqual({ index: 0, within: 0, frac: 0, done: 0 });
    expect(clockAt(5000, -1)).toEqual({ index: 0, within: 0, frac: 0, done: 0 });
  });

  it("advances the index, the within-step ms, and the saturated frac", () => {
    expect(clockAt(0, 3)).toEqual({ index: 0, within: 0, frac: 0, done: 0 });
    expect(clockAt(700, 3)).toEqual({ index: 0, within: 700, frac: 1, done: 1 });
    expect(clockAt(1000, 3)).toEqual({ index: 1, within: 0, frac: 0, done: 1 });
  });

  it("wraps the elapsed clock around the whole flow", () => {
    expect(clockAt(3000, 3)).toEqual({ index: 0, within: 0, frac: 0, done: 0 });
    expect(clockAt(3500, 3)).toEqual({ index: 0, within: 500, frac: 500 / 650, done: 0 });
  });
});

describe("endpointLabel", () => {
  it("names a broadcast peer and defaults to the server", () => {
    const { t } = fakeTranslate();
    expect(endpointLabel([step("DNS", "flow.dir.client_to_broadcast")], t)).toBe(
      "web_flow_endpoint_broadcast",
    );
    expect(endpointLabel([step("DNS", "flow.dir.client_to_server")], t)).toBe("server");
  });
});
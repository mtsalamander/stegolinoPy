/**
 * The target renderer shared by the findings table: a host:port when the
 * finding carries a port, the bare host when it does not. Pure — no i18n.
 */
import type { FindingSummary } from "../api";
import { describe, expect, it } from "vitest";
import { targetLabel } from "./FindingsTable";

function finding(host: string, port: number | null): FindingSummary {
  return {
    module: "banner",
    target: { host, port },
    severity: "high",
    summary: "s",
    key: "k",
    data: {},
    frames: [],
    osi_layer: 4,
  };
}

describe("targetLabel", () => {
  it("joins host and port when present", () => {
    expect(targetLabel(finding("10.0.0.1", 443))).toBe("10.0.0.1:443");
  });

  it("falls back to the bare host when portless", () => {
    expect(targetLabel(finding("10.0.0.1", null))).toBe("10.0.0.1");
  });
});
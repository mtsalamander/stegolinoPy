/**
 * The device-table cell formatters the rows and the graph tooltips share, so a
 * row and its tooltip can never disagree: status text, ascending ports, the
 * latency with its null case, and the interface token with its address-family
 * tag. The inputs are real DeviceInfo data.
 */
import type { DeviceInfo } from "../api";
import { describe, expect, it } from "vitest";
import { fakeTranslate } from "../testUtils";
import {
  deviceIfaceCell,
  deviceLatencyCell,
  devicePortsCell,
  deviceStatusText,
} from "./DevicesTable";

function device(overrides: Partial<DeviceInfo>): DeviceInfo {
  return {
    ip: "192.168.1.10",
    mac: "aa:bb:cc:dd:ee:ff",
    vendor: "",
    ports: [],
    live: true,
    hostname: "",
    latency_ms: null,
    interface: "en0",
    ...overrides,
  };
}

describe("deviceStatusText", () => {
  it("reads live versus ARP-only", () => {
    const { t } = fakeTranslate();
    expect(deviceStatusText(device({}), t)).toBe("devices.status.live");
    expect(deviceStatusText(device({ live: false }), t)).toBe("devices.status.arp");
  });
});

describe("devicePortsCell", () => {
  it("lists the ports ascending and blanks an empty set", () => {
    expect(devicePortsCell(device({ ports: [80, 443, 22] }))).toBe("22, 80, 443");
    expect(devicePortsCell(device({ ports: [] }))).toBe("");
  });
});

describe("deviceLatencyCell", () => {
  it("formats the measured latency and blanks the unmeasured", () => {
    expect(deviceLatencyCell(device({ latency_ms: 12.34 }))).toBe("12.3 ms");
    expect(deviceLatencyCell(device({ latency_ms: 5 }))).toBe("5.0 ms");
    expect(deviceLatencyCell(device({ latency_ms: null }))).toBe("");
  });
});

describe("deviceIfaceCell", () => {
  it("tags the interface with its address family and dashes an empty one", () => {
    expect(deviceIfaceCell(device({ interface: "en0", ip: "192.168.1.10" }))).toBe("en0 · v4");
    expect(deviceIfaceCell(device({ interface: "eth0", ip: "fe80::1" }))).toBe("eth0 · v6");
    expect(deviceIfaceCell(device({ interface: "", ip: "10.0.0.1" }))).toBe("— · v4");
  });
});
/**
 * The CVE merge and the detail-pane field builder, verified against the GUI's
 * own rules: live cve findings first, history rows filling the gaps and
 * deduped live-wins, the port/service text, and the 13-vs-3 field split with
 * its justification notice. The inputs are real FindingSummary/CveHit/CveRow
 * data, not mocks.
 */
import type { CveHit, FindingSummary } from "../api";
import { describe, expect, it } from "vitest";
import { fakeTranslate } from "../testUtils";
import { cveRows, detailFields, portText, type CveRow } from "./CveView";

function finding(module: string, host: string, port: number | null, cve: unknown): FindingSummary {
  return {
    module,
    target: { host, port },
    severity: "high",
    summary: "s",
    key: "k",
    data: { cve },
    frames: [],
    osi_layer: 4,
  };
}

function hit(scanId: number, id: string, host: string, port: number | null): CveHit {
  return {
    scan_id: scanId,
    host,
    port,
    service: "https",
    severity: "high",
    summary: "h",
    product: "p",
    version: "1.0",
    cpe: "cpe:/a:x:y",
    cve: {
      id,
      severity: "high",
      base_score: 7.5,
      published: "2024-01-01",
      last_modified: "2024-02-01",
      status: "P",
      description: "d",
      source: "NVD",
    },
  };
}

describe("cveRows", () => {
  it("excludes non-cve live findings", () => {
    const rows = cveRows([finding("banner", "10.0.0.1", 80, undefined)], []);
    expect(rows).toEqual([]);
  });

  it("maps a live finding that carries a cve record", () => {
    const rows = cveRows(
      [finding("cve", "10.0.0.1", 443, { id: "CVE-1", severity: "high" })],
      [],
    );
    expect(rows).toHaveLength(1);
    expect(rows[0].source).toBe("live");
    expect(rows[0].scanId).toBeNull();
    expect(rows[0].host).toBe("10.0.0.1");
    expect(rows[0].port).toBe(443);
    expect(rows[0].hit?.id).toBe("CVE-1");
  });

  it("fills history gaps and lets a live row win the dedupe", () => {
    const live = [finding("cve", "10.0.0.1", 443, { id: "CVE-1", severity: "high" })];
    const history = [
      hit(7, "CVE-1", "10.0.0.1", 443),
      hit(8, "CVE-2", "10.0.0.2", 80),
    ];
    const rows = cveRows(live, history);
    expect(rows).toHaveLength(2);
    expect(rows[0].source).toBe("live");
    expect(rows[0].key).toBe("CVE-1|10.0.0.1|443");
    expect(rows[1].source).toBe("history");
    expect(rows[1].scanId).toBe(8);
    expect(rows[1].key).toBe("CVE-2|10.0.0.2|80");
  });
});

describe("portText", () => {
  it("names the port and service, or just the service when portless", () => {
    const { t } = fakeTranslate();
    expect(portText(443, "https", t)).toBe("443: https: svc.https");
    expect(portText(null, "", t)).toBe("no_port_target");
  });
});

describe("detailFields", () => {
  const row: CveRow = {
    key: "CVE-1|10.0.0.1|443",
    source: "live",
    scanId: null,
    host: "10.0.0.1",
    port: 443,
    service: "https",
    severity: "high",
    summary: "s",
    product: "nginx",
    version: "1.25",
    cpe: "cpe:/a:nginx:nginx",
    hit: {
      id: "CVE-1",
      severity: "high",
      base_score: 7.5,
      published: "2024-01-01",
      last_modified: "2024-02-01",
      status: "P",
      description: "d",
      source: "NVD",
    },
  };

  it("builds 13 fields with a record and a justification notice", () => {
    const { t } = fakeTranslate();
    const detail = detailFields(row, t);
    expect(detail.fields).toHaveLength(13);
    expect(detail.noticeTitle).toBe("cve.dialog.justification");
    expect(detail.notice).toBe("cve.dialog.justification.text");
  });

  it("builds 3 fields and a no-data notice without a record", () => {
    const { t } = fakeTranslate();
    const detail = detailFields({ ...row, hit: null }, t);
    expect(detail.fields).toHaveLength(3);
    expect(detail.noticeTitle).toBe("cve.dialog.no_data");
    expect(detail.notice).toBe("cve.dialog.no_data_hint");
  });
});
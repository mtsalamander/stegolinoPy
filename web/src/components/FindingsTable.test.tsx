/**
 * Two contracts, one file. The pure target renderer: a host:port when the
 * finding carries a port, the bare host when it does not. And the virtual
 * windowing, exercised through the real component with 2000 synthetic
 * findings: only a bounded slice renders (jsdom's clientHeight of 0 feeds
 * the deterministic 600px fallback viewport), spacer rows carry the
 * skipped geometry, scrolling re-windows, a filter change scrolls back to
 * the top, and a clicked row is reported by its absolute index with the
 * selection highlight surviving inside the window. The i18n table is
 * empty — every assertion is structural, never on localized text.
 */
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { useState } from "react";
import { afterEach, describe, expect, it } from "vitest";
import type { FindingSummary } from "../api";
import { I18nProvider } from "../i18n";
import { fakeResponse, installRoutingFetch } from "../testUtils";
import { ROW_HEIGHT } from "../state/useVirtualRows";
import { FindingsTable, targetLabel, type SortState } from "./FindingsTable";

const realFetch = globalThis.fetch;

const TOTAL = 2000;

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

const FINDINGS: FindingSummary[] = Array.from({ length: TOTAL }, (_, index) => ({
  module: "banner",
  target: { host: "127.0.0.1", port: 80 },
  severity: "high",
  summary: `Finding ${index}`,
  key: `k${index}`,
  data: {},
  frames: [],
  osi_layer: 4,
}));

const SORT: SortState = { key: "module", desc: false };

/**
 * The controlled-input harness the app itself uses: filterText and the
 * selection live in state, so typing into the filter and clicking a row
 * drive the real props.
 */
function Harness({ onSelect }: { onSelect?: (index: number) => void }) {
  const [filterText, setFilterText] = useState("");
  const [selectedIndex, setSelectedIndex] = useState<number | null>(null);
  return (
    <I18nProvider>
      <FindingsTable
        findings={FINDINGS}
        hasJob
        filterText={filterText}
        onFilterText={setFilterText}
        severity={null}
        sort={SORT}
        onSort={() => undefined}
        selectedIndex={selectedIndex}
        onSelect={(index) => {
          setSelectedIndex(index);
          onSelect?.(index);
        }}
      />
    </I18nProvider>
  );
}

afterEach(() => {
  cleanup();
  globalThis.fetch = realFetch;
});

/** Every endpoint 404s: the i18n table stays empty and t() echoes keys. */
function routeEverythingTo404(): void {
  installRoutingFetch(() =>
    fakeResponse(404, {
      error: { key: "not_found", params: {}, message: "not found" },
    }),
  );
}

function dataRows(): HTMLElement[] {
  return Array.from(
    document.querySelectorAll<HTMLElement>('tbody tr:not([aria-hidden="true"])'),
  );
}

function spacers(): HTMLElement[] {
  return Array.from(
    document.querySelectorAll<HTMLElement>('tbody tr[aria-hidden="true"]'),
  );
}

function scrollBox(): HTMLDivElement {
  const box = screen.getByRole("table").parentElement;
  if (box === null) {
    throw new Error("the table has no scroll wrapper");
  }
  return box as HTMLDivElement;
}

function filterInput(): HTMLInputElement {
  const input = document.querySelector<HTMLInputElement>("#findings-filter");
  if (input === null) {
    throw new Error("the filter input is missing");
  }
  return input;
}

function spacerHeight(spacer: HTMLElement): number {
  const cell = spacer.querySelector("td");
  if (cell === null) {
    throw new Error("the spacer row has no cell");
  }
  return Number.parseInt(cell.style.height, 10);
}

describe("targetLabel", () => {
  it("joins host and port when present", () => {
    expect(targetLabel(finding("10.0.0.1", 443))).toBe("10.0.0.1:443");
  });

  it("falls back to the bare host when portless", () => {
    expect(targetLabel(finding("10.0.0.1", null))).toBe("10.0.0.1");
  });
});

describe("FindingsTable windowing", () => {
  it("renders a bounded slice of the 2000-row list", () => {
    routeEverythingTo404();
    render(<Harness />);
    const rows = dataRows();
    expect(rows.length).toBeGreaterThan(0);
    expect(rows.length).toBeLessThan(50);
    const above = spacers();
    expect(above.length).toBe(1); // at the top, only the bottom spacer
    const rendered = rows.length * ROW_HEIGHT;
    expect(rendered + spacerHeight(above[0])).toBe(TOTAL * ROW_HEIGHT);
  });

  it("re-windows on scroll and keeps the summary tooltip", () => {
    routeEverythingTo404();
    render(<Harness />);
    fireEvent.scroll(scrollBox(), { target: { scrollTop: 100 * ROW_HEIGHT } });
    const rows = dataRows();
    // scrollTop 3600px is row 100, minus the five-row overscan.
    expect(rows[0].querySelector('[title="Finding 95"]')).not.toBeNull();
    const above = spacers();
    expect(above.length).toBe(2); // one above the slice, one below
    const rendered = rows.length * ROW_HEIGHT;
    expect(
      spacerHeight(above[0]) + rendered + spacerHeight(above[1]),
    ).toBe(TOTAL * ROW_HEIGHT);
  });

  it("resets the scroll when the filter changes", () => {
    routeEverythingTo404();
    render(<Harness />);
    fireEvent.scroll(scrollBox(), { target: { scrollTop: 100 * ROW_HEIGHT } });
    fireEvent.change(filterInput(), { target: { value: "Finding 1999" } });
    const filtered = dataRows();
    expect(filtered.length).toBe(1);
    expect(filtered[0].textContent).toContain("Finding 1999");
    expect(spacers().length).toBe(0);
    // Clearing the filter restores the full list at the top — the scroll
    // reset, not a coincidence: without it the window still sits at row 95.
    fireEvent.change(filterInput(), { target: { value: "" } });
    const rows = dataRows();
    expect(rows.length).toBeGreaterThan(0);
    expect(rows.length).toBeLessThan(50);
    expect(rows[0].querySelector('[title="Finding 0"]')).not.toBeNull();
    expect(spacers().length).toBe(1);
  });

  it("reports the absolute index and highlights the clicked row", () => {
    routeEverythingTo404();
    const picked: number[] = [];
    render(<Harness onSelect={(index) => picked.push(index)} />);
    fireEvent.scroll(scrollBox(), { target: { scrollTop: 100 * ROW_HEIGHT } });
    fireEvent.click(dataRows()[0]);
    expect(picked).toEqual([95]);
    expect(dataRows()[0].className).toContain("bg-accent-soft");
  });
});
/**
 * The windowing math, pinned without a layout engine: exact windows at the
 * top, middle, and bottom of a list; the overscan clamps at both edges;
 * the empty and small-list cases; the spacer accounting sums to the full
 * list height for every scroll position; and start/end never move
 * backwards as the user scrolls down.
 */
import { describe, expect, it } from "vitest";
import { ROW_HEIGHT, computeWindow } from "./useVirtualRows";

describe("computeWindow", () => {
  it("returns an empty window for an empty list", () => {
    expect(computeWindow(0, 600, 0)).toEqual({
      start: 0,
      end: 0,
      topPad: 0,
      bottomPad: 0,
    });
  });

  it("renders a list shorter than the viewport in full", () => {
    expect(computeWindow(0, 600, 3)).toEqual({
      start: 0,
      end: 3,
      topPad: 0,
      bottomPad: 0,
    });
  });

  it("windows the top of a long list with explicit geometry", () => {
    // rowHeight 20, overscan 2, viewport 100: rows 0-6 fit, nothing above.
    expect(computeWindow(0, 100, 50, 20, 2)).toEqual({
      start: 0,
      end: 7,
      topPad: 0,
      bottomPad: 860,
    });
  });

  it("windows the middle with overscan on both sides", () => {
    expect(computeWindow(200, 100, 50, 20, 2)).toEqual({
      start: 8,
      end: 17,
      topPad: 160,
      bottomPad: 660,
    });
  });

  it("clamps to the bottom of the list", () => {
    // Max scroll for 50x20px rows in a 100px box is 900px.
    expect(computeWindow(900, 100, 50, 20, 2)).toEqual({
      start: 43,
      end: 50,
      topPad: 860,
      bottomPad: 0,
    });
  });

  it("never renders an empty slice when scrolled past the end", () => {
    const win = computeWindow(99999, 100, 50, 20, 2);
    expect(win.start).toBe(49);
    expect(win.end).toBe(50);
    expect(win.bottomPad).toBe(0);
  });

  it("keeps spacers plus slice equal to the full list height", () => {
    for (const rowCount of [0, 1, 3, 100, 2000]) {
      for (const scrollTop of [0, 36, 359, 360, 720, 3240, 99999]) {
        for (const viewport of [0, 360, 600]) {
          const win = computeWindow(scrollTop, viewport, rowCount);
          const rendered = (win.end - win.start) * ROW_HEIGHT;
          expect(win.topPad + rendered + win.bottomPad).toBe(
            rowCount * ROW_HEIGHT,
          );
        }
      }
    }
  });

  it("moves start and end forward monotonically as the user scrolls", () => {
    let lastStart = -1;
    let lastEnd = -1;
    for (let scrollTop = 0; scrollTop <= 3240; scrollTop += 18) {
      const win = computeWindow(scrollTop, 600, 2000);
      expect(win.start).toBeGreaterThanOrEqual(lastStart);
      expect(win.end).toBeGreaterThanOrEqual(lastEnd);
      lastStart = win.start;
      lastEnd = win.end;
    }
  });

  it("keeps the slice inside the list at every scroll position", () => {
    for (let scrollTop = 0; scrollTop <= 99999; scrollTop += 997) {
      const win = computeWindow(scrollTop, 600, 100);
      expect(win.start).toBeGreaterThanOrEqual(0);
      expect(win.start).toBeLessThan(100);
      expect(win.end).toBeGreaterThanOrEqual(win.start);
      expect(win.end).toBeLessThanOrEqual(100);
    }
  });
});
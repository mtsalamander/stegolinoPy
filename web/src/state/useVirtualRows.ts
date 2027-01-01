/**
 * Row windowing for the app's three unbounded tables (findings, devices,
 * CVE hits). Fixed-height rows make the geometry pure arithmetic:
 * computeWindow() maps a scroll offset to the slice to render plus the
 * spacer heights above and below it, so it is testable without a layout
 * engine. The spacers are real <tr>s rather than a transform — a
 * transformed row does not contribute to scrollHeight, so the scrollbar
 * would never appear.
 */
import {
  type RefObject,
  type UIEvent,
  useCallback,
  useEffect,
  useLayoutEffect,
  useState,
} from "react";

/** The fixed rendered row height; the tables pin their rows to h-9. */
export const ROW_HEIGHT = 36;

/** Rows rendered beyond each viewport edge to smooth scrolling. */
const OVERSCAN = 5;

/** The scroll box's height before measurement; jsdom reports clientHeight 0. */
const FALLBACK_VIEWPORT = 600;

export interface VirtualWindow {
  /** First rendered row index, inclusive. */
  start: number;
  /** One past the last rendered row index, exclusive. */
  end: number;
  /** Spacer height above the slice, in px. */
  topPad: number;
  /** Spacer height below the slice, in px. */
  bottomPad: number;
}

export function computeWindow(
  scrollTop: number,
  viewportHeight: number,
  rowCount: number,
  rowHeight: number = ROW_HEIGHT,
  overscan: number = OVERSCAN,
): VirtualWindow {
  if (rowCount <= 0) {
    return { start: 0, end: 0, topPad: 0, bottomPad: 0 };
  }
  const first = Math.max(0, Math.floor(scrollTop / rowHeight) - overscan);
  const start = Math.min(first, rowCount - 1);
  const last = Math.min(
    rowCount,
    Math.ceil((scrollTop + viewportHeight) / rowHeight) + overscan,
  );
  const end = Math.max(start, last);
  return {
    start,
    end,
    topPad: start * rowHeight,
    bottomPad: (rowCount - end) * rowHeight,
  };
}

export interface VirtualRows extends VirtualWindow {
  onScroll: (event: UIEvent<HTMLDivElement>) => void;
}

/**
 * Window `rowCount` fixed-height rows inside the scrollable container
 * behind `containerRef`. `resetKey` scrolls back to the top whenever it
 * changes — the tables pass the filter/sort/severity signature that
 * invalidates the rendered slice.
 */
export function useVirtualRows(
  containerRef: RefObject<HTMLDivElement | null>,
  rowCount: number,
  resetKey: string | null = null,
): VirtualRows {
  const [scrollTop, setScrollTop] = useState(0);
  const [viewportHeight, setViewportHeight] = useState(FALLBACK_VIEWPORT);

  useLayoutEffect(() => {
    const height = containerRef.current?.clientHeight;
    if (height !== undefined && height > 0) {
      setViewportHeight(height);
    }
  }, [containerRef]);

  useEffect(() => {
    containerRef.current?.scrollTo?.(0, 0);
    setScrollTop(0);
  }, [containerRef, resetKey]);

  const onScroll = useCallback((event: UIEvent<HTMLDivElement>) => {
    setScrollTop(event.currentTarget.scrollTop);
  }, []);

  return { ...computeWindow(scrollTop, viewportHeight, rowCount), onScroll };
}
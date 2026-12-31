/**
 * Live subscription to the OS "reduce motion" preference. The mascot's gallop
 * clock and the flow animation each stand down when it is on; the setting can
 * flip while the tab is open, so this listens rather than reading once.
 */
import { useEffect, useState } from "react";

const QUERY = "(prefers-reduced-motion: reduce)";

export function useReducedMotion(): boolean {
  const [reduced, setReduced] = useState(() => window.matchMedia(QUERY).matches);

  useEffect(() => {
    const mq = window.matchMedia(QUERY);
    const onChange = (): void => {
      setReduced(mq.matches);
    };
    mq.addEventListener("change", onChange);
    return () => {
      mq.removeEventListener("change", onChange);
    };
  }, []);

  return reduced;
}
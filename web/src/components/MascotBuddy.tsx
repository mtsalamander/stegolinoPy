/**
 * The header buddy. One cached fetch brings the sprite grids, the palettes and
 * the personality order; the gallop clock runs at the personality's tempo_ms
 * and truly pauses while the tab is hidden. A mood glyph flies once per gallop
 * cycle and the exclaim pops for REACT_TICKS ticks whenever the high-severity
 * count rises. Everything the server serves has a consumer: label_key names the
 * personality in the switch announcement, intro_key is the sprite's hover text.
 */
import { useEffect, useMemo, useRef, useState } from "react";
import { api, type MascotPayload, type MascotPersonality } from "../api";
import { useI18n } from "../i18n";
import { useReducedMotion } from "../state/useReducedMotion";
import { MascotCanvas } from "./MascotCanvas";

const MASCOT_STORAGE_KEY = "stegolinopy.mascot";

/** Ticks the exclaim stays up before the gallop clock retires it. */
const REACT_TICKS = 8;

/** Dwell of the exclaim when the gallop clock stands down under reduce motion. */
const EXCLAIM_MS = 2000;

/** The sprite is 34x12; at 2 it sits comfortably in the brand bar. */
const SCALE = 2;

let cached: Promise<MascotPayload> | null = null;

/** A short-lived glyph above the sprite; the id restarts its animation. */
interface FloatGlyph {
  glyph: string;
  id: number;
}

interface MascotBuddyProps {
  highCount: number;
}

export function MascotBuddy({ highCount }: MascotBuddyProps) {
  const { t } = useI18n();
  const reduced = useReducedMotion();
  const [payload, setPayload] = useState<MascotPayload | null>(null);
  const [stored, setStored] = useState<string | null>(() =>
    localStorage.getItem(MASCOT_STORAGE_KEY),
  );
  const [frame, setFrame] = useState(0);
  const [note, setNote] = useState<FloatGlyph | null>(null);
  const [exclaim, setExclaim] = useState<FloatGlyph | null>(null);
  const [announcement, setAnnouncement] = useState("");
  const [hidden, setHidden] = useState(() => document.hidden);
  const lastHigh = useRef(highCount);
  const tick = useRef(0);
  const noteCount = useRef(0);
  const glyphSeq = useRef(0);
  const exclaimTicks = useRef(0);

  useEffect(() => {
    let alive = true;
    cached ??= api.mascot();
    cached
      .then((res) => {
        if (alive) {
          setPayload(res);
        }
      })
      .catch(() => {
        // Server unreachable: the connection banner already says so, so the
        // brand bar simply stays without a mascot. The cache drops the dead
        // promise so a later mount retries instead of inheriting the failure.
        cached = null;
      });
    return () => {
      alive = false;
    };
  }, []);

  useEffect(() => {
    const onChange = (): void => {
      setHidden(document.hidden);
    };
    document.addEventListener("visibilitychange", onChange);
    return () => {
      document.removeEventListener("visibilitychange", onChange);
    };
  }, []);

  const personality = useMemo<MascotPersonality | null>(() => {
    if (payload === null) {
      return null;
    }
    const wanted = stored === null ? payload.default : stored;
    // A hand-edited localStorage can name a personality this build does not
    // serve; fall back to the server's own default instead of rendering nothing.
    return (
      payload.personalities.find((each) => each.name === wanted) ??
      payload.personalities.find((each) => each.name === payload.default) ??
      null
    );
  }, [payload, stored]);

  useEffect(() => {
    if (personality === null || hidden || reduced) {
      return;
    }
    const id = window.setInterval(() => {
      tick.current += 1;
      const next = tick.current % personality.frames.length;
      setFrame(next);
      if (next === 0) {
        glyphSeq.current += 1;
        setNote({
          glyph: personality.notes[noteCount.current % personality.notes.length],
          id: glyphSeq.current,
        });
        noteCount.current += 1;
      }
      if (exclaimTicks.current > 0) {
        exclaimTicks.current -= 1;
        if (exclaimTicks.current === 0) {
          setExclaim(null);
        }
      }
    }, personality.tempo_ms);
    return () => {
      window.clearInterval(id);
    };
  }, [personality, hidden, reduced]);

  useEffect(() => {
    if (highCount > lastHigh.current && personality !== null) {
      exclaimTicks.current = REACT_TICKS;
      glyphSeq.current += 1;
      setExclaim({ glyph: personality.react, id: glyphSeq.current });
    }
    lastHigh.current = highCount;
  }, [highCount, personality]);

  useEffect(() => {
    if (exclaim === null || !reduced) {
      return;
    }
    // The gallop clock stands down under reduce motion, so a plain timeout
    // retires the glyph; the cleanup covers a newer exclaim or an unmount.
    const id = window.setTimeout(() => setExclaim(null), EXCLAIM_MS);
    return () => {
      window.clearTimeout(id);
    };
  }, [exclaim, reduced]);

  useEffect(() => {
    if (announcement === "") {
      return;
    }
    const id = window.setTimeout(() => {
      setAnnouncement("");
    }, 4000);
    return () => {
      window.clearTimeout(id);
    };
  }, [announcement]);

  if (personality === null || payload === null) {
    return null;
  }

  const onCycle = (): void => {
    const index = payload.personalities.indexOf(personality);
    const next = payload.personalities[(index + 1) % payload.personalities.length];
    setStored(next.name);
    localStorage.setItem(MASCOT_STORAGE_KEY, next.name);
    tick.current = 0;
    noteCount.current = 0;
    setFrame(0);
    setAnnouncement(t("mascot_switched", { name: t(next.label_key) }));
  };

  return (
    <div className="flex items-center gap-2">
      <span role="status" aria-live="polite" className="text-xs text-muted">
        {announcement}
      </span>
      <span className="relative" title={t(personality.intro_key)}>
        <MascotCanvas
          personality={personality}
          palette={payload.palettes.neon}
          frame={frame}
          scale={SCALE}
        />
        {note !== null && (
          <span
            key={note.id}
            className="mascot-note absolute -top-1 right-0 text-xs text-beam"
          >
            {note.glyph}
          </span>
        )}
        {exclaim !== null && (
          <span
            key={exclaim.id}
            className="mascot-exclaim absolute -top-2 left-1/2 text-xs font-semibold whitespace-nowrap text-danger"
          >
            {exclaim.glyph}
          </span>
        )}
      </span>
      <button
        type="button"
        aria-label={t("mascot_cycle")}
        className="rounded-md border border-edge px-2 py-1 text-sm leading-none text-muted hover:border-accent hover:text-accent-bright"
        title={t("help.mascot_cycle")}
        onClick={onCycle}
      >
        🦖
      </button>
    </div>
  );
}
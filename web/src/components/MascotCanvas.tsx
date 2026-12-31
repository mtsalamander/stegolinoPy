/**
 * The mascot sprite on a 2D canvas. Each character-grid row is merged into
 * horizontal runs of one glyph and painted as a single fillRect per run — the
 * same trick gui_mascot.draw() uses on a Tk canvas — so a 34x12 sprite costs
 * a handful of rects instead of 408. "." is transparent and a glyph missing
 * from the palette is skipped, exactly as the GUI's draw() does.
 */
import { useEffect, useRef } from "react";
import type { MascotPersonality } from "../api";

interface MascotCanvasProps {
  personality: MascotPersonality;
  palette: Record<string, string>;
  frame: number;
  scale: number;
}

export function MascotCanvas({ personality, palette, frame, scale }: MascotCanvasProps) {
  const ref = useRef<HTMLCanvasElement>(null);

  useEffect(() => {
    const canvas = ref.current;
    if (canvas === null) {
      return;
    }
    const step = Math.max(1, scale);
    const rows = personality.frames[frame % personality.frames.length];
    const width = personality.size.width * step;
    const height = personality.size.height * step;
    // The backing store tracks the device pixel ratio so the rects stay crisp
    // on a retina display instead of being upscaled from 1x.
    const dpr = window.devicePixelRatio || 1;
    canvas.width = Math.round(width * dpr);
    canvas.height = Math.round(height * dpr);
    canvas.style.width = `${width}px`;
    canvas.style.height = `${height}px`;
    const ctx = canvas.getContext("2d");
    if (ctx === null) {
      return;
    }
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, width, height);
    for (let cy = 0; cy < rows.length; cy++) {
      const row = rows[cy];
      let runGlyph = "";
      let runStart = 0;
      // One sentinel past the row end flushes the final run, as in the GUI.
      for (let cx = 0; cx <= row.length; cx++) {
        const ch = cx < row.length ? row[cx] : ".";
        const glyph = ch !== "." && ch in palette ? ch : "";
        if (glyph === runGlyph) {
          continue;
        }
        if (runGlyph !== "") {
          ctx.fillStyle = palette[runGlyph];
          ctx.fillRect(runStart * step, cy * step, (cx - runStart) * step, step);
        }
        runGlyph = glyph;
        runStart = cx;
      }
    }
  }, [personality, palette, frame, scale]);

  return <canvas ref={ref} aria-hidden="true" />;
}
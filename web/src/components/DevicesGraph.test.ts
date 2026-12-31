/**
 * The ellipse math that places devices around the network cover, verified
 * against the geometry the SVG draws: the first device at 12 o'clock, the rest
 * clockwise, and the minimum radii that keep pills inside a tiny canvas.
 */
import { describe, expect, it } from "vitest";
import { ringPositions } from "./DevicesGraph";

describe("ringPositions", () => {
  it("returns nothing for zero devices", () => {
    expect(ringPositions(0, 940, 520)).toEqual([]);
  });

  it("places a single device at 12 o'clock", () => {
    const [first] = ringPositions(1, 940, 520);
    expect(first.x).toBeCloseTo(470, 6);
    expect(first.y).toBeCloseTo(70, 6);
  });

  it("spaces four devices top, right, bottom, left", () => {
    const ring = ringPositions(4, 940, 520);
    expect(ring).toHaveLength(4);
    expect(ring[0].x).toBeCloseTo(470, 6);
    expect(ring[0].y).toBeCloseTo(70, 6);
    expect(ring[1].x).toBeCloseTo(830, 6);
    expect(ring[1].y).toBeCloseTo(260, 6);
    expect(ring[2].x).toBeCloseTo(470, 6);
    expect(ring[2].y).toBeCloseTo(450, 6);
    expect(ring[3].x).toBeCloseTo(110, 6);
    expect(ring[3].y).toBeCloseTo(260, 6);
  });

  it("floors the radii on a canvas too small for the inset", () => {
    const ring = ringPositions(4, 10, 10);
    expect(ring[0].y).toBeCloseTo(5 - 60, 6);
    expect(ring[1].x).toBeCloseTo(5 + 80, 6);
  });
});
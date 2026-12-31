/**
 * describeApiError renders a failed request the way the GUI does: a keyed
 * ApiError is translated through t (its params coerced — numbers stay numbers,
 * anything else stringifies), a key-less ApiError shows its message verbatim,
 * and anything else falls back to String(err). A recording translate proves the
 * key and the coerced params without loading a real table.
 */
import { describe, expect, it } from "vitest";
import { ApiError } from "./api";
import { describeApiError } from "./i18n";
import { fakeTranslate } from "./testUtils";

describe("describeApiError", () => {
  it("translates a keyed ApiError and coerces its params", () => {
    const { t, calls } = fakeTranslate();
    const err = new ApiError("web_auth_throttled", { seconds: 30, extra: true }, "throttled");
    expect(describeApiError(err, t)).toBe("web_auth_throttled");
    expect(calls).toEqual([{ key: "web_auth_throttled", params: { seconds: 30, extra: "true" } }]);
  });

  it("shows a key-less ApiError's message verbatim", () => {
    const { t, calls } = fakeTranslate();
    const err = new ApiError("", {}, "HTTP 500 Internal Server Error");
    expect(describeApiError(err, t)).toBe("HTTP 500 Internal Server Error");
    expect(calls).toEqual([]);
  });

  it("stringifies a plain Error", () => {
    const { t } = fakeTranslate();
    expect(describeApiError(new Error("boom"), t)).toBe("Error: boom");
  });

  it("stringifies a non-Error value", () => {
    const { t } = fakeTranslate();
    expect(describeApiError("just a string", t)).toBe("just a string");
    expect(describeApiError(42, t)).toBe("42");
  });
});
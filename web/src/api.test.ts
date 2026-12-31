/**
 * The REST client's contract through its public surface: the ApiError shape,
 * the export-URL builders, and the response/error-envelope unwrapping that
 * request()/errorFrom() perform. The fetch boundary is stubbed with a
 * duck-typed Response, so no network is ever touched and the REAL client runs.
 */
import { afterEach, describe, expect, it } from "vitest";
import { api, ApiError, exportUrl, historyExportUrl } from "./api";
import { fakeResponse, installRoutingFetch } from "./testUtils";

const realFetch = globalThis.fetch;

afterEach(() => {
  globalThis.fetch = realFetch;
});

describe("ApiError", () => {
  it("carries the keyed envelope fields", () => {
    const err = new ApiError("web_auth_invalid", { seconds: 30 }, "Wrong password.");
    expect(err).toBeInstanceOf(Error);
    expect(err.name).toBe("ApiError");
    expect(err.key).toBe("web_auth_invalid");
    expect(err.params).toEqual({ seconds: 30 });
    expect(err.message).toBe("Wrong password.");
  });

  it("is an Error subclass", () => {
    expect(new ApiError("", {}, "x")).toBeInstanceOf(Error);
  });
});

describe("export URLs", () => {
  it("encodes the job id and the format", () => {
    expect(exportUrl("job 1", "json")).toBe("/api/scans/job%201/export?format=json");
  });

  it("leaves the numeric scan id bare and encodes the format", () => {
    expect(historyExportUrl(42, "a b")).toBe("/api/history/42/export?format=a%20b");
  });
});

describe("request unwrapping", () => {
  it("returns the parsed body on a 2xx", async () => {
    installRoutingFetch(() => fakeResponse(200, { status: "ok", version: "9.9.9" }));
    await expect(api.health()).resolves.toEqual({ status: "ok", version: "9.9.9" });
  });

  it("throws a keyed ApiError from the error envelope", async () => {
    installRoutingFetch(() =>
      fakeResponse(401, { error: { key: "web_auth_required", params: {}, message: "locked" } }),
    );
    let captured: unknown;
    try {
      await api.health();
    } catch (err) {
      captured = err;
    }
    expect(captured).toBeInstanceOf(ApiError);
    expect((captured as ApiError).key).toBe("web_auth_required");
    expect((captured as ApiError).params).toEqual({});
    expect((captured as ApiError).message).toBe("locked");
  });

  it("falls back to the status line when the body has no error key", async () => {
    installRoutingFetch(() => fakeResponse(500, { detail: "boom" }, "Internal Server Error"));
    let captured: unknown;
    try {
      await api.health();
    } catch (err) {
      captured = err;
    }
    expect(captured).toBeInstanceOf(ApiError);
    expect((captured as ApiError).key).toBe("");
    expect((captured as ApiError).message).toBe("HTTP 500 Internal Server Error");
  });

  it("falls back to the status line when the body is not JSON", async () => {
    installRoutingFetch(() => ({
      ok: false,
      status: 502,
      statusText: "Bad Gateway",
      json: async () => {
        throw new Error("not json");
      },
    } as unknown as Response));
    let captured: unknown;
    try {
      await api.health();
    } catch (err) {
      captured = err;
    }
    expect(captured).toBeInstanceOf(ApiError);
    expect((captured as ApiError).key).toBe("");
    expect((captured as ApiError).message).toBe("HTTP 502 Bad Gateway");
  });
});

describe("auth calls", () => {
  it("login POSTs the password and resolves the session status", async () => {
    const calls = installRoutingFetch(() => fakeResponse(200, { authenticated: true }));
    await expect(api.login("secret")).resolves.toEqual({ authenticated: true });
    expect(calls).toHaveLength(1);
    expect(calls[0].url).toBe("/api/auth/login");
    expect(calls[0].init?.method).toBe("POST");
    expect(calls[0].init?.body).toBe(JSON.stringify({ password: "secret" }));
  });

  it("session rejects on a locked server", async () => {
    installRoutingFetch(() =>
      fakeResponse(401, { error: { key: "web_auth_required", params: {}, message: "locked" } }),
    );
    let captured: unknown;
    try {
      await api.session();
    } catch (err) {
      captured = err;
    }
    expect(captured).toBeInstanceOf(ApiError);
    expect((captured as ApiError).key).toBe("web_auth_required");
  });

  it("logout POSTs and reads no body on success", async () => {
    const calls = installRoutingFetch(() => fakeResponse(204, null));
    await expect(api.logout()).resolves.toBeUndefined();
    expect(calls).toHaveLength(1);
    expect(calls[0].url).toBe("/api/auth/logout");
    expect(calls[0].init?.method).toBe("POST");
  });
});
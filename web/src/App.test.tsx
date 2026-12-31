/**
 * The auth gate's state machine, driven through the real App: a session probe
 * that never settles holds the "checking" copy, a 401 swaps the panes for the
 * login dialog and hides the sign-out button, and a 200 reveals the panes and
 * the sign-out button. The listScans boot probe is gated on auth, so with an
 * empty job list the scan hook never opens a WebSocket and the gate is the only
 * async surface. Everything the app fetches is routed; anything unexpected 404s.
 */
import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, beforeAll, describe, expect, it } from "vitest";
import App from "./App";
import { I18nProvider } from "./i18n";
import { fakeResponse, installRoutingFetch, shimMatchMedia } from "./testUtils";

const realFetch = globalThis.fetch;

const TRANSLATIONS: Record<string, string> = {
  web_auth_checking: "Checking sign-in…",
  web_auth_title: "Authentication required",
  web_auth_logout: "Sign out",
  start_scan: "Start Scan",
};

beforeAll(() => {
  shimMatchMedia();
});

afterEach(() => {
  cleanup();
  globalThis.fetch = realFetch;
});

function routeApp(session: Response | Promise<Response>): void {
  installRoutingFetch((url) => {
    if (url === "/api/health") {
      return fakeResponse(200, { status: "ok", version: "0.4.0" });
    }
    if (url === "/api/auth/session") {
      return session;
    }
    if (url === "/api/i18n") {
      return fakeResponse(200, { languages: [{ code: "en", name: "English" }] });
    }
    if (url === "/api/i18n/en") {
      return fakeResponse(200, { code: "en", name: "English", translations: TRANSLATIONS });
    }
    if (url === "/api/scans") {
      return fakeResponse(200, { jobs: [] });
    }
    if (url === "/api/modules") {
      return fakeResponse(200, {
        modules: [],
        limits: {
          timeout_min: 0.1,
          timeout_max: 300,
          concurrency_min: 1,
          concurrency_max: 64,
          concurrency_default: 8,
        },
      });
    }
    if (url === "/api/mascot") {
      return fakeResponse(500, { error: { key: "boom", params: {}, message: "boom" } });
    }
    return fakeResponse(404, { error: { key: "not_found", params: {}, message: "not found" } });
  });
}

describe("App auth gate", () => {
  it("holds the checking copy while the session probe is unresolved", async () => {
    routeApp(new Promise<Response>(() => undefined));
    render(
      <I18nProvider>
        <App />
      </I18nProvider>,
    );
    expect(await screen.findByText("Checking sign-in…")).toBeDefined();
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(screen.queryByRole("button", { name: "Sign out" })).toBeNull();
  });

  it("swaps in the login dialog on a 401 and hides the panes", async () => {
    routeApp(
      fakeResponse(401, { error: { key: "web_auth_required", params: {}, message: "locked" } }),
    );
    render(
      <I18nProvider>
        <App />
      </I18nProvider>,
    );
    expect(await screen.findByRole("dialog")).toBeDefined();
    expect(screen.queryByRole("button", { name: "Sign out" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Start Scan" })).toBeNull();
  });

  it("reveals the panes and the sign-out button on a 200", async () => {
    routeApp(fakeResponse(200, { authenticated: true }));
    render(
      <I18nProvider>
        <App />
      </I18nProvider>,
    );
    expect(await screen.findByRole("button", { name: "Sign out" })).toBeDefined();
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(await screen.findByRole("button", { name: "Start Scan" })).toBeDefined();
  });
});
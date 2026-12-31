/**
 * Shared scaffolding for the vitest suite. Nothing here mocks the unit under
 * test: fakeResponse stands in for the fetch boundary (a duck-typed Response
 * carrying only what request()/errorFrom() read), fakeTranslate is a recording
 * stand-in for the i18n table, shimMatchMedia supplies the one DOM API jsdom
 * lacks, and installRoutingFetch maps URLs to canned responses so the REAL
 * client and components run against a deterministic, network-free backend.
 */
import type { Translate } from "./i18n";

/** A minimal Response stand-in carrying just what request()/errorFrom() read. */
export function fakeResponse(status: number, body: unknown, statusText = ""): Response {
  return {
    ok: status >= 200 && status < 300,
    status,
    statusText,
    json: async () => body,
  } as unknown as Response;
}

export interface TranslateCall {
  key: string;
  params?: Record<string, string | number>;
}

/** A translate that echoes the key back and records every call. */
export function fakeTranslate(): { t: Translate; calls: TranslateCall[] } {
  const calls: TranslateCall[] = [];
  const t: Translate = (key, params) => {
    calls.push({ key, params });
    return key;
  };
  return { t, calls };
}

export interface FetchCall {
  url: string;
  init?: RequestInit;
}

/**
 * Replace globalThis.fetch with a router that records each call and answers
 * with whatever `routes` returns for the URL — a Response, or a promise that
 * may never settle (the auth gate's "checking" state). Returns the call log.
 */
export function installRoutingFetch(
  routes: (url: string) => Response | Promise<Response>,
): FetchCall[] {
  const calls: FetchCall[] = [];
  const stub: typeof fetch = async (input, init) => {
    const url = typeof input === "string" ? input : String(input);
    calls.push({ url, init });
    return routes(url);
  };
  globalThis.fetch = stub;
  return calls;
}

/**
 * Install a matchMedia shim when the environment lacks one. jsdom does not
 * implement matchMedia, but useReducedMotion reads it on every render, so the
 * component tests need it. Idempotent: a real implementation is left alone.
 */
export function shimMatchMedia(): void {
  const probe = window as unknown as { matchMedia?: unknown };
  if (typeof probe.matchMedia === "function") {
    return;
  }
  Object.defineProperty(window, "matchMedia", {
    writable: true,
    configurable: true,
    value: (query: string): MediaQueryList =>
      ({
        matches: false,
        media: query,
        onchange: null,
        addListener: () => {},
        removeListener: () => {},
        addEventListener: () => {},
        removeEventListener: () => {},
        dispatchEvent: () => false,
      }) as unknown as MediaQueryList,
  });
}
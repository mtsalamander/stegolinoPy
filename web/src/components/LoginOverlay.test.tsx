/**
 * The login gate's behavior through the real component: it renders a labelled
 * password dialog, a correct password calls onUnlocked and POSTs to the auth
 * endpoint, and a keyed rejection surfaces the translated error while re-
 * enabling the input. The i18n table is loaded (a findBy* on the mapped title)
 * before submitting, so the error string is the translation, not the raw key.
 */
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { I18nProvider } from "../i18n";
import { LoginOverlay } from "./LoginOverlay";
import { fakeResponse, installRoutingFetch } from "../testUtils";

const realFetch = globalThis.fetch;

const TRANSLATIONS: Record<string, string> = {
  web_auth_title: "Authentication required",
  web_auth_prompt: "This server is password-protected. Enter the password to continue.",
  web_auth_password: "Password",
  web_auth_submit: "Sign in",
  web_auth_invalid: "Wrong password.",
};

afterEach(() => {
  cleanup();
  globalThis.fetch = realFetch;
});

function routeAuth(loginStatus: number, loginBody: unknown): void {
  installRoutingFetch((url) => {
    if (url === "/api/i18n") {
      return fakeResponse(200, { languages: [{ code: "en", name: "English" }] });
    }
    if (url === "/api/i18n/en") {
      return fakeResponse(200, { code: "en", name: "English", translations: TRANSLATIONS });
    }
    if (url === "/api/auth/login") {
      return fakeResponse(loginStatus, loginBody);
    }
    return fakeResponse(404, { error: { key: "not_found", params: {}, message: "not found" } });
  });
}

describe("LoginOverlay", () => {
  it("renders the dialog, the prompt, and the submit button", async () => {
    routeAuth(401, { error: { key: "web_auth_invalid", params: {}, message: "Wrong password." } });
    render(
      <I18nProvider>
        <LoginOverlay onUnlocked={() => undefined} />
      </I18nProvider>,
    );
    expect(await screen.findByText("Authentication required")).toBeDefined();
    expect(screen.getByLabelText("Password")).toBeDefined();
    expect(screen.getByRole("button", { name: "Sign in" })).toBeDefined();
  });

  it("calls onUnlocked and POSTs the password on success", async () => {
    const calls = installRoutingFetch((url) => {
      if (url === "/api/i18n") {
        return fakeResponse(200, { languages: [{ code: "en", name: "English" }] });
      }
      if (url === "/api/i18n/en") {
        return fakeResponse(200, { code: "en", name: "English", translations: TRANSLATIONS });
      }
      if (url === "/api/auth/login") {
        return fakeResponse(200, { authenticated: true });
      }
      return fakeResponse(404, { error: { key: "not_found", params: {}, message: "not found" } });
    });
    let unlocked = false;
    render(
      <I18nProvider>
        <LoginOverlay onUnlocked={() => {
          unlocked = true;
        }} />
      </I18nProvider>,
    );
    await screen.findByText("Authentication required");
    const input = screen.getByLabelText("Password") as HTMLInputElement;
    fireEvent.change(input, { target: { value: "secret" } });
    fireEvent.submit(input.form!);
    await waitFor(() => {
      expect(unlocked).toBe(true);
    });
    const login = calls.find((call) => call.url === "/api/auth/login");
    expect(login?.init?.body).toBe(JSON.stringify({ password: "secret" }));
  });

  it("surfaces a keyed error and re-enables the input on rejection", async () => {
    routeAuth(401, { error: { key: "web_auth_invalid", params: {}, message: "Wrong password." } });
    let unlocked = false;
    render(
      <I18nProvider>
        <LoginOverlay onUnlocked={() => {
          unlocked = true;
        }} />
      </I18nProvider>,
    );
    await screen.findByText("Authentication required");
    const input = screen.getByLabelText("Password") as HTMLInputElement;
    fireEvent.change(input, { target: { value: "nope" } });
    fireEvent.submit(input.form!);
    expect(await screen.findByText("Wrong password.")).toBeDefined();
    expect(unlocked).toBe(false);
    expect(input.disabled).toBe(false);
  });
});
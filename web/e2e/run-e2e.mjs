/**
 * The dependency-free end-to-end suite for the served web app.
 *
 * What it is for:
 *   Proves the built SPA actually works as served by the real server to a
 *   real browser — not merely that components behave under jsdom. It spawns
 *   the FastAPI server on a throwaway port with a throwaway history DB,
 *   drives headless Chrome over the DevTools Protocol, and walks the five
 *   user-facing flows: the auth gate, the five tabs, theme persistence
 *   across a reload, the self-test round trip, and logout.
 *
 * Flow:
 *   Resolve the toolchain (Python, Chrome) -> spawn the server -> seed one
 *   history record through the app's own import endpoint -> spawn headless
 *   Chrome -> connect over CDP -> run the scenarios against the served DOM
 *   -> tear everything down in finally (sockets, processes, temp dir).
 *
 * Scope:
 *   A structural smoke suite — the contract a real browser and a real
 *   server add on top of vitest (jsdom) and the pytest backend tests. Every
 *   assertion is DOM-structural and locale-independent; no localized text is
 *   ever asserted. Behavior-heavy checks stay where they are faster and
 *   richer; this file only adds what those two cannot see.
 */
import { spawn, spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { connect } from "./cdp.mjs";

const HERE = dirname(fileURLToPath(import.meta.url)); // <repo>/web/e2e
const REPO = dirname(dirname(HERE)); // <repo>

// The spawned server's password gate — a throwaway, never a real one.
const PASSWORD = "e2e-test-pw";

// One synthetic record shaped like real module output (modules/cve.py), so
// the seeded history gives the history tab its checkbox row and the CVE tab
// its first data row. It enters through the app's own import endpoint — a
// fixture through the front door, not a mock: the real parser, the real
// store, the real API.
const SEED_REPORT = {
  targets: [{ host: "127.0.0.1", port: 80 }],
  findings: [
    {
      module: "cve",
      target: { host: "127.0.0.1", port: 80 },
      severity: "high",
      summary: "E2E fixture: seeded CVE record",
      key: "cve:CVE-2024-1234",
      data: {
        cve: { id: "CVE-2024-1234", severity: "high", base_score: 7.5 },
        product: "fixture",
        version: "1.0",
      },
    },
  ],
};

const DIALOG = '[role="dialog"]';
const PASSWORD_INPUT = `${DIALOG} input[type="password"]`;
const SUBMIT = `${DIALOG} button[type="submit"]`;

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/** Hard-fail before any side effect exists — the guards in main(). */
function fail(message) {
  console.error(`e2e: ${message}`);
  process.exit(1);
}

function resolvePython() {
  if (process.env.STEGOLINOPY_PYTHON !== undefined) {
    return process.env.STEGOLINOPY_PYTHON;
  }
  const venv = join(REPO, ".venv", "bin", "python");
  return existsSync(venv) ? venv : "python3";
}

function resolveChrome() {
  const override = process.env.STEGOLINOPY_E2E_CHROME;
  if (override !== undefined) {
    if (!existsSync(override)) {
      fail(`STEGOLINOPY_E2E_CHROME points at a missing file: ${override}`);
    }
    return override;
  }
  const mac = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
  if (existsSync(mac)) {
    return mac;
  }
  for (const name of ["google-chrome", "google-chrome-stable", "chromium"]) {
    if (spawnSync(name, ["--version"], { stdio: "ignore" }).status === 0) {
      return name;
    }
  }
  return null;
}

async function freePort() {
  const probe = createServer();
  await new Promise((resolve) => probe.listen(0, "127.0.0.1", resolve));
  const { port } = probe.address();
  await new Promise((resolve) => probe.close(resolve));
  return port;
}

/**
 * Stop a spawned child — SIGTERM to its whole process group, SIGKILL if it
 * does not go down. detached:true makes the child its own group leader, so
 * Chrome's helper processes die with it instead of outliving the run.
 */
async function stop(child) {
  if (child === null || child.exitCode !== null || child.pid === undefined) {
    return;
  }
  const exited = new Promise((resolve) => child.once("exit", resolve));
  const signal = (sig) => {
    try {
      process.kill(-child.pid, sig);
    } catch {
      try {
        child.kill(sig);
      } catch {
        // already gone — nothing left to stop
      }
    }
  };
  signal("SIGTERM");
  await Promise.race([exited, sleep(2000)]);
  if (child.exitCode === null) {
    signal("SIGKILL");
  }
}

function spawnServer(tmp, port) {
  const state = { exited: null, spawnError: null, log: [] };
  const child = spawn(
    resolvePython(),
    ["-m", "stegolinopy.web", "--host", "127.0.0.1", "--port", String(port)],
    {
      cwd: REPO,
      detached: true,
      env: {
        ...process.env,
        // Always exercise the working tree, whatever the venv's install mode.
        PYTHONPATH: join(REPO, "src"),
        STEGOLINOPYPY_WEB_PASSWORD: PASSWORD,
        STEGOLINOPYPY_HISTORY_DB: join(tmp, "history.db"),
        STEGOLINOPYPY_PROFILES: join(tmp, "profiles.json"),
      },
      stdio: ["ignore", "pipe", "pipe"],
    },
  );
  child.on("error", (err) => {
    state.spawnError = err;
    state.log.push(`the server could not be spawned: ${err.message}\n`);
  });
  child.on("exit", (code) => {
    state.exited = code;
  });
  for (const stream of [child.stdout, child.stderr]) {
    stream.on("data", (chunk) => state.log.push(String(chunk)));
  }
  return { child, state };
}

async function waitForHealth(base, state) {
  const deadline = Date.now() + 15_000;
  for (;;) {
    if (state.spawnError !== null) {
      throw new Error(`the server could not be started: ${state.spawnError.message}`);
    }
    if (state.exited !== null) {
      throw new Error(
        `the server exited (code ${state.exited}) before becoming healthy:\n${state.log.join("")}`,
      );
    }
    try {
      const res = await fetch(`${base}/api/health`);
      if (res.status === 200) {
        return;
      }
    } catch {
      // not listening yet
    }
    if (Date.now() >= deadline) {
      throw new Error(
        `the server did not become healthy within 15 s:\n${state.log.join("")}`,
      );
    }
    await sleep(150);
  }
}

/** Login over REST, then import the fixture — the app's own front door. */
async function seedHistory(base) {
  const login = await fetch(`${base}/api/auth/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ password: PASSWORD }),
  });
  if (login.status !== 200) {
    throw new Error(`the seed login failed with status ${login.status}`);
  }
  const cookie = (login.headers.getSetCookie()[0] ?? "").split(";")[0];
  if (cookie === "") {
    throw new Error("the seed login returned no session cookie");
  }
  const imported = await fetch(`${base}/api/import/json`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Cookie: cookie },
    body: JSON.stringify(SEED_REPORT),
  });
  if (imported.status !== 201) {
    throw new Error(
      `the seed import failed with status ${imported.status}: ${(await imported.text()).trim()}`,
    );
  }
}

async function connectToPage(dbgPort, chromeState) {
  const deadline = Date.now() + 10_000;
  for (;;) {
    if (chromeState.error !== null) {
      throw new Error(`headless Chrome could not be spawned: ${chromeState.error.message}`);
    }
    try {
      const res = await fetch(`http://127.0.0.1:${dbgPort}/json/list`);
      const page = (await res.json()).find((target) => target.type === "page");
      if (page !== undefined) {
        return connect(page.webSocketDebuggerUrl);
      }
    } catch {
      // the debug endpoint is not up yet
    }
    if (Date.now() >= deadline) {
      throw new Error("headless Chrome did not expose a page target within 10 s");
    }
    await sleep(150);
  }
}

// The auth flow legitimately produces these 401s: the boot session probe
// and the header mascot probe run before login, the wrong-password attempt
// is scenario 1's own input, and the post-logout re-probe closes scenario
// 5. Every other network error — a 5xx, a connection failure, a 401 on an
// authenticated endpoint — is a real failure and still fails the run.
const EXPECTED_AUTH_401_PATHS = new Set([
  "/api/auth/session",
  "/api/auth/login",
  "/api/mascot",
]);

function isExpectedAuth401(entry) {
  if (
    entry.source !== "network" ||
    typeof entry.text !== "string" ||
    !entry.text.includes("401") ||
    typeof entry.url !== "string"
  ) {
    return false;
  }
  try {
    return EXPECTED_AUTH_401_PATHS.has(new URL(entry.url).pathname);
  } catch {
    return false;
  }
}

/**
 * Any page-side error is a run failure — the suite never shrugs at one —
 * except the auth flow's designed 401s (isExpectedAuth401 above).
 */
function watchConsoleErrors(cdp, consoleErrors) {
  cdp.on("Runtime.exceptionThrown", (params) => {
    const details = params.exceptionDetails ?? {};
    consoleErrors.push(
      details.exception?.description ?? details.text ?? "uncaught page exception",
    );
  });
  cdp.on("Log.entryAdded", (params) => {
    const entry = params.entry ?? {};
    if (entry.level !== "error" || isExpectedAuth401(entry)) {
      return;
    }
    const url = entry.url === undefined ? "" : ` (${entry.url})`;
    consoleErrors.push(`${entry.source}${url}: ${entry.text}`);
  });
  cdp.on("Runtime.consoleAPICalled", (params) => {
    if (params.type === "error") {
      const text = (params.args ?? [])
        .map((arg) => arg.description ?? arg.value)
        .join(" ");
      consoleErrors.push(text === "" ? "console.error()" : text);
    }
  });
}

async function evaluate(cdp, expression) {
  const res = await cdp.send("Runtime.evaluate", {
    expression,
    returnByValue: true,
  });
  if (res.exceptionDetails !== undefined) {
    const details = res.exceptionDetails;
    throw new Error(
      `page evaluation failed: ${details.exception?.description ?? details.text}`,
    );
  }
  return res.result?.value;
}

/**
 * Poll an expression until it is truthy. Evaluation errors are tolerated
 * while polling — a reload destroys the execution context mid-flight — and
 * surfaced only if the deadline expires with one still in hand.
 */
async function waitFor(cdp, expression, { timeoutMs = 8000, label } = {}) {
  const deadline = Date.now() + timeoutMs;
  let lastError = null;
  for (;;) {
    try {
      if (await evaluate(cdp, expression)) {
        return;
      }
      lastError = null;
    } catch (err) {
      lastError = err;
    }
    if (Date.now() >= deadline) {
      const hint = lastError === null ? "" : ` (last error: ${lastError.message})`;
      throw new Error(
        `timed out after ${timeoutMs} ms: ${label ?? expression}${hint}`,
      );
    }
    await sleep(100);
  }
}

/** Click a selector; a missing element throws with the selector named. */
const click = (cdp, selector) =>
  evaluate(
    cdp,
    `(() => {
      const el = document.querySelector(${JSON.stringify(selector)});
      if (el === null) {
        throw new Error(${JSON.stringify(`no element matches ${selector}`)});
      }
      el.click();
      return true;
    })()`,
  );

/** Click the nav button at index (the tabs are plain buttons, in order). */
const clickNav = (cdp, index) =>
  evaluate(
    cdp,
    `(() => {
      const buttons = document.querySelectorAll("nav button");
      if (buttons.length <= ${index}) {
        throw new Error("the nav has no button at index ${index}");
      }
      buttons[${index}].click();
      return true;
    })()`,
  );

/** Type into a React controlled input via the native value setter. */
const typeInto = (cdp, selector, value) =>
  evaluate(
    cdp,
    `(() => {
      const el = document.querySelector(${JSON.stringify(selector)});
      if (el === null) {
        throw new Error(${JSON.stringify(`no element matches ${selector}`)});
      }
      // React tracks the value on the element; the native setter is what
      // makes the controlled component see the change.
      const set = Object.getOwnPropertyDescriptor(
        HTMLInputElement.prototype,
        "value",
      ).set;
      set.call(el, ${JSON.stringify(value)});
      el.dispatchEvent(new Event("input", { bubbles: true }));
      return true;
    })()`,
  );

const SCENARIOS = [
  [
    "auth gate: a wrong password is rejected, the right one unlocks",
    async ({ cdp, base }) => {
      await cdp.send("Page.navigate", { url: `${base}/` });
      await waitFor(cdp, `document.querySelector('${DIALOG}') !== null`, {
        label: "the login dialog",
      });
      await typeInto(cdp, PASSWORD_INPUT, "not-the-password");
      await click(cdp, SUBMIT);
      await waitFor(
        cdp,
        `document.querySelector('${DIALOG} p.text-danger') !== null`,
        { label: "the wrong-password error" },
      );
      await typeInto(cdp, PASSWORD_INPUT, PASSWORD);
      await click(cdp, SUBMIT);
      await waitFor(
        cdp,
        `document.querySelector('${DIALOG}') === null && document.querySelector("#findings-filter") !== null`,
        { label: "the dialog gone and the scan view up" },
      );
    },
  ],
  [
    "tabs: all five render, and the CVE row is exactly 36px",
    async ({ cdp }) => {
      const navCount = await evaluate(
        cdp,
        `document.querySelectorAll("nav button").length`,
      );
      if (navCount !== 5) {
        throw new Error(`the nav has ${navCount} buttons, expected 5`);
      }
      await clickNav(cdp, 0);
      await waitFor(cdp, `document.querySelector("#findings-filter") !== null`, {
        label: "the scan tab",
      });
      await clickNav(cdp, 1);
      await waitFor(
        cdp,
        `document.querySelector("form button[type=submit]") !== null`,
        { label: "the devices tab" },
      );
      await clickNav(cdp, 2);
      await waitFor(
        cdp,
        `document.querySelectorAll("button[aria-pressed]").length === 4`,
        { label: "the cve tab severity filters" },
      );
      await waitFor(
        cdp,
        `document.querySelector("tbody tr:not([aria-hidden='true'])") !== null`,
        { label: "the seeded cve row" },
      );
      const height = await evaluate(
        cdp,
        `document.querySelector("tbody tr:not([aria-hidden='true'])").getBoundingClientRect().height`,
      );
      if (height !== 36) {
        throw new Error(`the cve row is ${height}px tall, expected exactly 36`);
      }
      await clickNav(cdp, 3);
      await waitFor(cdp, `document.querySelector("svg[viewBox]") !== null`, {
        label: "the flow tab svg",
      });
      await clickNav(cdp, 4);
      await waitFor(
        cdp,
        `document.querySelector('table input[type="checkbox"]') !== null`,
        { label: "the history tab checkbox" },
      );
    },
  ],
  [
    "theme: the toggle persists across a reload",
    async ({ cdp }) => {
      await click(cdp, "#theme-toggle");
      const stored = await evaluate(
        cdp,
        `localStorage.getItem("stegolinopy.theme")`,
      );
      if (stored !== "light") {
        throw new Error(
          `localStorage holds ${JSON.stringify(stored)}, expected "light"`,
        );
      }
      const mirrored = await evaluate(
        cdp,
        `document.documentElement.dataset.theme`,
      );
      if (mirrored !== "light") {
        throw new Error(
          `data-theme is ${JSON.stringify(mirrored)}, expected "light"`,
        );
      }
      await cdp.send("Page.reload");
      await waitFor(
        cdp,
        `document.querySelector("#findings-filter") !== null`,
        { label: "the scan view after the reload" },
      );
      const after = await evaluate(
        cdp,
        `document.documentElement.dataset.theme`,
      );
      if (after !== "light") {
        throw new Error(
          `data-theme after the reload is ${JSON.stringify(after)}, expected "light"`,
        );
      }
    },
  ],
  [
    "self-test: the probe runs and reports through the banner",
    async ({ cdp }) => {
      // Start from the scan tab no matter where the previous scenario ended.
      await clickNav(cdp, 0);
      await waitFor(
        cdp,
        `(() => {
          const btn = document.querySelector("#scan-selftest");
          return btn !== null && !btn.disabled;
        })()`,
        { label: "the self-test button enabled" },
      );
      await click(cdp, "#scan-selftest");
      await waitFor(
        cdp,
        `(() => {
          const btn = document.querySelector("#scan-selftest");
          return (
            btn !== null &&
            !btn.disabled &&
            document.querySelector("form p") !== null
          );
        })()`,
        { label: "the self-test banner", timeoutMs: 15_000 },
      );
    },
  ],
  [
    "logout: the gate returns once the session is cleared",
    async ({ cdp }) => {
      await click(cdp, "#web-logout");
      await waitFor(cdp, `document.querySelector('${DIALOG}') !== null`, {
        label: "the login dialog after logout",
      });
    },
  ],
];

async function main() {
  if (typeof WebSocket !== "function") {
    fail(
      `the E2E suite needs Node 22.4+ (a global WebSocket); this is ${process.version}`,
    );
  }
  const chromePath = resolveChrome();
  if (chromePath === null) {
    fail(
      "no Chrome/Chromium binary found — install Google Chrome, " +
        "or point STEGOLINOPY_E2E_CHROME at one",
    );
  }

  const tmp = mkdtempSync(join(tmpdir(), "stegolinopy-e2e-"));
  let server = null;
  let chrome = null;
  let cdp = null;
  const chromeState = { error: null };
  const consoleErrors = [];
  let passed = 0;
  let failed = 0;
  try {
    const port = await freePort();
    const dbgPort = await freePort();
    const spawned = spawnServer(tmp, port);
    server = spawned.child;
    const base = `http://127.0.0.1:${port}`;
    await waitForHealth(base, spawned.state);
    await seedHistory(base);
    console.log(`e2e: server up on ${base}, history seeded through the import API`);

    chrome = spawn(
      chromePath,
      [
        "--headless=new",
        "--disable-gpu",
        "--no-first-run",
        "--no-default-browser-check",
        `--remote-debugging-port=${dbgPort}`,
        "--remote-allow-origins=*",
        `--user-data-dir=${join(tmp, "profile")}`,
        "about:blank",
      ],
      { detached: true, stdio: "ignore" },
    );
    chrome.on("error", (err) => {
      chromeState.error = err;
    });
    cdp = await connectToPage(dbgPort, chromeState);
    await cdp.send("Page.enable");
    await cdp.send("Runtime.enable");
    await cdp.send("Log.enable");
    watchConsoleErrors(cdp, consoleErrors);
    console.log("e2e: headless Chrome connected — running the scenarios");

    for (const [name, scenario] of SCENARIOS) {
      try {
        await scenario({ cdp, base });
        passed += 1;
        console.log(`  ok   ${name}`);
      } catch (err) {
        failed += 1;
        console.log(`  FAIL ${name}: ${err.message}`);
      }
    }
  } finally {
    if (cdp !== null) {
      cdp.close();
    }
    await stop(server);
    await stop(chrome);
    rmSync(tmp, { recursive: true, force: true });
  }

  if (consoleErrors.length > 0) {
    console.log(
      `  FAIL the console stayed clean — ${consoleErrors.length} error(s):`,
    );
    for (const entry of consoleErrors) {
      console.log(`       ${entry}`);
    }
    failed += 1;
  }
  if (failed > 0) {
    console.log(`e2e: ${failed} failure(s), ${passed} scenario(s) passed`);
    process.exitCode = 1;
  } else {
    console.log(`e2e: all ${passed} scenarios passed, console clean`);
  }
}

main().catch((err) => {
  console.error(`e2e: ${err instanceof Error ? err.message : String(err)}`);
  process.exitCode = 1;
});
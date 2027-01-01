# Web App — Architecture & Reference

Last updated: 2027-01-01 15:25

> **Private experimentation.** stegolinopy is a personal project for exploring Python's networking capabilities (stdlib core, optional extras). Use it solely on networks you own or are authorized to test.

A local browser UI over the same Tk-free scan engine as the CLI and the tkinter GUI — which keeps running in parallel, untouched. The SPA has five tabs — Scan (inputs, live progress and findings, the findings table and detail drawer, exports), Devices (live discovery graph and table), CVE (recorded NVD hits), Flow (protocol-step animation), and History (recorded runs, origin, import, export, diff, delete) — plus a cycling header mascot and a light/dark theme toggle, all in EN/DE/FR. JSON/PCAP import and json/csv/html export controls live in the History tab — which tags every recorded run with its origin, scan or import — while the Scan tab carries the built-in self-test button and the pipeline-stage strip animates live during a run. The big picture lives in the [README](../README.md); this document is the web app's own reference.

## Contents

- [Architecture](#architecture)
- [Running it](#running-it)
- [Security notes](#security-notes)
- [REST API](#rest-api)
- [WebSocket feed](#websocket-feed)
- [Docker](#docker)
- [Contributing to the frontend](#contributing-to-the-frontend)

## Architecture

```
┌─ tkinter GUI (unchanged) ─┐   ┌─ web/ SPA (React) ──────────────┐
│  ScanRunner, tr(), ...    │   │  fetch REST + WebSocket feed    │
└───────────┬───────────────┘   └───────────┬─────────────────────┘
            │                               │
            ▼                               ▼
   ┌─────────────────────────────────────────────────────┐
   │ shared, Tk-free engine: ScanRunner · ScanContext ·  │
   │ parse_targets · RestrictionPolicy · HistoryStore ·  │
   │ ProfileStore · output/* · parser.py · i18n tables   │
   └─────────────────────────────────────────────────────┘
```

- **Backend** (`src/stegolinopy/web/`, FastAPI + uvicorn behind the `[web]` extra): scans run as `asyncio.Task`s on uvicorn's own loop — no worker thread, no queue bridge. `JobManager` (max 4 concurrent jobs) owns the job lifecycle; a `_LiveModule` wrapper captures per-probe findings and timing and publishes them into bounded per-subscriber `asyncio.Queue`s (drop + debug-log on overflow — the authoritative state is always re-fetchable over REST). History is recorded **before** the `done` event, so `done` implies `history_id` is set.
- **Shared engine modules** (package root: `devices.py`, `flow.py`, `pipeline.py`, `mascot.py`): the Tk-free discovery sweep (passive ARP-cache read + bounded TCP sweep + reverse-DNS naming), the protocol step trees, the seven pipeline-stage tokens, and the mascot personalities — one source of truth the GUI windows and the web app animate from. Device discovery runs under its own `DeviceManager` (a running job is superseded by a new one; finished ones are pruned to the newest 8).
- **Frontend** (`web/` at the repo root): Vite + React 19 + TypeScript (strict) + Tailwind v4. State is React context + `useReducer` custom hooks — no state library. The `useScanJob` hook owns the WebSocket lifecycle (reconnect with backoff, snapshot-then-events, `seq`-gap detection → REST resync).
- **i18n is client-side**: the SPA fetches the existing translation tables as JSON (`GET /api/i18n/{lang}`) and translates locally — the server never flips its language global. Engine errors carry machine keys (`ScanInputError` / `ScanPolicyError` `key` + `params`) so they translate too.
- **Built assets are committed** into the Python package (`src/stegolinopy/web/static/`), so `pip install "stegolinopy[web]"` needs no Node. The source of truth for the UI is `web/`.
- **Naming note**: repo-root `web/` = the frontend source; `src/stegolinopy/web/` = the backend package plus the built assets it serves.

## Running it

```bash
pip install "stegolinopy[web]"
stegolinopy-web                          # http://127.0.0.1:8765
stegolinopy-web --host 127.0.0.1 --port 9000
python -m stegolinopy.web                # equivalent
```

The scan-restriction policy and the history database behave exactly as in the CLI (history defaults to `~/.stegolinopy/history.db`; see the README's [Environment variables](../README.md#environment-variables) for `STEGOLINOPYPY_LANG` and `STEGOLINOPYPY_HISTORY_DB`). The language selector in the SPA defaults to the browser language and persists the choice in `localStorage`.

## Security notes

- **Session authentication (opt-in password).** Set `STEGOLINOPYPY_WEB_PASSWORD` and the app gates every `/api/*` route — minus a small public allowlist (health, i18n, the three auth endpoints) — and every `/ws/*` feed behind an HMAC-signed session cookie: HttpOnly, SameSite=Strict, a 7-day TTL, and deliberately no `Secure` flag because the default deployment is plain-HTTP loopback. The SPA probes `/api/auth/session` on boot, shows a login overlay on a `401`, and carries a sign-out button; logins are throttled to 5 failures per client per 60 s. With no password configured a **loopback** bind stays auth-free (your own machine), but a **non-loopback** bind — `--host 0.0.0.0`, or the Docker image's CMD — then **refuses to start** unless you also pass `--insecure`, so an unauthenticated app is never exposed by accident.
- The restriction policy is enforced server-side on every request: `private` mode by default (only RFC 1918 / loopback / link-local ranges), `allow`/`deny` CIDR overrides (deny wins over allow, allow wins over mode), and `public` mode for everything else. The UI asks for confirmation before a scan that would leave private ranges.
- The history database is recon data: the file is created `0600` inside a `0700` directory.
- Live WebSocket `finding` events carry summaries **without** capture hex; captures are served on demand from the detail endpoint.

## REST API

Every error is the same envelope — `{"error": {"key", "params", "message"}}`. The SPA translates from `key` + `params`; `message` is the `tr()`-formatted English fallback.

| Status | When |
|---|---|
| `400` | Semantic violation, keyed (e.g. `invalid_port_range`, `range_too_large`, `select_module`, `web_unknown_module`, `web_import_invalid`, `web_import_too_large`) |
| `422` | JSON shape wrong — key `invalid_request` with the offending `field`; or an import that parsed to zero findings (`import_empty`) |
| `404` | Unknown job/profile/scan/device/language — key `not_found` (device jobs: `web_device_missing`) |
| `409` | Conflict — e.g. deleting a built-in profile (`profile_builtin_protected`), or a fifth concurrent scan (`web_too_many_scans`) |
| `401` | Locked — a guarded route without a valid session cookie (`web_auth_required`), or a wrong login password (`web_auth_invalid`) |
| `429` | Login throttled — 5 failures in 60 s for this client (`web_auth_throttled`, with a `Retry-After` header) |

Non-API GET paths that match no route fall back to `index.html` (SPA routing). If the built assets are missing, the API answers with a keyed `web_static_missing` hint instead.

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/health` | Liveness probe: `{"status": "ok", "version": ...}` |
| GET | `/api/modules` | Module catalog (`name`, `timeout_floor`) + timing limits |
| GET | `/api/profiles` | The saved timing profiles |
| POST | `/api/profiles` | Save `{name, timeout, concurrency}` |
| DELETE | `/api/profiles/{name}` | Delete a profile |
| GET | `/api/i18n` | The languages this build ships |
| GET | `/api/i18n/{lang}` | One full translation table as JSON |
| POST | `/api/auth/login` | `{password}` → `200 {"authenticated": true}` + a `Set-Cookie` session; a wrong password is `401` `web_auth_invalid`, a throttled client `429` `web_auth_throttled` (with `Retry-After`), and no configured password `400` `web_auth_not_configured` |
| POST | `/api/auth/logout` | Clear the session cookie — always `204`, idempotent |
| GET | `/api/auth/session` | The SPA boot probe: `200 {"authenticated": true}` with a live cookie (or when no password is configured), else `401` `web_auth_required` |
| GET | `/api/mascot` | The header buddy's sprite data: personalities (character-grid frames, tempos, i18n keys) and palettes |
| POST | `/api/scans/validate` | Dry-run a scan body → `{n_targets, public_hosts, public_count, truncated}` (the confirm dialog's numbers; no job starts) |
| POST | `/api/scans` | Start a job → `201 {"job": {...}}` |
| GET | `/api/scans` | All known jobs, newest first |
| GET | `/api/scans/{id}` | One job |
| GET | `/api/scans/{id}/findings` | Finding summaries plus per-probe `duration_s` |
| GET | `/api/scans/{id}/findings/{index}` | Full detail: JSON, hexdump, OSI tree |
| POST | `/api/scans/{id}/cancel` | `202`, idempotent — stops the job, records a cancelled scan |
| DELETE | `/api/scans/{id}` | Stop and forget the job; `204` |
| GET | `/api/scans/{id}/export?format=json\|csv\|html\|pcap` | The scan report as a download |
| POST | `/api/devices` | Start a discovery → `201 {"job": {...}}`; body `{networks, timeout, concurrency}` — the probe policy is fixed server-side (private), not a field; `networks` is capped at 32 CIDRs of at most 64 characters each (an overflow is a keyed `422`) |
| GET | `/api/devices` | All known discovery jobs, newest first |
| GET | `/api/devices/{id}` | One job plus its device book in network order; unknown id → 404 `web_device_missing` |
| DELETE | `/api/devices/{id}` | Forget a job — a running one is cancelled first; `204` |
| POST | `/api/import/json` | Import an exported report — raw body → `201 {"history_id", "n_findings", "origin": "import"}` |
| POST | `/api/import/pcap` | Import a classic libpcap capture — raw body, same response |
| POST | `/api/selftest` | The built-in loopback probe → `200 {"ok", "count", "error", "findings"}` (a failing probe is `ok: false` with the machine key `web_selftest_failed`, still 200); never recorded |
| GET | `/api/cve` | Every recorded CVE hit, newest scan first (`{"hits": [...]}`) |
| GET | `/api/flow/modules` | The modules with an explicit protocol branch — the flow picker's option set |
| GET | `/api/flow/steps?module=&host=&port=` | One module's protocol steps as i18n keys + params; the client translates; `host` must be an IP literal or a valid hostname (a keyed `400` otherwise) |
| GET | `/api/pipeline/stages?job_id=` | A scan job's seven pipeline stages with raw token params (animation data) |
| GET | `/api/history` | The recorded scans, newest first (each with `origin`: `scan` or `import`) |
| GET | `/api/history/diff?old=&new=` | `{"new": [...], "resolved": [...]}` between two runs, compared by finding identity |
| GET | `/api/history/{scan_id}` | One record's findings (capture bytes are not persisted) |
| GET | `/api/history/{scan_id}/export?format=json\|csv\|html` | A recorded scan as a download (no pcap — captures are not persisted) |
| DELETE | `/api/history/{scan_id}` | `204` |

The `POST /api/scans` (and `/validate`) body:

```json
{
  "spec": "127.0.0.1-127.0.0.5,10.0.0.0/30",
  "ports": ["22", "80", "443"],
  "timeout": 2.0,
  "concurrency": 256,
  "modules": ["portscan", "banner"],
  "policy": {"mode": "private", "allow": [], "deny": []}
}
```

`spec` is the only required field (range, CIDR, or single IP — the same grammar as the CLI). `ports` entries are **strings** (`null` = the module default). Semantic bounds (timeout 0.1–60.0 s, concurrency 1–4096, policy CIDRs, module names) are checked by the route and reported as keyed `400`s; an empty `modules` list is rejected with `select_module`, exactly like the GUI.

## WebSocket feed

One connection per job: `ws://127.0.0.1:8765/ws/scans/{job_id}`.

- On connect the feed sends `{"type": "snapshot", "seq": N, "job": {...}}` — the job's current state. The snapshot and the event subscription are taken back-to-back with no `await` between, so every queued event is newer than the snapshot: the stream is strictly `seq`-monotonic, and a client that ever sees a gap resyncs over REST.
- A job that already finished replays its terminal event (`done` or `error`) and closes. An unknown job is denied pre-accept with close code `4404`; an unauthenticated one with `4401` (`unauthorized`). **Browser caveat:** uvicorn's WebSocket implementation discards a pre-accept application close code and instead queues a `1006` (abnormal closure) plus an HTTP `403` handshake rejection, so the `4404`/`4401` codes are test-only signals today (the `TestClient` preserves them) — in a real browser the auth gate is REST-driven (the SPA probes `/api/auth/session` and shows the login overlay on a `401`), and the `4401` handling in `ws.ts` is defense-in-depth for a mid-session expiry.
- Live jobs then stream, each event stamped with a monotonic `seq`:

| Event | Payload |
|---|---|
| `progress` | `done`, `total`, `elapsed` — the throttled probe counter |
| `finding` | `finding` (the summary, no capture hex), `duration` |
| `status` | `status: "cancelling"` — cancel acknowledged |
| `done` | `status` (`done` or `cancelled`), `history_id`, `n_findings` |
| `error` | `message` — the scan failed |

The job dict (`snapshot`, `POST /api/scans`, and the list/detail endpoints) carries `id`, `status` (`running` → `done` / `cancelled` / `error`, with a transient `cancelling`), `spec`, `ports`, `timeout`, `concurrency`, `modules`, `n_targets`, `n_findings`, `progress`, `started_at`, `finished_at`, `history_id`, and `error`.

**Device feed.** `ws://127.0.0.1:8765/ws/devices/{job_id}` streams a discovery the same way: the snapshot carries the job and its device book in network order, a finished job replays its terminal event, and an unknown id is denied pre-accept with close code `4404`. Live jobs stream `device` events — the merged device record — then `done` or `error`. The device-job dict carries `id`, `status` (`running` → `done` / `cancelled` / `error` — discovery has no transient `cancelling`), `networks`, `timeout`, `concurrency`, `n_devices`, `live`, `blocked`, `started_at`, `finished_at`, `error`; a device dict carries `ip`, `mac`, `vendor`, `ports` (sorted), `live`, `hostname`, `latency_ms`, `interface`.

## Docker

```bash
docker compose up --build -d        # http://localhost:8765
docker compose down --volumes       # tear down, history volume included
```

- **Single-stage image** on `python:3.12-slim-bookworm`: the built SPA ships committed inside the package, so the image needs no Node build stage.
- The CMD binds `0.0.0.0` (required for host reachability), so the container **refuses to start** without `STEGOLINOPYPY_WEB_PASSWORD` (or `--insecure`) — fail-closed, so an unauthenticated app is never exposed by accident. `docker-compose.yml` passes the password through; set it in your environment or a `.env` file.
- History persists in a named volume mounted at `/root/.stegolinopy` and survives container restarts. `STEGOLINOPYPY_LANG`, `STEGOLINOPYPY_HISTORY_DB`, and `STEGOLINOPYPY_WEB_PASSWORD` pass through from the environment (empty values fall back to the defaults — and for the password, empty means "none", which the non-loopback bind refuses).
- **LAN caveat:** Docker's VM cannot reach the LAN at layer 2, so `arpscan`, `discovery`, and `wol` do not work in-container (macOS/Windows Docker Desktop; on Linux, `--network host` restores LAN access). The container's sweet spot is Linux-server deployment and the analysis dashboard — run natively for live LAN scanning.

## Contributing to the frontend

Node ^20.19 or ≥ 22.12 is needed only for contributors (Vite 8's engine floor — and the E2E harness needs Node 22.4+); users just `pip install "stegolinopy[web]"`.

```bash
cd web
npm install
npm run dev        # Vite dev server; /api and /ws proxy to a locally
                   # running stegolinopy-web — start the backend first
npm run build      # tsc && vite build → ../src/stegolinopy/web/static
```

The build output (`index.html` + `assets/`) is **committed**: after any SPA change, run `npm run build` and commit both the source and the rebuilt assets — the wheel, the Docker image, and the tests all rely on them. Backend code satisfies the same gates as the rest of the repo (ruff, mypy strict, vulture, bandit — no `# type: ignore`); the web tests (`tests/test_web_api.py`, `tests/test_web_ws.py`, `tests/test_web_devices.py`, `tests/test_web_cve.py`, `tests/test_web_import.py`, `tests/test_web_selftest.py`) are hermetic and use real loopback fixtures — the lone injection is the self-test failure test's raising probe, because a genuine internal failure cannot be provoked on demand. Frontend tests run under vitest (jsdom) and cover the shared `useVirtualRows` hook's pure window math plus the tables' component behavior; the three unbounded tables (findings, devices, CVE hits) are virtualized through that hook — fixed 36px rows windowed into a bounded slice, with spacer rows carrying the skipped geometry and sticky headers — while the history table stays unwindowed because the backend caps it at 100 rows.

End-to-end, `npm run test:e2e` runs a dependency-free CDP harness that spawns a real server and a headless Chrome and drives five scenarios through the SPA — the auth gate, all five tabs (with an exact 36px row-height check), theme persistence across a reload, the self-test probe, and logout. It needs no test dependencies: Node 22.4+ (the global `WebSocket`), a Chrome/Chromium binary, and Python with the `[web]` extra. `STEGOLINOPY_PYTHON` and `STEGOLINOPY_E2E_CHROME` override the interpreter and browser defaults; CI runs the suite as its own job.

# Web App — Architecture & Reference

Last updated: 2026-12-29 22:50

> **Private experimentation.** stegolinopy is a personal project for exploring Python's networking capabilities (stdlib core, optional extras). Use it solely on networks you own or are authorized to test.

A local browser UI over the same Tk-free scan engine as the CLI and the tkinter GUI — which keeps running in parallel, untouched. Phase 1 covers the core scan experience: inputs, start/stop, live progress and findings, the findings table, the detail drawer, history, exports, and EN/DE/FR translation. The big picture lives in the [README](../README.md); this document is the web app's own reference.

## Contents

- [Architecture](#architecture)
- [Running it](#running-it)
- [Security notes](#security-notes)
- [REST API](#rest-api)
- [WebSocket feed](#websocket-feed)
- [Docker](#docker)
- [Contributing to the frontend](#contributing-to-the-frontend)
- [Phase 2 roadmap](#phase-2-roadmap)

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

- **No authentication in Phase 1.** The server binds `127.0.0.1` by default and is meant for your own machine. `--host 0.0.0.0` (and the Docker image's CMD) exposes the unauthenticated app to your network — only do that where you trust it.
- The restriction policy is enforced server-side on every request: `private` mode by default (only RFC 1918 / loopback / link-local ranges), `allow`/`deny` CIDR overrides (deny wins over allow, allow wins over mode), and `public` mode for everything else. The UI asks for confirmation before a scan that would leave private ranges.
- The history database is recon data: the file is created `0600` inside a `0700` directory.
- Live WebSocket `finding` events carry summaries **without** capture hex; captures are served on demand from the detail endpoint.

## REST API

Every error is the same envelope — `{"error": {"key", "params", "message"}}`. The SPA translates from `key` + `params`; `message` is the `tr()`-formatted English fallback.

| Status | When |
|---|---|
| `400` | Semantic violation, keyed (e.g. `invalid_port_range`, `range_too_large`, `select_module`, `web_unknown_module`, `web_too_many_scans`) |
| `422` | JSON shape wrong — key `invalid_request` with the offending `field` |
| `404` | Unknown job/profile/scan/language — key `not_found` |
| `409` | Conflict — e.g. saving a built-in profile, or a fifth concurrent scan |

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
| POST | `/api/scans/validate` | Dry-run a scan body → `{n_targets, public_hosts, public_count, truncated}` (the confirm dialog's numbers; no job starts) |
| POST | `/api/scans` | Start a job → `201 {"job": {...}}` |
| GET | `/api/scans` | All known jobs, newest first |
| GET | `/api/scans/{id}` | One job |
| GET | `/api/scans/{id}/findings` | Finding summaries plus per-probe `duration_s` |
| GET | `/api/scans/{id}/findings/{index}` | Full detail: JSON, hexdump, OSI tree |
| POST | `/api/scans/{id}/cancel` | `202`, idempotent — stops the job, records a cancelled scan |
| DELETE | `/api/scans/{id}` | Stop and forget the job; `204` |
| GET | `/api/scans/{id}/export?format=json\|csv\|html\|pcap` | The scan report as a download |
| GET | `/api/history` | The recorded scans, newest first |
| GET | `/api/history/diff?old=&new=` | `{"new": [...], "resolved": [...]}` between two runs |
| GET | `/api/history/{scan_id}` | One record's findings (capture bytes are not persisted) |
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
- A job that already finished replays its terminal event (`done` or `error`) and closes. An unknown job is denied pre-accept with close code `4404`.
- Live jobs then stream, each event stamped with a monotonic `seq`:

| Event | Payload |
|---|---|
| `progress` | `done`, `total`, `elapsed` — the throttled probe counter |
| `finding` | `finding` (the summary, no capture hex), `duration` |
| `status` | `status: "cancelling"` — cancel acknowledged |
| `done` | `status` (`done` or `cancelled`), `history_id`, `n_findings` |
| `error` | `message` — the scan failed |

The job dict (`snapshot`, `POST /api/scans`, and the list/detail endpoints) carries `id`, `status` (`running` → `done` / `cancelled` / `error`, with a transient `cancelling`), `spec`, `ports`, `timeout`, `concurrency`, `modules`, `n_targets`, `n_findings`, `progress`, `started_at`, `finished_at`, `history_id`, and `error`.

## Docker

```bash
docker compose up --build -d        # http://localhost:8765
docker compose down --volumes       # tear down, history volume included
```

- **Single-stage image** on `python:3.12-slim-bookworm`: the built SPA ships committed inside the package, so the image needs no Node build stage.
- The CMD binds `0.0.0.0` (required for host reachability) — the no-auth warning above applies to the container too. Publish the port only where you trust the network.
- History persists in a named volume mounted at `/root/.stegolinopy` and survives container restarts. `STEGOLINOPYPY_LANG` and `STEGOLINOPYPY_HISTORY_DB` pass through from the environment (empty values fall back to the defaults).
- **LAN caveat:** Docker's VM cannot reach the LAN at layer 2, so `arpscan`, `discovery`, and `wol` do not work in-container (macOS/Windows Docker Desktop; on Linux, `--network host` restores LAN access). The container's sweet spot is Linux-server deployment and the analysis dashboard — run natively for live LAN scanning.

## Contributing to the frontend

Node 20+ is needed only for contributors; users just `pip install "stegolinopy[web]"`.

```bash
cd web
npm install
npm run dev        # Vite dev server; /api and /ws proxy to a locally
                   # running stegolinopy-web — start the backend first
npm run build      # tsc && vite build → ../src/stegolinopy/web/static
```

The build output (`index.html` + `assets/`) is **committed**: after any SPA change, run `npm run build` and commit both the source and the rebuilt assets — the wheel, the Docker image, and the tests all rely on them. Backend code satisfies the same gates as the rest of the repo (ruff, mypy strict, vulture, bandit — no `# type: ignore`); the web tests (`tests/test_web_api.py`, `tests/test_web_ws.py`) are hermetic and use real loopback fixtures, never mocks.

## Phase 2 roadmap

Deliberately out of Phase 1, each a separate plan: devices graph (`sweep_network` / `resolve_device_hostnames` are pure asyncio, ready to reuse), CVE dashboard, flow/pipeline animations, the mascot, a light-theme toggle, JSON/PCAP import, a self-test button, and frontend virtualization + tests (vitest / E2E).

# Changelog

All notable changes to stegolinopy are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Virtualized the three unbounded tables — findings, devices, and CVE
  hits — through a shared `useVirtualRows` hook: fixed 36px rows
  windowed into a bounded slice with sticky headers and spacer rows
  carrying the skipped geometry, so a long scan never renders
  thousands of rows at once; the history table stays unwindowed (the
  backend caps it at 100 rows)
- A dependency-free CDP end-to-end harness (`web/e2e/`,
  `npm run test:e2e`): spawns a real server and headless Chrome, seeds
  fixture history through the import API, and drives five scenarios
  over the DevTools protocol — auth gate, tabs with an exact 36px
  row-height check, theme persistence, the self-test probe, and
  logout — with any page-side console error failing the run; CI runs
  it as its own job

## [0.4.0] - 2026-12-31

### Added

- `SECURITY.md` at the repo root: the vulnerability-reporting policy —
  what counts as report-worthy (scan-restriction bypass, unsafe parsing
  of untrusted input, information disclosure, export/GUI injection),
  private reporting via GitHub, coordinated disclosure and the
  supported-version table
- CLI `--wake MAC [...]`: the explicit Wake-on-LAN opt-in — every MAC is
  validated before the first packet goes out (one invalid MAC aborts the
  whole request with exit code 2), then one magic packet is sent per MAC;
  no scan runs and nothing is recorded in the history
- Timing bounds as a single source of truth: `TIMEOUT_MIN/MAX`
  (0.1–60.0 s) and `CONCURRENCY_MIN/MAX` (1–4096) live in
  `core/models.py`
- Hover tooltips on every input field — range, ports, timeout,
  concurrency, language, flow module/host/port, pipeline finding
  selector: each field explains what it accepts, in all three languages
- Devices tab: each connect latency is measured, a bounded reverse-DNS
  pass names the discovered hosts, and a detail table below the graph
  lists status, IP, hostname, MAC, vendor, open ports + service names,
  latency and interface — clicking a pill or a row selects the device in
  both views
- `arpscan` parses (ip, mac, interface) triples per OS (macOS "on en0",
  Linux "dev eth0"); the new `rdns.resolve_ptr()` is the bounded,
  best-effort PTR helper behind the Devices-tab naming pass
- `scripts/capture_tutorial_screenshots.py` regenerates the tutorial
  screenshots from the live GUI, so the docs cannot drift from the app
  unnoticed
- Local web app: `pip install "stegolinopy[web]"`, then `stegolinopy-web`
  serves a React/TypeScript/Tailwind SPA over the unchanged asyncio
  engine — scan inputs with the restriction-policy picker, start/stop,
  live progress and findings over a WebSocket feed, findings table with
  free-text filter, severity chips and column sort, detail drawer
  (finding JSON, hexdump, OSI tree), scan history with diff and delete,
  JSON/CSV/HTML/PCAP exports, EN/DE/FR client-side i18n; binds
  `127.0.0.1` by default. Dockerfile and
  docker-compose.yml at the repo root; architecture and the REST/WS
  reference in `docs/web.md`
- Web app Phase 2: the Devices tab (live discovery graph and table over
  `POST /api/devices` and the `/ws/devices/{job_id}` feed), the CVE
  dashboard (`GET /api/cve`), the flow animation tab
  (`GET /api/flow/steps`), the cycling header mascot (`GET
  /api/mascot`), and a light/dark theme toggle; plus JSON/PCAP import
  (`POST /api/import/json`, `POST /api/import/pcap`), the loopback
  self-test (`POST /api/selftest`), pipeline-stage data
  (`GET /api/pipeline/stages`), and recorded-scan exports
  (`GET /api/history/{scan_id}/export`) — the last four now have their
  SPA surfaces too: JSON/PCAP import buttons and per-row export links in
  the history view, the loopback self-test button in the scan form, and
  the live pipeline-stage strip under the scan progress
- Shared engine modules at the package root — `devices.py` (Tk-free
  discovery sweep: passive ARP-cache read + bounded TCP sweep +
  reverse-DNS naming), `flow.py` (protocol step trees), `pipeline.py`
  (the seven pipeline-stage tokens), and `mascot.py` (mascot
  personalities): one source of truth the GUI windows and the web app
  both animate from, with the GUI wrappers importing from them so
  neither UI can drift
- Recorded scans carry an `origin` (`scan` or `import`): imported runs
  are tagged with their provenance, the web app's history table shows
  the tag in its own column, and every recorded run stays diffable and
  exportable; legacy databases are migrated on open, so existing rows
  read back as `scan`
- Web app session authentication: set `STEGOLINOPYPY_WEB_PASSWORD` and
  every route except a small public allowlist (health, i18n, the three
  auth endpoints) is gated behind an HMAC-signed session cookie — HttpOnly,
  SameSite=Strict, a 7-day TTL, and no `Secure` flag (the default
  deployment is plain-HTTP loopback). The SPA probes
  `GET /api/auth/session` on boot, shows a login overlay on a `401`, and
  offers a sign-out button; `POST /api/auth/login` and
  `POST /api/auth/logout` are the endpoints

### Changed

- **Breaking (Python API + CLI)**: `parse_targets()` takes one range
  spec — a start-end range, a CIDR or a bare IP (IPv4 and IPv6;
  hostnames are deliberately not accepted) — plus port specs, instead of
  a host list; the CLI's range positional follows the same contract
- **Breaking (web app)**: a non-loopback bind now requires
  `STEGOLINOPYPY_WEB_PASSWORD` (or `--insecure`) before the server starts
  — the Docker image's CMD binds `0.0.0.0`, so `docker compose up` refuses
  to start until you set the password in your environment or a `.env` file.
  A loopback bind with no password is unchanged (auth-free, your own machine)
- Input validation everywhere: the GUI re-checks its spinboxes before
  every scan, device sweep and profile save (translated error bubble
  instead of a crash) and the flow window validates host/port; the CLI
  validates `--timeout`/`--concurrency` against the shared bounds and
  exits 2 on out-of-range or NaN values
- Wake-on-LAN is MAC-literal-only and never part of a normal scan: the
  module no longer infers a MAC from an IP through the ARP cache and is
  deliberately absent from `default_registry()` — waking a machine has a
  persistent physical side effect, so it runs only when `--wake` says so
  (or when `WolModule()` is instantiated explicitly)
- Scan history now diffs on the machine-readable `Finding.key` instead
  of the translated summary string — re-scans in a different UI language
  no longer report spurious changes; CVE and discovery findings carry
  keys (`cve:<id>`, `no-product`, `lookup-failed`, `ssdp`/`mdns`/
  `netbios`), databases predating the `key` column are migrated on open,
  and the JSON findings export and import round-trip it
- The recorded-scan database is tightened to 0600 and the app's own
  directory to 0700 on every open — recorded scans are recon data
- The OSI layer registry (`OsiLayer`, `OSI_LAYERS`, `osi_layer_for()`)
  lives in `core.models` now, which removes the core → analysis import
  inversion; `Finding.osi_layer()` and its output are unchanged
- `services.TOP_PORTS` is derived from `SERVICE_CATALOG` — one source of
  truth, so the GUI port preset can no longer drift from the catalog (the
  hand-kept list was missing one entry); probe modules likewise share
  one timeout constant (`PROBE_TIMEOUT_FACTOR`) from `core.netio`
- Accessibility: severity chips and info notes meet WCAG AA contrast
  (4.5:1) in both palettes, and buttons show a visible focus color
- The GUI's "Clear findings" action asks for confirmation before
  clearing the view (the scan history is not affected)
- i18n grows by 51 keys since 0.3.0 — input tooltips, validation bounds,
  flow-window warnings, device detail table, WoL gating,
  clear-confirmation strings, the web app's Phase 2 keys (CVE dashboard,
  history `origin`, device discovery, flow, theme toggle, import and
  pipeline notices), the REST error-envelope keys, and the session-auth
  keys (login gate, throttling): EN/DE/FR reach 724 keys each and stay
  key-symmetric
- The main window mirrors the web app's shell: the gradient hero banner
  is replaced by a compact brand bar (brand title, `v…` version chip,
  tagline, a click-to-cycle mascot, the language picker and the theme
  toggle — the toggle moved into the bar, it is not new; the CVE tab
  keeps its own gradient hero), and the tab strip is Scan / Analysis /
  Devices / CVE / Flow / History / Tools — the flow animation and the
  recorded-scan browser are embedded tabs now
- The Scan tab is rebuilt as web-style cards (labeled input grid,
  port-preset + timing + restriction sub-row, a progress card with
  status line and thin determinate bar, a live pipeline-stage strip, a
  severity-chip + export/import toolbar), Self-Test moved to the scan
  form's actions row, and the dissolved Flow / Pipeline / Analyze /
  Clear / Cycle-Mascot / History buttons live on as double-click, the
  right-click menu (Analyze) and `Cmd/Ctrl+L` (clear findings); the
  Tools tab keeps only Run Tests and the OSI Model explorer
- The i18n tables retire the 15 keys orphaned by the layout pass
  (dissolved buttons, their tooltips and hints, the old tool-group
  titles) and gain the progress-card status-line key — EN/DE/FR stay
  key-symmetric
- Development Status classifier: Production/Stable → Beta
- CI: bandit and pip-audit results now gate the security workflow (a
  silent `|| true` swallowed failures before); the coverage gate moved
  into the CI pytest invocations (`--cov-fail-under=75`) so plain local
  runs — which skip the GUI tests — no longer fail it; pre-commit hooks
  run from isolated environments instead of requiring a local `.venv`,
  vulture gets an explicit source path (bare `vulture` silently passed
  on nothing) and ruff's scope includes `scripts/`

### Fixed

- `RuntimeError: Event loop is closed` when a scan probed many hosts or
  the Devices tab swept a network: results are filtered before
  unpacking and sweep tasks are contained per network with `finally`
  cleanup (regression test in test_gui.py)
- The GUI scroll speed multiplied with every open page: Tk's `bind_all`
  accumulates handlers per interpreter, so the wheel dispatcher is now
  installed exactly once
- Documentation examples that could not run as written: hostnames in
  `parse_targets()`/CLI examples (the API accepts IP literals only),
  stale `ScanRecord` attribute names in the tutorial's history snippet,
  the OSI registry's location, relative CI badge URLs and a
  hand-maintained port count that had drifted from the catalog
- The scan-history table showed the oldest run on top: `list_scans()`
  already returns newest-first, but the GUI reversed the list before
  inserting, so the browser contradicted its own docs; the table now
  shows the newest run first (regression test in test_gui.py)
- The GUI's self-test failure line shows its exception detail again: a
  param-name mismatch (`error=` against the tables' `{exc}`) had made
  `tr()` swallow the KeyError and fall back to the raw placeholder text

### Security

- CSV exports neutralize formula injection: a cell whose first character
  is `=`, `+`, `-`, `@`, tab or CR is apostrophe-prefixed, so a
  spreadsheet reads server-supplied text as plain text (OWASP CSV
  injection guidance)
- libpcap TCP reassembly is memory-bounded: zero-filled holes share a
  32 MiB budget per `read_pcap()` call and segments below the stream
  anchor are dropped — a crafted capture cannot inflate memory through
  huge sequence numbers
- Whole-file reads of user-supplied files (JSON/pcap import, CLI pcap
  analysis) are capped at `MAX_USER_FILE_BYTES` = 64 MiB; the
  per-finding capture hex is capped at 128 MiB for programmatic callers
- One target range may expand to at most 65,536 addresses; larger specs
  are rejected with a translated error before any connection is
  attempted
- API error bodies no longer echo engine exceptions: an import parse
  failure, a failing self-test probe, and a scan or device-job failure
  travel as fixed machine keys (`web_import_invalid` loses its
  `{error}` param; new `web_scan_failed`, `web_devices_failed`,
  `web_selftest_failed`), with the full
  exception logged server-side
- `POST /api/devices` now caps its `networks` input — at most 32 CIDRs
  of at most 64 characters each, an overflow a keyed `422` before the
  route runs — and `GET /api/flow/steps` validates its `host` parameter
  as an IP literal or an RFC 1123 hostname (a keyed `400` otherwise), so
  oversized or malformed untrusted input never reaches the engine
- The web app's session auth fails closed and is built for a plain-HTTP
  loopback default: the cookie is HttpOnly + SameSite=Strict with a 7-day
  TTL and no `Secure` flag, logins are throttled to 5 failures per client
  per 60 s (a `Retry-After`), the session MAC is compared in constant time,
  and rotating `STEGOLINOPYPY_WEB_PASSWORD` invalidates every live session

## [0.3.0] - 2026-12-28

### Added

- Pixel-art stegosaurus mascot (`gui_mascot.py`): a 4-frame gallop sprite in
  two palettes (neon for the dark activity canvas, silhouette for the hero
  banner) replaces the old ASCII animation, stands guard on the banner and
  becomes the window icon on X11/Windows
- Selectable mascot personalities: the classic **stegosaurus** (steady
  gallop), a feisty new **tyrannosaurus** (fast stride, RAWRR!) and a sleepy
  **diplodocus** (slow, long of neck, z Z z) — each with its own sprite,
  animation tempo, mood glyphs, self-introduction poem (EN/DE/FR) and
  high-severity exclaim; the new 🦖 Cycle Mascot button switches between them
  and every consumer (activity strip, both hero banners, window icon) follows
- Dark palette is the first-launch default (the light palette remains one
  toggle away, and every palette test covers both directions)
- Gradient hero banner (`HeroBanner`): an indigo→cyan strip across the top of
  the main window carrying the brand title, a tagline (new `tagline` key,
  EN/DE/FR), a `v…` version chip and the silhouette mascot; it repaints on
  theme flip and language switch
- Severity-chip dashboard in the findings filter bar: one live count pill per
  severity level, tinted with the active palette; clicking a pill narrows both
  tables to that severity, clicking the active pill clears the filter
- Findings-over-time sparkline above the activity canvas progress bar, sampled
  once per animation tick (window capped at 120 samples)
- Emoji tab icons (📡 Scan / 🔬 Analysis / 🛡 CVE / 🌐 Devices / 🧰 Tools) and a
  row hover tint in both findings tables
- CVE dashboard tab (`gui_cve.py`): a gradient hero banner with the shield
  glyph, a tagline and four clickable severity badges (click one to narrow the
  tables, click the active one to clear), the CVE table moved off the Scan tab,
  and an inline record pane that mirrors the selected CVE row — the popup
  window and the pane render through one shared field builder, so they can
  never drift apart
- CLI scan-history access: `--history-list` / `--history-limit` print the
  recent recorded runs (text table or `--format json`), and
  `--history-diff OLD NEW` prints what the newer run added and what it
  resolved — the GUI's Compare view, now scriptable; backed by a new
  `HistoryStore.scan_exists()` validator
- Devices tab (`gui_devices.py`): hybrid network discovery that populates
  itself whenever an IP range is applied — the OS ARP cache is read passively
  (every in-range entry is plotted instantly, no packets sent), then a bounded
  TCP-connect sweep (ports 22/80/443/445/3389, policy-gated,
  concurrency-bounded, capped at 4096 addresses per range) streams live hosts
  in as they answer; devices are plotted as pills around the applied CIDR
  cover's hub node, and clicking one pins its MAC/vendor/open ports in the
  info row
- Wake-on-LAN scan module (`modules/wol.py`): wakes sleeping hosts over the
  local link — targets are MAC literals (colon- or dash-separated) or IPs
  resolved through the OS ARP cache; the module sends the classic 102-byte
  magic packet (6×0xFF + MAC×16) three times to 255.255.255.255:9 over a
  broadcast UDP socket, keeps the sent packet as the finding's capture, and
  maps to OSI layer 2 in the model views
- Distribution surface: `python -m stegolinopy` (new `__main__.py`), a
  zero-install single-file build (`scripts/build_pyz.py` →
  `dist/stegolinopy.pyz`, a stdlib-only zipapp that ships no bytecode and
  is smoke-tested by tests/test_distribution.py), PyPI-ready metadata
  (keywords, project URLs, per-version classifiers, `build` in the dev
  extra) and the version bump to 0.3.0

### Changed

- sshprobe keeps the full wire exchange as capture: the banner line plus the
  raw KEXINIT binary-packet frame (length header + payload), so the Analysis
  tab hexdump shows real SSH transport bytes next to the ASCII banner

- The main window is now a five-tab notebook (Scan / Analysis / CVE / Devices /
  Tools) so no single page overflows a small screen: the Scan tab holds the
  connection card, module checkboxes + start/stop, the protocol-findings table,
  the details/help strip and the activity canvas; the Analysis tab holds the
  hexdump + OSI layer tree and is selected automatically when a finding is
  analyzed; the CVE tab is the new CVE dashboard (see Added); the Devices tab
  is the new hybrid network graph (see Added); the Tools tab groups the tool
  buttons into labeled sections (Diagnostics / Visualizers / Mascot /
  Import-Export / Findings), each group wrapping independently to the window
  width
- Thirty-six new translation keys across the CVE, Devices, Wake-on-LAN and
  mascot-personality features (tab labels, tool-group titles, CVE + device +
  WOL + personality strings), EN/DE/FR tables stay key-symmetric (673 keys
  each)

### Fixed

- The Analysis tab's protocol-analysis pane (hexdump + OSI layer tree) looked
  empty on the dark palette: the hexdump `tk.Text` left its foreground at Tk's
  default (`systemTextColor` — black on a light Aqua appearance), painting
  black-on-black. `HexdumpView` now sets an explicit palette foreground and
  re-colors itself on every theme flip (regression test in test_gui.py)

## [0.2.0] - 2026-12-26

First public release. Zero runtime dependencies (Python standard library only),
trilingual UI (English / German / French), and a modular scan architecture:
every probe is a small async module registered in one registry, and the same
modules power the CLI, the Tkinter GUI and the Python API.

### Added

#### Scan modules

- Classic modules: `portscan`, `banner`, `icmp`, `tlsprobe` (tee-proxy capture,
  no raw-socket privileges), `snmp`, `cve` (NVD API 2.0 lookup with rate-limit
  handling and optional `NVD_API_KEY`)
- Twelve protocol probes: `sshprobe`, `ntpprobe`, `quicprobe`, `wsprobe`,
  `dnsprobe`, `smtpprobe`, `ftpprobe`, `redisprobe`, `mqttprobe`,
  `modbusprobe`, `vncprobe`, `ldapprobe`
- Host detail modules: `rdns`, `osfingerprint` (TTL-based OS family heuristic
  with unprivileged-ICMP capability detection), `discovery` (services from
  well-known ports)
- TLS certificate findings with a severity policy (self-signed, hostname
  mismatch, expiring soon, weak signature/key) and an HTTP security-header
  findings module
- Timing templates: named timeout+concurrency scan profiles (fast / balanced /
  patient, plus user-defined ones), shared by CLI and GUI

#### Targeting & policy

- Hostname, IP, IPv6 and CIDR targets; IP-range targeting with a GUI helper
  that converts any range into the smallest CIDR set
- Scan restriction policy (`--scan-range private|public|any`, `--allow-range`,
  `--deny-range`): public addresses are blocked by default, in CLI and GUI alike

#### Output, import & history

- Report formats: text, JSON, CSV (RFC 4180) and self-contained HTML
- libpcap `.pcap` export of every collected wire capture (Wireshark/tcpdump
  readable); classic libpcap **import/analysis** (`analysis/pcapreader`:
  Ethernet → IPv4 → TCP/UDP/ICMP dissection, bidirectional conversation
  grouping, wire-sequence TCP reassembly) via CLI `--analyze-pcap` and the
  GUI's Import PCAP button
- JSON findings import (round-trips captures and frames)
- sqlite3 scan history with exact two-run diffing (new vs. resolved findings)
- GUI timing column: per-probe durations for every finding

#### GUI

- Tkinter GUI with dark mode, scrollable pages, live filtering, hexdump +
  protocol-layer-tree + TCP-frames analysis pane, ISO/OSI 7-layer model
  explorer, animated protocol dataflow window, analysis-pipeline animation,
  dedicated test-runner window (streams `pytest` live), CVE detail window,
  language dropdown and a galloping ASCII stegosaurus scan indicator

#### Internationalization

- English, German and French: 637 translation keys each, key-symmetry enforced
  by tests; runtime language switching re-renders every open window

#### Quality & CI

- Seeded fuzz suite proving every untrusted-input parser raises only its
  documented exceptions (ValueError / SnmpError / ScanPolicyError)
- ruff, mypy, bandit, vulture and pre-commit; coverage gate (fail_under 75,
  current total ~84%); CI matrix Python 3.10–3.14 on ubuntu + macOS with
  xvfb-run GUI tests

### Fixed

- TLS ClientHello SNI/ALPN extension parsing; protocol test rewrite
- Close-after-response line loss in multi-line readers (Python 3.10/3.11)
- Every scan module hardened against untrusted peers: bounded reads, timeouts,
  malformed-response tolerance (no incidental exceptions escape a module)
- Headless-CI GUI tests skipped without a display; fullscreen geometry on
  Linux runners; benign CodeQL telemetry warning resolved

[0.4.0]: https://github.com/mtsalamander/stegolinopy/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/mtsalamander/stegolinopy/releases/tag/v0.3.0
[0.2.0]: https://github.com/mtsalamander/stegolinopy/releases/tag/v0.2.0

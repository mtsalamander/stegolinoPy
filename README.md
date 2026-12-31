# stegolinopy

Last updated: 2026-12-30 22:40

A modular network scanner built with modern Python engineering principles: simple, robust, extendable, and secure.

## Scope

This little project is a personal sandbox for exploring what can be achieved with Python with respect to networking — protocol parsing, async I/O, raw-socket behaviour, TLS handshake inspection, and GUI visualisation — all with the standard library alone. It is not a hardened security tool, not maintained for production use, and not intended for scanning networks you do not own or have permission to test. Use responsibly and only where you have authorization.

Zero runtime dependencies: Python stdlib only (`asyncio`, `socket`, `ssl`, `ipaddress`, `tkinter`). Install the `gui` extra (`pip install stegolinopy[gui]`) for the modern CustomTkinter look; the GUIs fall back to classic ttk styling when CustomTkinter is not installed.

Trilingual user interface: **English**, **German**, and **French**. The language is auto-detected from the system locale (or `STEGOLINOPYPY_LANG` / CLI `--lang`), and the GUI has a language dropdown.

[![CI](https://github.com/mtsalamander/stegolinoPy/actions/workflows/ci.yml/badge.svg)](https://github.com/mtsalamander/stegolinoPy/actions/workflows/ci.yml)
[![Security Scan](https://github.com/mtsalamander/stegolinoPy/actions/workflows/security-scan.yml/badge.svg)](https://github.com/mtsalamander/stegolinoPy/actions/workflows/security-scan.yml)
[![Network Scan](https://github.com/mtsalamander/stegolinoPy/actions/workflows/network-scan.yml/badge.svg)](https://github.com/mtsalamander/stegolinoPy/actions/workflows/network-scan.yml)

## Contents

- [Architecture](#architecture)
- [Data model](#data-model)
- [Installation](#installation)
- [CLI usage](#cli-usage)
- [Exit codes](#exit-codes)
- [Environment variables](#environment-variables)
- [Scan restriction policy](#scan-restriction-policy)
- [GUI](#gui)
- [Web app](#web-app)
- [Python API](#python-api)
- [Internationalization](#internationalization)
- [Logging](#logging)
- [Built-in modules](#built-in-modules)
- [ISO/OSI model](#isoosi-model)
- [Raw wire capture](#raw-wire-capture)
- [Byte-level protocol analysis](#byte-level-protocol-analysis)
- [Adding custom modules](#adding-custom-modules)
- [Testing & development](#testing--development)
- [GitHub Actions](#github-actions)
- [Troubleshooting](#troubleshooting)
- [License](#license)

## Architecture

The design principle: **stable contracts in `core/`, everything else plugs into them.** Adding a new scan type = one new file in `modules/`, registered in `modules/__init__.py`. No core changes needed.

| Area | Files | Responsibility |
|---|---|---|
| **core/** | `models.py`, `module.py`, `netio.py` | Stable contracts: `Target`, `Finding`, `ScanReport`, `ScanContext`, the `ScanModule` ABC and `ModuleRegistry`, bounded line reads (`read_line_bounded()` for one-shot reads, `BoundedLineReader` for sequential multi-line reads) and header sanitisation for module authors |
| **engine/** | `targets.py`, `runner.py`, `restriction.py`, `selftest.py` | Orchestration: target/ports/CIDR parsing, bounded-concurrency scan runner with cooperative cancellation, scan-restriction policy, loopback self-test |
| **shared engines** | `devices.py`, `flow.py`, `pipeline.py`, `mascot.py` | Tk-free discovery (passive ARP-cache read + bounded TCP sweep + reverse-DNS naming), protocol step trees, pipeline stage tokens, and mascot personalities — the one source of truth the GUI windows and the web app animate from |
| **modules/** | one file per scan type | Each scan type is an independent module (23 registered built-ins plus `wol`, an opt-in transmitter that is deliberately not in the default registry — see [Built-in modules](#built-in-modules)) |
| **analysis/** | `capture.py`, `parser.py`, `packets.py`, `dns.py`, `certs.py`, `protocols.py`, `osi_model.py`, `nvd.py`, `snmp.py`, `pcapreader.py`, `views.py` | Raw wire capture (tee proxy) and byte-level protocol parsing: IPv4/IPv6/TCP/UDP/ICMP framing, DNS (RFC 1035), X.509 DER certificates, TLS fingerprints (JA3/JA4), QUIC, NTP, WebSocket, HTTP/2, entropy analysis, the NVD CVE API client, SNMP decoding, classic libpcap reading, Tkinter hexdump/layer-tree views |
| **output/** | `reporters.py`, `csvhtml.py`, `pcap.py` | Report formatters (human-readable text, JSON, CSV, HTML, libpcap export) |
| **GUI** | `gui.py`, `gui_flow.py`, `gui_analysis.py`, `gui_osi.py`, `gui_cve.py`, `gui_devices.py`, `gui_history.py`, `gui_mascot.py`, `gui_testrunner.py` | Tkinter main window, protocol dataflow animation, analysis-pipeline animation + data explorer, ISO/OSI teaching window, CVE dashboard, devices graph, history browser, mascot personalities, live test-runner window |
| **GUI support** | `gui_theme.py`, `gui_common.py`, `gui_scroll.py` | Shared theme/palette (ttk + optional CustomTkinter), reusable GUI building blocks, scrollable page container |
| **i18n** | `i18n.py`, `translations_en.py`, `translations_de.py`, `translations_fr.py` | Runtime language switching (`tr(key, **kwargs)`; EN fallback, self-registering tables) |
| **services** | `services.py` | Well-known port → service name/description catalog used to label findings and explain ports in the GUI |
| **misc** | `cli.py`, `logging_setup.py`, `history.py`, `profiles.py`, `importer.py` | Console entry point, shared console logging setup (`STEGOLINOPYPY_LOG_LEVEL` env override), sqlite3 scan-history store, timing-template profiles, JSON-report importer |
| **web** | `web/` package + built `static/` | FastAPI backend with the job and device managers, REST + WebSocket routes, and the committed built SPA; the SPA source lives in the repo-root `web/` directory — full reference in [docs/web.md](docs/web.md) |

## Data model

Four dataclasses define everything that flows through the system (`src/stegolinopy/core/models.py`):

- **`Target`** — frozen `(host, port | None)` pair produced by `parse_targets()`. `port=None` means host-scoped (used by `rdns`, `osfingerprint`, `discovery`, `arpscan`, `wol`, `icmp`, `ntpprobe`, `quicprobe`, `dnsprobe`).
- **`Finding`** — one observation: `module`, `target`, `severity`, `summary`, a stable machine-readable `key` (e.g. a CVE id — the history diff compares on it, never on the translated summary), JSON-serializable `data` dict, optional `capture` (raw wire bytes) and `frames` (per-segment `(direction, size)` records). `to_json()` hex-encodes the capture and adds the OSI layer number.
- **`ScanReport`** — aggregates `targets` + `findings` for a run; `to_json()` for export.
- **`ScanContext`** — per-run shared state: `timeout`, `ssl_context`, `concurrency`, cooperative cancellation (`cancel()` / `check()` — modules call `check()` in loops and raise `CancelledError`).

Severity is a four-level scale used consistently by every module: `info` → `low` → `medium` → `high`.

## Installation

**New to this?** Follow the [Getting Started guide](docs/getting_started.md) —
a step-by-step walkthrough from zero to your first scan.

Requires Python **3.10+**.

```bash
pip install .            # from a checkout
pip install -e .         # editable, from source
pip install "stegolinopy[gui]"   # with the CustomTkinter look
pip install "stegolinopy[web]"   # + FastAPI/uvicorn for the local web app
pip install "stegolinopy[dev]"   # + pytest, ruff, mypy, bandit, vulture, pre-commit, Pillow
```

Five console commands become available: `stegolinopy`, `stegolinopy-gui`, `stegolinopy-flow`, `stegolinopy-analysis`, and `stegolinopy-web` (the last needs the `[web]` extra). The OSI teaching window has no console script — start it with `python -m stegolinopy.gui_osi` or via the main GUI's **OSI Model** button. `python -m stegolinopy` runs the CLI too, identical to the console script.

### Single-file distribution (zero install)

Prefer installing nothing at all? Build the zipapp — one file, stdlib only, Python 3.10+ is the sole requirement:

```bash
python scripts/build_pyz.py            # writes dist/stegolinopy.pyz (and smoke-tests it)
./dist/stegolinopy.pyz --help          # POSIX: the shebang works out of the box
python dist/stegolinopy.pyz --help     # the same file on any platform
PYTHONPATH=dist/stegolinopy.pyz python -m stegolinopy.gui   # the GUI from the same file
```

The .pyz is a plain zip archive with the whole package inside; it carries no bytecode, no metadata and no dependencies — deleting it removes every trace.

## CLI usage

```bash
# Scan a single host
stegolinopy 192.168.1.7 -p 80 443

# Scan a start-end range
stegolinopy 192.168.1.1-192.168.1.254 -p 1-1024

# Scan a CIDR network
stegolinopy 192.168.1.0/24 -p 22,80,443

# JSON output
stegolinopy 192.168.1.7 -p 443 --format json

# Verbose logging
stegolinopy 192.168.1.7 -p 80 --verbose

# Scan restriction policy (default: private only)
stegolinopy 8.8.8.8 -p 53 --scan-range any          # allow public IPs
stegolinopy 10.0.0.0/8 -p 22 --scan-range public    # only public ranges allowed
stegolinopy 0.0.0.0/0 -p 1-1024 --deny-range 192.168.0.0/16  # extra deny list

# Force the UI language (default: system locale; STEGOLINOPYPY_LANG env works too)
stegolinopy 192.168.1.7 -p 80 --lang de

# Scan history: list recent runs, compare two of them
stegolinopy --history-list                    # newest first
stegolinopy --history-list --format json --history-limit 5
stegolinopy --history-diff 3 7                 # new vs. resolved findings

# Analyze a classic libpcap capture instead of scanning (no scan, no history)
stegolinopy --analyze-pcap capture.pcap --format json
```

### All flags

| Flag | Default | Meaning |
|---|---|---|
| `range` (positional) | — | The one range to scan: a start-end range (`10.0.0.1-10.0.0.50`), a CIDR (`10.0.0.0/24`), or a single IP; one range covers at most 65,536 addresses; missing range exits 1 |
| `-p, --ports` | — | Ports: individual (`80 443`), lists (`80,443`), ranges (`1-1024`); omit for host-scoped modules only |
| `--timeout` | `2.0` | Per-connection timeout in seconds; validated against 0.1–60.0 (out of bounds exits 2) |
| `--concurrency` | `64` | Max concurrent in-flight probes (single source of truth: `DEFAULT_CONCURRENCY`); validated against 1–4096 (out of bounds exits 2) |
| `--format` | `text` | `text`, `json`, `csv` or `html` |
| `--self-test` | off | Loopback smoke test: spins up local servers, scans them with every registered module, no network needed |
| `--osi-model` | off | Print the ISO/OSI 7-layer mapping of stegolinopy's protocols/components, then exit |
| `--analyze-pcap` | — | Read a classic libpcap capture (DLT_EN10MB) and print its conversations as a report in `--format`; no scan, no history recording |
| `--wake` | — | Send Wake-on-LAN magic packets to these MAC literals (`--wake 3c:22:fb:00:11:22`, repeatable); the explicit opt-in for waking — no scan, no history recording |
| `--history-list` | off | Print the most recent recorded scans, then exit (`--history-limit` caps the rows; `--format json` for machine-readable output) |
| `--history-diff` | — | Compare two recorded scans by id (`OLD NEW`): new vs. resolved findings; no scan |
| `--history-limit` | `20` | How many recent scans `--history-list` shows |
| `-v, --verbose` | off | DEBUG logging |
| `--scan-range` | `private` | Restriction mode: `private`, `public`, or `any` |
| `--allow-range` | — | Comma-separated CIDRs that may be scanned even in `private` mode |
| `--deny-range` | — | Comma-separated CIDRs that are never scanned (deny wins over allow wins over mode) |
| `--lang` | system locale | UI language: `en`, `de`, `fr` |

Text output is a summary line (`Scanned N targets, M findings`) followed by one `[severity] module: summary (target) [L# Layer]` line per finding. JSON output serializes each finding's capture as hex and frames as objects:

```json
{"module": "tlsprobe", "severity": "info", "summary": "...", "target": {"host": "...", "port": 443},
 "key": "", "data": {}, "capture": "1603030001...", "frames": [{"direction": "c2s", "size": 621}], "osi_layer": 7}
```

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Success (scan completed, `--self-test`, `--osi-model`, or `--wake` with every packet sent) |
| `1` | No targets parsed, an unreadable/malformed `--analyze-pcap` file, a `--wake` packet that could not be sent, or an unexpected error (message on stderr) |
| `2` | A target was blocked by the restriction policy, an invalid or oversized range spec, an invalid port spec, an invalid `--wake` MAC, or `--timeout`/`--concurrency` was out of bounds (0.1–60.0 s / 1–4096) |
| `130` | Interrupted (Ctrl-C / `KeyboardInterrupt`) |

### Environment variables

| Variable | Effect |
|---|---|
| `STEGOLINOPYPY_LANG` | Force the UI language (overridden by CLI `--lang`; default otherwise: system locale → English) |
| `STEGOLINOPYPY_LOG_LEVEL` | Logging level: name (`debug`, `info`, ...) or number (`10`, `20`, ...); overrides the `--verbose` default |
| `NVD_API_KEY` | API key for the NVD CVE API 2.0; lifts the unauthenticated rate limit from ~5 requests/30 s to ~50 requests/30 s. Never logged, never echoed in errors |
| `STEGOLINOPYPY_PROJECT_ROOT` | Used by the GUI's **Run Tests** button to locate the repository when running from an installed package |
| `STEGOLINOPYPY_GUI_TESTS` | Set to `1` to include the GUI tests in a `pytest` run (they open real windows); excluded by default |
| `STEGOLINOPYPY_FUZZ_SEED` | Seeds the parser fuzz corpus (`tests/test_fuzz.py`); default `20261226` keeps CI reproducible — change it to explore new garbage locally |
| `STEGOLINOPYPY_HISTORY_DB` | Path to the scan-history sqlite3 database (default `~/.stegolinopy/history.db`) |
| `STEGOLINOPYPY_PROFILES` | Path to the timing-template JSON (default `~/.stegolinopy/profiles.json`); the GUI's named timeout+concurrency presets |
| `STEGOLINOPYPY_WEB_PASSWORD` | The web app's shared login password; setting it gates every route behind an HMAC-signed session cookie, and a non-loopback bind then refuses to start without it (or `--insecure`) |

### CVE module & NVD rate limits

The `cve` module queries the public NVD API 2.0 and throttles itself to the unauthenticated rate limit (~5 requests/30 s). For faster bulk scans, set an [NVD API key](https://nvd.nist.gov/developers/request-an-api-key) in the environment and the client will use it automatically:

```bash
export NVD_API_KEY=your-key-here
stegolinopy 192.168.1.0/24 -p 80,443
```

## Scan restriction policy

By default stegolinopy refuses to scan public (non-private) addresses — a safety guard against accidentally probing the internet. `--scan-range {private,public,any}` selects the mode and `--allow-range`/`--deny-range` add explicit CIDR exceptions (deny wins over allow wins over mode). Blocked targets exit with code 2 and a clear error message.

In `private` mode, "private/reserved" means (see `PRIVATE_RANGES` in `engine/restriction.py`): RFC 1918 (`10/8`, `172.16/12`, `192.168/16`), loopback (`127/8`, `::1`), link-local (`169.254/16`, `fe80::/10`), carrier-grade NAT (`100.64/10`), documentation/test nets (`192.0.2/24`, `198.51.100/24`, `203.0.113/24`), multicast/reserved (`224/4`, `240/4`, `ff00::/8`), and IPv6 unique-local (`fc00::/7`). The range spec is IP literals only — hostnames are not accepted anywhere, so nothing resolves unexpectedly.

## GUI

```bash
stegolinopy-gui        # or: python -m stegolinopy.gui
```

Features:

- **Seven-tab main window** — a compact web-style brand bar sits on top (brand
  title, a `v…` version chip, the tagline, a click-to-cycle mascot, the
  language picker and the dark-mode toggle), above a flat tab strip:
  📡 Scan / 🔬 Analysis / 🌐 Devices / 🛡 CVE / 🌊 Flow / 🕘 History / 🧰 Tools.
  The Scan tab is the web app's card rhythm — a labeled input grid, the
  port-preset + timing + restriction sub-row, a progress card with status
  line and determinate bar, a live pipeline-stage strip, a severity-chip +
  export/import toolbar, the protocol-findings table and the details/help
  strip over the activity canvas; the Analysis tab holds the hexdump + OSI
  layer tree and is selected automatically when a finding is analyzed; the
  Devices tab is the hybrid network graph (passive ARP-cache fill + live
  TCP-connect sweep + reverse-DNS naming around the applied CIDR cover, with
  a hover tooltip and a detail table); the CVE tab is the CVE dashboard
  (gradient hero banner with clickable severity badges, the CVE table, an
  inline record pane); the Flow tab embeds the protocol-dataflow animation;
  the History tab embeds the recorded-scan browser; the Tools tab keeps the
  two remaining developer tools (Run Tests, OSI Model explorer), so no single
  page overflows a small screen
- Range/ports/timeout/concurrency inputs — every field validates before a scan starts (timeout 0.1–60.0 s, concurrency 1–4096, ports 0–65535, range spec expanded to CIDR blocks) with translated error messages, and hover tooltips explain what each field accepts
- **Scan restriction policy** — a segmented control (Private only / Public only / Any; radio buttons in the ttk fallback) mirrors the CLI `--scan-range` flag; scanning public addresses always asks for confirmation first
- **Port presets** — one click fills the ports field with the top well-known ports (all 58 entries of `services.TOP_PORTS`, derived from the catalog), 1-1024, or the full 1-65535 range (full sweeps are concurrency-bounded)
- **Timing templates** — named timeout+concurrency presets next to the port presets: pick a built-in (**fast** / **balanced** / **patient**) or save the current spinbox pair as your own (💾) and delete user templates (🗑); user templates persist in `~/.stegolinopy/profiles.json` (env override `STEGOLINOPYPY_PROFILES`)
- **Single Range field** — one text box takes the whole scan target: a start-end range (`192.168.1.1-192.168.1.254`), a CIDR (`192.168.1.0/24`), or a single IP; the engine expands it to the smallest set of CIDR blocks (IPv4 and IPv6, endpoint order self-corrects — no CIDR math needed); one range covers at most 65,536 addresses
- Module checkboxes (generated from the registry)
- **"What is this good for?" pane** — click a module checkbox, a port preset (or the `?` button), a table column header, or a findings row, and the pane explains what that piece of information means and why it matters (module purpose, port service catalog via `services.describe_port`, column semantics)
- **Galloping mascot personalities** — while a scan runs, a pixel-art mascot gallops (4 legs, wagging tail) next to a shimmering progress bar and a live finding counter, introducing itself in the current language; it stops when the scan finishes. Three personalities await a click on the brand-bar mascot: the classic **stegosaurus** (steady gallop), a feisty **tyrannosaurus** (fast stride, RAWRR!) and a sleepy **diplodocus** (slow, long of neck, z Z z) — each with its own sprite, animation tempo, mood glyphs and self-introduction poem; a high-severity finding makes the mascot exclaim. This is all artwork I was able to create. Yes, it is really a stegosaurus. Or at least it should look like one... :-)
- **Brand bar** — a compact web-style header pinned on top carries the brand title, a `v…` version chip, the tagline and a clickable mascot (click it to cycle the personality), with the language picker and the dark-mode toggle at the right edge; it repaints on theme flip and language switch. The mascot doubles as the window icon on X11/Windows, and the dark palette is the first-launch default
- **Language dropdown** — switch between English, German, and French at runtime; all open windows re-render immediately (main window and its embedded flow/history panels and pipeline strip, plus the standalone flow/pipeline windows and the OSI explorer)
- **Scrollable pages** — every window body scrolls (mouse wheel or scrollbars) when it is taller or wider than the window; the window also opens sized to fit its content
- **Start Scan** / **Stop** — bounded-concurrency scan in a worker thread; Stop cancels cooperatively via `ScanContext`
- **Self-Test** — runs all selected modules against a local server
- **Run Tests** — opens a dedicated window that runs `pytest tests/` and streams the output live; the main window stays fully usable (scans can run while the suite goes)
- **Flow** — the animated client/server protocol dataflow, embedded as its own tab (click a lane to explain the step); `stegolinopy-flow` opens the same animation as a standalone window
- **Pipeline** — a live pipeline-stage strip on the Scan tab shows the seven engine stages as tokens arrive; `stegolinopy-analysis` opens the full animation + data explorer window (see below)
- **OSI model** — the 7-layer model with every protocol stegolinopy speaks mapped onto it (see "ISO/OSI model" below)
- **Analyze** — double-click a findings row (or right-click → Analyze) for the hexdump + protocol layer tree of the selected finding (the Analysis tab)
- **Export JSON** — full report including hex-encoded captures
- **Export PCAP** — writes the captured wire bytes of every finding as a libpcap `.pcap` file (one Ethernet/IPv4/TCP-or-UDP packet per capture chunk, Wireshark/tcpdump-readable; GUI only)
- **Export CSV / Export HTML** — portable report shapes: CSV (RFC 4180, spreadsheet-ready) and a self-contained HTML page with severity-tinted cells; both also available from the CLI via `--format csv` / `--format html`
- **Import JSON** — appends the findings of a saved JSON report back into the tables (capture bytes and frames survive the round trip, so hexdump/layer-tree analysis keeps working on imported rows)
- **Import PCAP** — reads a classic libpcap capture (`*.pcap`/`*.cap`, Wireshark/tcpdump-style) and appends one info-level finding per TCP/UDP/ICMP conversation (module `pcap`); TCP streams are reassembled at their wire sequence numbers, so the hexdump/layer-tree analysis works on imported captures
- **History** — every completed scan is recorded in a sqlite3 database (`~/.stegolinopy/history.db`, overridable with `STEGOLINOPYPY_HISTORY_DB`); the History tab lists past runs, diffs exactly two of them (new vs. resolved findings) and deletes old ones. The CLI records real scans the same way (best effort; `--self-test` is never recorded)
- **Keyboard shortcuts** — `Cmd/Ctrl+Enter` starts a scan, `Cmd/Ctrl+L` clears findings, `Esc` cancels a running scan; hover tooltips explain every control
- **CVE details window** — selecting a CVE row shows its full record in the inline pane at the bottom of the CVE tab; double-clicking opens a dedicated non-modal window with every NVD field (ID, severity, CVSS score, dates, CPE, description) plus a plain-language justification of why the entry was reported (both views render through one shared field builder)
- **Devices tab — hybrid network discovery** — starting a scan populates the Devices tab in three passes: first the OS ARP cache is read passively and every in-range entry is plotted instantly (no packets sent), then a bounded TCP-connect sweep (22/80/443/445/3389, gated by the restriction policy, capped at 4096 addresses per range) upgrades hosts to "live" as they answer and measures the connect latency, then a bounded reverse-DNS pass names the discovered hosts; the graph plots each device as a pill around the CIDR cover's hub node (hover a pill for its full record), and the detail table below lists every device with status, IP, hostname, MAC, vendor, open ports + service names, latency and interface — click a pill or a row to select the device in both views
- **Wake-on-LAN — CLI opt-in only** — waking a machine has a persistent physical side effect, so the `wol` transmitter is deliberately not part of any scan: no registry entry, no GUI checkbox. Wake explicitly from the CLI: `stegolinopy --wake 3c:22:fb:00:11:22` (MAC literals only, colon- or dash-separated; sends the classic 102-byte magic packet three times to 255.255.255.255:9). The GUI still renders `wol` rows from older saved reports imported via **Import JSON**, icon and help included
- **Two findings tables, two tabs** — CVE findings live only in the dedicated CVE table (CVE tab); the Protocol Findings table (Scan tab) holds everything else (portscan, banner, httpprobe, tlsprobe, snmp, icmp, arpscan, rdns, osfingerprint, discovery, sshprobe, ntpprobe, quicprobe, wsprobe, dnsprobe, smtpprobe, ftpprobe, redisprobe, mqttprobe, modbusprobe, vncprobe, ldapprobe). Both share the same model, sorting, severity colours and filter bar.
- **Findings filter + row context menu** — the filter bar above the tables live-narrows both tables to rows matching the typed text (any cell, case-insensitive) and/or the chosen severity; the model, sorting and exports always see the full list. Right-click (or ctrl-click) a row for quick actions: analyze, copy summary/target, filter by that finding's severity, module or host.
- Results table has a **Capture** column showing captured byte counts, a **Frames** column showing per-finding TCP segment counts, a **Timing** column showing how long each probe ran (measured GUI-side per module+target; imported findings show `-`), and an **OSI Layer** column mapping every finding to where it lives in the ISO/OSI model (L4 Transport for open ports, L7 Application for banners/HTTP/SNMP, L3 Network for ICMP, L2 Data Link for ARP/MAC).
- **Findings per OSI layer** — the OSI Model window's layer buttons (L1-L7) are tinted when findings were observed at that layer; selecting one lists the findings from the last scan run that live there in its detail pane.

Double-click a row (or right-click → Analyze) to open the protocol analysis pane. Only findings that actually transferred bytes on the wire have captures (`banner`, `httpprobe`, `tlsprobe`, `snmp`, `discovery`, `sshprobe`, `ntpprobe`, `quicprobe`, `wsprobe`, `dnsprobe`, `smtpprobe`, `ftpprobe`, `redisprobe`, `mqttprobe`, `modbusprobe`, `vncprobe`, `ldapprobe`); `portscan` and `icmp` only check liveness.

### Protocol dataflow animation

```bash
stegolinopy-flow        # or: python -m stegolinopy.gui_flow
```

Animated client/server lanes (DNS, TCP, TLS, HTTP, ICMP, APP) with Play/Pause/Step/Reset and speed control.

### Analysis pipeline animation + data explorer

```bash
stegolinopy-analysis    # or: python -m stegolinopy.gui_analysis
```

Two linked views in one window:

- **Pipeline animation** — tokens travel through the real pipeline stages (Targets -> Engine -> Modules -> Capture -> Parser -> Findings -> GUI) with per-stage detail logging.
- **Data explorer** — for the selected finding: capture stats, hexdump, the application-layer tree (TLS/HTTP/SSH/raw via `parse_bytes`, X.509 certificates via `parse_certificate_chain`), the **packet-level framing** (IPv4/IPv6/TCP/UDP/ICMP headers via `parse_packets`, DNS on port 53), the TCP frame summary, and the Finding JSON. A finding combobox switches between all results.

The Scan tab's pipeline-stage strip reflects the running scan live as tokens arrive; the standalone command runs the full animation + data explorer with demo data.

## Web app

A local browser UI over the same Tk-free engine — the tkinter GUI keeps running in parallel, untouched.

```bash
pip install "stegolinopy[web]"
stegolinopy-web                    # serves http://127.0.0.1:8765
python -m stegolinopy.web          # same server, module form
```

The built SPA ships inside the package, so the install needs no Node — `stegolinopy-web` is a console script that `pyproject.toml` maps under `[project.scripts]` to `stegolinopy.web.server:main`. The interface has five tabs — **Scan** (inputs with the restriction-policy picker, start/stop, **live** progress and findings over a WebSocket feed, a findings table with free-text filter, severity chips, and column sorting, a detail drawer with finding JSON, raw hexdump, and OSI tree, and JSON/CSV/HTML/PCAP exports), **Devices** (live discovery graph and table fed by an ARP-cache + TCP-sweep + reverse-DNS worker), **CVE** (every recorded NVD hit), **Flow** (protocol-step animation), and **History** (recorded runs with JSON/PCAP import, per-row export, diff and delete) — plus a cycling header mascot, a light/dark theme toggle, and EN/DE/FR language switching. The REST surface additionally exposes JSON/PCAP import, the built-in self-test, pipeline-stage animation data, and recorded-scan exports — the SPA wires all four up: import buttons and export links in the History tab, a Self-Test button in the Scan form, and a live pipeline-stage strip under the scan progress.

**Security:** set `STEGOLINOPYPY_WEB_PASSWORD` to gate the app behind an HMAC-signed session cookie (HttpOnly, SameSite=Strict, a 7-day TTL) — every route except a small public allowlist, with a login overlay in the SPA and a sign-out button in the header; logins are throttled to 5 per client per 60 s. With no password, a loopback bind stays auth-free (your own machine), but `--host 0.0.0.0` (and the Docker image) then **refuses to start** unless you also pass `--insecure` — fail-closed, so an unauthenticated app is never exposed by accident. The scan-restriction policy (private ranges by default) still applies to every request.

A `Dockerfile` and `docker-compose.yml` at the repo root containerize the app with a persistent history volume. Caveat: Docker's VM cannot reach the LAN at layer 2, so `arpscan`, `discovery`, and `wol` do not work in-container — run natively for LAN discovery. Full architecture, the REST/WS reference, and the contributor workflow: [docs/web.md](docs/web.md).

## Python API

The package root exposes the scanner without reaching into subpackages (`stegolinopy.__all__`): `parse_targets`, `ScanRunner`, `default_registry`, `format_text`, `format_json`.

```python
import asyncio
from stegolinopy import parse_targets, ScanRunner, default_registry, format_text
from stegolinopy.core.models import ScanContext

async def scan():
    targets = parse_targets("192.168.1.1-192.168.1.254", ["80", "443"])
    registry = default_registry()
    runner = ScanRunner(registry.all(), concurrency=64)

    report = await runner.run(targets, ctx=ScanContext(timeout=2.0))
    print(format_text(report))

asyncio.run(scan())
```

`parse_targets(spec, ports, policy=...)` takes exactly one range spec — a start-end range (`10.0.0.1-10.0.0.50`), a CIDR (`10.0.0.0/24`), or a bare IP; hostnames are deliberately not accepted, and one spec may cover at most 65,536 addresses. Port specs support individual ports, comma lists, and ranges. The `ScanRunner` fans targets out to modules with bounded concurrency and honours cooperative cancellation via `ScanContext`. Everything in `stegolinopy.analysis` is importable as a pure parsing toolkit (no Tkinter needed — the Tkinter-backed views are lazy-loaded via PEP 562).

## Internationalization

All user-facing strings (CLI messages, GUI labels, report output) go through `stegolinopy.i18n.tr(key, **kwargs)`. Three languages ship out of the box:

- **English** (`translations_en.py`) — the fallback table
- **German** (`translations_de.py`)
- **French** (`translations_fr.py`)

All tables are key-symmetric — currently 724 keys each; `tests/test_i18n.py` enforces the symmetry. Language selection order: CLI `--lang` → `STEGOLINOPYPY_LANG` environment variable → system locale → English. The GUI additionally exposes a runtime language dropdown.

Adding a language: create `translations_xx.py` with a `TABLE: dict[str, str]`, call `register_language("xx", TABLE)` and extend `SUPPORTED_LANGUAGES`/`LANGUAGE_NAMES` — tables self-register via `stegolinopy/__init__.py`, and the GUI dropdown picks the language up automatically. Every key must exist in the English fallback table; unknown keys render as the key itself (visible in UI, easy to catch).

## Logging

Every entry point (CLI and all GUIs) configures console logging via `stegolinopy/logging_setup.py`. The level defaults to INFO (DEBUG with `--verbose`) and can be overridden with the `STEGOLINOPYPY_LOG_LEVEL` environment variable (level name or number, e.g. `debug` or `10`).

## Built-in modules

| Module | Scope | What it does | Captures wire bytes? |
|---|---|---|---|
| **portscan** | host:port | TCP connect port scanner (open / closed / filtered) | no |
| **banner** | host:port | Banner grabbing from open ports | yes |
| **httpprobe** | host:port | HTTP/HTTPS HEAD request probe; security headers rated (HSTS / CSP = medium, X-Content-Type-Options / X-Frame-Options / Referrer-Policy = low) | yes |
| **icmp** | host | ICMP echo (ping) host discovery (raw socket; degrades gracefully without privileges) | no |
| **tlsprobe** | host:port | TLS certificate inspection via tee-proxy capture; cert issues rated by severity (expired / hostname mismatch = high, self-signed / weak key / weak signature / not-yet-valid = medium, expiring soon = low) | yes |
| **snmp** | host:port | SNMP v2c hardware discovery (queries MIB-2 sysDescr/sysName/sysObjectID on routers/switches/APs/printers, classifies the device) | yes |
| **arpscan** | host | ARP cache / MAC discovery (maps local-link IPs to hardware addresses with OUI vendor lookup) | no |
| **cve** | host:port | NVD CVE lookup for the software behind each open port (service→CPE mapping, banner version parsing, queries NVD API 2.0) | no |
| **rdns** | host | Reverse/forward DNS resolution (PTR record behind each target IP, plus the A records behind the resulting hostname — both directions cross-checked) | no |
| **osfingerprint** | host | OS family estimation (IP TTL heuristic — initial TTL 64/128/255 — combined with OS-revealing service banners) | no |
| **discovery** | host | Local discovery services (SSDP/UPnP M-SEARCH on UDP/1900, mDNS PTR query on UDP/5353, NetBIOS node-status on UDP/137) | yes |
| **sshprobe** | host:port | SSH server identification: client identity string, server banner, KEXINIT algorithm analysis (key exchange, cipher, MAC, compression) | yes |
| **ntpprobe** | host | NTP mode-3 client probe (UDP/123): stratum, poll interval, precision, reference clock | yes |
| **quicprobe** | host | QUIC long-header Initial probe (UDP/443): decodes Version Negotiation / Initial replies | yes |
| **wsprobe** | host:port | WebSocket upgrade probe (RFC 6455 handshake; TLS automatically on 443/8443) | yes |
| **dnsprobe** | host | DNS resolver probe (UDP/53): standard A query, RCODE / answer-record analysis | yes |
| **smtpprobe** | host:port | SMTP server probe (TCP/25): 220 greeting, EHLO extension list (STARTTLS, AUTH, SIZE, ...) | yes |
| **ftpprobe** | host:port | FTP server probe (TCP/21): 220 greeting, SYST system type, QUIT — no login | yes |
| **redisprobe** | host:port | Redis probe (TCP/6379): PING, then INFO server (version, mode, uptime) — read-only | yes |
| **mqttprobe** | host:port | MQTT broker probe (TCP/1883): clean-session CONNECT, CONNACK return code decoded | yes |
| **modbusprobe** | host:port | Modbus TCP probe (TCP/502): MBAP frame, Read Exception Status (function 0x07) | yes |
| **vncprobe** | host:port | VNC/RFB probe (TCP/5900): version greeting, security-type list — never authenticates | yes |
| **ldapprobe** | host:port | LDAP probe (TCP/389): BER-encoded anonymous BindRequest, result code decoded | yes |
| **wol** | MAC literal | Wake-on-LAN transmitter — deliberately *not* part of the default scans (waking has a persistent physical side effect): `stegolinopy --wake 3c:22:fb:00:11:22` sends the classic magic packet (6×0xFF + MAC×16, three times) to 255.255.255.255:9 | yes |

Host-scoped modules report nothing for targets with an explicit port; silence is normal when a host does not answer. The GUI's module checkboxes are generated from the registry automatically.

## ISO/OSI model

`stegolinopy.analysis.osi_model` maps every protocol and stegolinopy component onto the 7-layer model; the layer registry (`OsiLayer`, `OSI_LAYERS`, `osi_layer_for()`) lives in `stegolinopy.core.models`. `Finding.osi_layer()` exposes each finding's layer. The mapping backs:

- the GUI's **OSI Model** window (also `python -m stegolinopy.gui_osi`) — besides the protocol/component list per layer, it shows the findings from the last scan run that live at the selected layer
- the findings table's **OSI Layer** column (e.g. `L4 Transport`, `L2 Data Link`)
- the CLI text report (`[L7 Application]` suffix per finding line)
- the JSON export (`osi_layer` field per finding)
- `stegolinopy --osi-model` prints the full mapping as text

## Raw wire capture

`stegolinopy.analysis.capture.WireCapture` is a local TCP tee proxy: it listens on loopback, forwards every byte to the real target, and records both directions. `tlsprobe` uses it to capture genuine TLS handshake bytes (no raw-socket privileges needed). Captured bytes are hex-encoded in JSON exports and shown in the GUI's hexdump/layer-tree pane.

`WireCapture.frames()` additionally returns per-segment records `(direction, size)` in arrival order, so you can see how traffic was split into TCP segments (client→server vs server→client).

Captures written by **Export PCAP** (or any classic libpcap file with Ethernet/IPv4 frames) can be read back: `stegolinopy.analysis.pcapreader.read_pcap()` dissects every frame into typed `PcapPacket` records, groups them into bidirectional `Conversation`s, reassembles TCP streams at their wire sequence numbers, and bridges the result into info-level findings via `PcapFile.to_findings()` (CLI `--analyze-pcap`, GUI **Import PCAP**).

## Byte-level protocol analysis

`stegolinopy.analysis.parser.parse_bytes()` turns captured payloads into a `Layer` tree:

- **TLS**: record framing (content type, version, length) + handshake messages (ClientHello, ServerHello, ...) with deep field parsing: version, random, session ID, cipher suites, compression, extensions (SNI server_name, ALPN, supported versions, key_share, ...)
- **HTTP**: status line, headers with byte offsets/lengths
- **SSH**: banner parsing
- Anything else: generic raw-data stats

`stegolinopy.analysis.parser.parse_frames()` summarizes the segment records into a `TCP Frames` layer (per-direction byte counts and one child layer per segment). The GUI's **Frames** column shows the segment count per finding; double-clicking a row renders the frame summary plus the parsed protocol tree.

`stegolinopy.analysis.packets.parse_packets()` adds wire-level framing on top: it scans a capture for IPv4 datagram boundaries and decodes each header (version, IHL, TTL, protocol, source/destination, checksum) plus the transport header by protocol number — TCP segments (ports, seq/ack, flags, window), UDP datagrams (ports, length), and ICMP echo (type/code, id, seq) — as Layer trees with named fields, byte offsets, and well-known port names. UDP traffic on ports 53/5353 is additionally decoded as DNS.

`stegolinopy.analysis.packets.parse_packets_v6()` does the same for IPv6: `parse_ipv6_header()` decodes the 40-byte fixed header (version, traffic class, flow label, payload length, next header, hop limit, source/destination) and frames consecutive datagrams.

`stegolinopy.analysis.dns.parse_dns()` decodes DNS messages (RFC 1035): header flags (QR/TC/RD, response code), question sections, and resource records (A, AAAA, NS, CNAME, MX, TXT, SRV) with name-compression pointer handling.

`stegolinopy.analysis.certs.parse_certificate_chain()` decodes the TLS Certificate handshake message: each DER certificate is walked with a minimal ASN.1 TLV reader to extract version, serial, signature algorithm, issuer/subject DN, validity, SPKI algorithm, public-key size, and extension OIDs — with no crypto library. It is wired into `parse_bytes()` automatically when a Certificate handshake (type 11) is decoded.

`stegolinopy.analysis.protocols` adds deeper application/transport parsers on top of the Layer tree:

- **TLS fingerprints**: `ja3_fingerprint()` (MD5 of version,ciphers,extensions) and `ja4_fingerprint()` (SHA256-based deterministic variant) from a ClientHello body
- **QUIC**: `parse_quic_initial()` decodes long-header Initial/0-RTT/Handshake/Retry packets (header form, version, DCID/SCID) — truncated input yields "(truncated)" fields, never raises
- **NTP**: `parse_ntp()` decodes the 48-byte header (LI/VN/Mode, stratum, poll/precision, root delay/dispersion, all four timestamps as ISO datetimes)
- **WebSocket**: `parse_websocket_handshake()` extracts the upgrade request headers
- **HTTP/2**: `detect_http2_preface()` + `parse_http2_frames()` frame the binary protocol after the 24-byte preface
- **Entropy**: `payload_entropy()` (Shannon bits/byte) and `classify_entropy()` (text/structured/compressed/encrypted) for any captured payload

`stegolinopy.services` is the port catalog: `lookup(port)` returns the service name/description/purpose for a port, `describe_port(port)` renders a one-line explanation used by the GUI, and `TOP_PORTS` — derived from `SERVICE_CATALOG` (58 entries), so the preset can never drift from the catalog — backs the GUI's port presets.

## Adding custom modules

1. Create a new file in `src/stegolinopy/modules/`:

```python
from stegolinopy.core.module import ScanModule
from stegolinopy.core.models import Finding, ScanContext, Target

class MyModule(ScanModule):
    name = "mymodule"

    async def run(self, target: Target, ctx: ScanContext) -> list[Finding]:
        # Your scan logic here
        return [Finding(...)]
```

2. Register it in `src/stegolinopy/modules/__init__.py`:

```python
from .mymodule import MyModule

def default_registry() -> ModuleRegistry:
    registry = ModuleRegistry()
    # ... existing registrations ...
    registry.register(MyModule())
    return registry
```

The GUI module checkboxes are generated from the registry automatically. If your module reads response lines, use `core.netio.read_line_bounded()` for one-shot reads and `core.netio.BoundedLineReader` for sequential multi-line reads on one connection (see [Example usage](docs/example_usage.md#writing-a-custom-module)).

## Testing & development

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pre-commit install        # optional: run ruff/mypy/bandit/vulture on commit
pytest tests/             # real local servers (loopback TCP/TLS/HTTP fixtures), no mocks
```

Quality gates (all enforced in CI and by the pre-commit hooks):

- **ruff** — lint + import sorting (rules: pycodestyle, pyflakes, pyupgrade, flake8-bugbear/simplify/comprehensions, isort)
- **mypy** — static typing (`check_untyped_defs`, strict-ish settings)
- **bandit** — SAST; `# nosec` comments only where justified (e.g. `subprocess` in the GUI's Run Tests button)
- **vulture** — dead-code detection (min confidence 80)
- **coverage** — CI gate `--cov-fail-under=75` (branch coverage), applied with the GUI tests enabled; deliberately not in `pyproject.toml`, because a plain local run excludes them and would always fail the gate. TLS fixtures generate a self-signed cert with the system `openssl`
- GUI tests need a display; on headless Ubuntu CI they run under `xvfb-run`

## GitHub Actions

- **CI** (`.github/workflows/ci.yml`): on every push to `main`/PR — ruff + mypy + vulture, bandit, the full test suite on Python 3.10–3.14 across Ubuntu and macOS (with xvfb for GUI tests on Linux), plus an sdist/wheel build validated with `twine check`.
- **Security Scan** (`.github/workflows/security-scan.yml`): weekly (Mondays) — bandit SAST, pip-audit dependency CVE check, and CodeQL analysis; reports uploaded as artifacts.
- **Network Scan** (`.github/workflows/network-scan.yml`): weekly (Mondays) scheduled stegolinopy scan, plus manual dispatch with custom `targets` (one host, CIDR or range spec) and `ports` inputs; runs the loopback self-test and uploads results as an artifact.

## Troubleshooting

- **`icmp` finds nothing / "raw socket unavailable"** — raw ICMP sockets need privileges (Linux: root or `CAP_NET_RAW`; macOS: normal users cannot open them). The module degrades gracefully: it logs a debug line and moves on rather than failing the scan. `portscan`/`rdns`/`discovery` need no privileges.
- **GUI won't start: no Tcl/Tk** — `tkinter` ships with the official Python installers but is a separate OS package on some Linux distros (e.g. `apt install python3-tk`). The CLI and the pure parsing toolkit work without Tkinter (the analysis views are lazy-loaded).
- **CVE module reports nothing** — vendor names in the service→CPE mapping must match the NVD CPE dictionary exactly (OpenSSH is listed under `openbsd`, not `openssh`), and services without a CPE entry (telnet, ntp, tftp, ...) produce an info finding with a lookup hint instead. API failures never abort the scan.
- **Scans of public IPs blocked** — that's the default restriction policy working as designed; see [Scan restriction policy](#scan-restriction-policy).
- **`wol` doesn't wake a machine** — routers do not forward `255.255.255.255`, so the magic packet only reaches NICs on the local broadcast domain; waking is explicit opt-in (`--wake`) and accepts MAC literals only — there are no hostname or ARP-cache lookups.
- **Devices tab empty** — enter a range and start a scan: the passive ARP fill only plots entries inside the scanned CIDR cover, and the live sweep is capped so an enormous range cannot exhaust the machine.
- **NVD lookups are slow** — the unauthenticated rate limit is ~5 requests/30 s; set `NVD_API_KEY` to lift it.

## License

MIT License - see LICENSE file for details
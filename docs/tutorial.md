# stegolinopy Tutorial

Last updated: 2026-12-31 18:50

A visual, step-by-step guide to installing, scanning, and analyzing with stegolinopy.

> **Private experimentation.** This project exists to explore what Python can do with networking — protocol parsing, async I/O, TLS inspection, GUI visualisation — using only the standard library. It is not a production-grade security tool. Only scan hosts you own or have explicit permission to test.

## Table of Contents

1. [What stegolinopy is](#1-what-stegolinopy-is)
2. [Installation](#2-installation)
3. [The architecture at a glance](#3-the-architecture-at-a-glance)
4. [Your first scan (CLI)](#4-your-first-scan-cli)
5. [Exit codes and environment variables](#5-exit-codes-and-environment-variables)
6. [The GUI tour](#6-the-gui-tour)
7. [The protocol dataflow animation](#7-the-protocol-dataflow-animation)
8. [The analysis pipeline animation + data explorer](#8-the-analysis-pipeline-animation--data-explorer)
9. [The web app](#9-the-web-app)
10. [Analyzing captured bytes](#10-analyzing-captured-bytes)
11. [Scanning programmatically (Python API)](#11-scanning-programmatically-python-api)
12. [Writing your own module](#12-writing-your-own-module)
13. [Internationalization](#13-internationalization)
14. [Development workflow](#14-development-workflow)
15. [Troubleshooting](#15-troubleshooting)
16. [Where to go next](#16-where-to-go-next)

---

## 1. What stegolinopy is

stegolinopy is a modular network scanner built on the Python standard library — zero runtime
dependencies for the scanner itself; the GUIs use the optional `customtkinter` extra for a
modern look and fall back to classic ttk styling when it is not installed. It ships twenty-three
built-in scan modules — plus `wol`, an opt-in Wake-on-LAN transmitter that is deliberately not
part of the default registry:

| Module | Scope | What it does | Captures wire bytes? |
|---|---|---|---|
| `portscan` | host:port | TCP connect scan (open / closed / filtered) | no |
| `banner` | host:port | Grabs the banner from an open port | yes |
| `httpprobe` | host:port | HTTP/HTTPS HEAD probe, parses the response; security headers rated by severity | yes |
| `icmp` | host | ICMP echo (ping) host discovery | no |
| `tlsprobe` | host:port | TLS certificate inspection, captures the real handshake; cert issues rated by severity | yes |
| `snmp` | host:port | SNMP v2c hardware discovery (sysDescr/sysName/sysObjectID, device classification) | yes |
| `arpscan` | host | ARP cache → MAC discovery with OUI vendor lookup | no |
| `cve` | host:port | NVD CVE lookup for the software behind each open port (port/banner → CPE product/version → NVD API) | no |
| `rdns` | host | Reverse (PTR) + forward DNS resolution of every target, both directions cross-checked | no |
| `osfingerprint` | host | OS family guess from IP TTL (initial TTL 64/128/255) + OS-revealing service banners | no |
| `discovery` | host | SSDP/UPnP (UDP/1900), mDNS PTR (UDP/5353) and NetBIOS name service (UDP/137) probes | yes |
| `sshprobe` | host:port | SSH server identification: banner + KEXINIT algorithm analysis | yes |
| `ntpprobe` | host | NTP mode-3 client probe (UDP/123): stratum, poll, precision, reference clock | yes |
| `quicprobe` | host | QUIC long-header Initial probe (UDP/443) | yes |
| `wsprobe` | host:port | WebSocket upgrade probe (RFC 6455 handshake) | yes |
| `dnsprobe` | host | DNS resolver probe (UDP/53): A query, RCODE / answer analysis | yes |
| `smtpprobe` | host:port | SMTP greeting + EHLO extension decode (STARTTLS/AUTH/SIZE, ...) — read-only, never queues mail | yes |
| `ftpprobe` | host:port | FTP 220 greeting + SYST system fingerprint; never authenticates, never transfers | yes |
| `redisprobe` | host:port | Redis PING → `+PONG` (or `-NOAUTH`), then `INFO server` decoded into key:value pairs | yes |
| `mqttprobe` | host:port | MQTT 3.1.1 CONNECT → CONNACK return code: how the broker treats anonymous clients | yes |
| `modbusprobe` | host:port | Modbus TCP MBAP frame + function 0x07 Read Exception Status (ICS/SCADA fieldbus) | yes |
| `vncprobe` | host:port | VNC RFB version greeting + security-type list (None / VNC Auth / ARD, ...) | yes |
| `ldapprobe` | host:port | LDAP BER-encoded anonymous BindRequest → BindResponse result code | yes |
| `wol` | MAC literal | Wake-on-LAN magic packet: 6×0xFF + MAC ×16, broadcast three times to 255.255.255.255:9 — opt-in only via `--wake`, never part of a normal scan | yes |

**Scope** matters: host-scoped modules (`icmp`, `arpscan`, `rdns`, `osfingerprint`,
`discovery`, `ntpprobe`, `quicprobe`, `dnsprobe`) report nothing for targets with an explicit
port, and silence (no finding) is
normal when a host does not answer. Port-scoped modules (`portscan`, `banner`, `httpprobe`,
`tlsprobe`, `snmp`, `cve`, `sshprobe`, `wsprobe`, `smtpprobe`, `ftpprobe`, `redisprobe`,
`mqttprobe`, `modbusprobe`, `vncprobe`, `ldapprobe`) only run against `host:port` targets.
`wol` is the odd one out: waking a machine has a persistent physical side effect, so it is
deliberately not registered at all — you opt in explicitly (`--wake` in the CLI, or
instantiating `WolModule()` yourself), and it accepts MAC literals (`3c:22:fb:00:11:22`) only.
The magic packet only reaches NICs on the local broadcast domain (routers do not forward
255.255.255.255).

Every scan produces a `ScanReport` of `Finding`s, viewable as text, JSON, or in the GUI.

### The data model in one breath

Four dataclasses carry everything (`src/stegolinopy/core/models.py`):

- **`Target`** — a frozen `(host, port | None)` pair. `port=None` marks a host-scoped target.
- **`Finding`** — one observation: `module`, `target`, `severity`, `summary`, a stable machine-readable
  `key` (what the history diff compares on — never the translated summary), a JSON-serializable
  `data` dict, plus optional `capture` (raw wire bytes) and `frames` (per-segment
  `(direction, size)` records).
- **`ScanReport`** — the run's targets + findings; `to_json()` exports it.
- **`ScanContext`** — shared per-run state: `timeout`, `ssl_context`, `concurrency`, and
  cooperative cancellation (`cancel()` / `check()` — modules call `check()` inside loops).

Severity is a four-level scale every module uses consistently: `info` → `low` → `medium` → `high`.

## 2. Installation

> Absolute beginner? The standalone [Getting Started guide](getting_started.md)
> walks you through every step (venv activation, install extras, first scan,
> common errors) without assuming any prior knowledge.

Requires Python **3.10+**:

```bash
git clone https://github.com/mtsalamander/stegolinopy.git
cd stegolinopy
python -m venv .venv && source .venv/bin/activate
pip install -e .              # or: pip install -e ".[gui]" / ".[dev]"
```

Five console commands become available: `stegolinopy`, `stegolinopy-gui`, `stegolinopy-flow`, `stegolinopy-analysis`, `stegolinopy-web`.
`python -m stegolinopy` runs the same CLI entry point (it is also what the single-file zipapp built by
`scripts/build_pyz.py` dispatches into — zero-install distribution: one `.pyz` file, nothing but
Python 3.10+). The OSI teaching window has no console script — start it with `python -m stegolinopy.gui_osi`
or via the main GUI's **OSI Model** button.

Extras: `gui` pulls in `customtkinter` for the modern look; `dev` adds pytest, ruff, mypy,
bandit, vulture, pre-commit, and Pillow (only needed to regenerate the tutorial images).
On macOS the `dev` extra also pulls in `pyobjc-framework-Quartz`: the three app-screen pictures
(`gui.png`, `flow.png`, `analysis.png`) are real screenshots captured by
`scripts/capture_tutorial_screenshots.py`, while `docs/make_images.py` draws the one diagram
(`architecture.png`).

Sanity check everything works:

```bash
stegolinopy --self-test
# Self-test OK: 4 findings against local server
```

This spins up a loopback server, scans it with every registered module, and prints the findings — no network access required.

## 3. The architecture at a glance

![Architecture](img/architecture.png)

The design principle: **stable contracts in `core/`, everything else plugs into them.**

- `core/` — the contracts: `Target`, `Finding`, `ScanContext`, `ScanReport`, the `ScanModule` ABC, the `ModuleRegistry` (`register()` / `get()` / `names()` / `all()`), and `netio.py` (bounded line reads — stateless `read_line_bounded()` for one-shot reads, stateful `BoundedLineReader` for sequential multi-line reads — header sanitisation) that module authors reuse. Nothing here changes often.
- `engine/` — orchestration: `parse_targets()` turns one range spec (start-end range, CIDR, or bare IP — hostnames are deliberately not accepted) plus port specs into `Target` objects; `ScanRunner` executes modules with bounded concurrency and cooperative cancellation (one module failing never aborts the scan; per-target timeouts via `asyncio.wait_for`); `restriction.py` implements the scan-restriction policy; `selftest.py` runs the loopback smoke test.
- `modules/` — one file per scan type (24 of them; only 23 are registered — `wol` is an opt-in transmitter, deliberately absent from the default registry). The GUI's module checkboxes are generated from this registry.
- `analysis/` — the byte-level toolkit: `capture.py` (`WireCapture` tee proxy), `parser.py` (`parse_bytes()` protocol parser, `parse_frames()` TCP segment summary, `hexdump()`), `packets.py` (IPv4/IPv6 framing: `parse_packets()`, `parse_packets_v6()`, `parse_ipv4_header()`, `parse_ipv6_header()`), `protocols.py` (JA3/JA4 fingerprints, QUIC, NTP, WebSocket, HTTP/2, SSH KEXINIT, entropy classification, OS fingerprint), `certs.py` (X.509 DER walking), `dns.py` (RFC 1035), `nvd.py` (the NVD CVE API client used by the `cve` module), `snmp.py` (SNMP response decoding), `pcapreader.py` (classic libpcap reader), `osi_model.py` (the 7-layer mapping), `views.py` (Tkinter views, lazy-loaded).
- `output/` — report formatters: `reporters.py` (text/JSON), `csvhtml.py` (CSV/HTML), `pcap.py` (`findings_to_pcap()` — the wire captures back into a libpcap file).
- `gui.py` / `gui_flow.py` / `gui_analysis.py` / `gui_osi.py` — the main window (a seven-tab window under a compact brand bar), the dataflow animation, the pipeline animation + data explorer, and the ISO/OSI teaching window; `gui_cve.py` (CVE dashboard), `gui_devices.py` (hybrid network graph), `gui_history.py` (history browser), `gui_mascot.py` (pixel-art personalities), `gui_testrunner.py` (live pytest stream) are its specialised panes; `gui_theme.py` / `gui_common.py` / `gui_scroll.py` are the shared building blocks.
- `services.py` — the well-known port catalog (`SERVICE_CATALOG`: 58 entries; `TOP_PORTS`, the GUI's top-ports preset, is derived from it).
- Top-level helpers: `history.py` (sqlite3 scan store + scan-to-scan diff), `profiles.py` (named timing templates: timeout + concurrency presets), `importer.py` (reads exported JSON reports back into `Finding`s), `logging_setup.py` (shared console logging, `STEGOLINOPYPY_LOG_LEVEL` env override).

Adding a scan type never touches the core: one new file in `modules/`, one registration line (see [section 12](#12-writing-your-own-module)).

## 4. Your first scan (CLI)

```bash
# Scan common ports on one host
stegolinopy 127.0.0.1 -p 22 443

# A whole subnet
stegolinopy 192.168.1.0/24 -p 1-1024

# A host range, machine-readable output
stegolinopy 10.0.0.1-10.0.0.50 -p 80,443 --format json > report.json

# CSV / HTML reports for spreadsheets and browsers
stegolinopy 192.168.1.0/24 -p 1-1024 --format csv > report.csv
stegolinopy 192.168.1.0/24 -p 1-1024 --format html > report.html

# Service probes: point -p at the service's port (SMTP 25, FTP 21, MQTT 1883,
# Modbus 502, LDAP 389, VNC 5900, Redis 6379, ...)
stegolinopy 192.168.1.25 -p 25 --format json

# Wake a sleeping machine on your LAN — explicit opt-in, MAC literal only
stegolinopy --wake 3c:22:fb:00:11:22

# Compare your last two recorded scans (sqlite3 history store)
stegolinopy --history-list --history-limit 5
stegolinopy --history-diff 12 13

# Re-analyze a capture file without scanning (--format applies)
stegolinopy --analyze-pcap capture.pcap --format csv

# Print the ISO/OSI 7-layer mapping of stegolinopy's protocols, then exit
stegolinopy --osi-model
```

What a real run looks like (loopback self-test — no network needed):

```text
$ stegolinopy --self-test
Self-test OK: 4 findings against local server
  [info] banner: banner: STEGOLINOPY-SELFTEST 1.0
  [info] cve: no known product mapping for service 'unknown'; skipped CVE lookup
  [info] portscan: port 49622 is open (unknown)
  [info] wsprobe: WebSocket probe: STEGOLINOPY-SELFTEST 1.0
```

Useful flags:

| Flag | Default | Meaning |
|---|---|---|
| `-p, --ports` | — | Ports: individual (`80 443`), lists (`80,443`), ranges (`1-1024`); omit for host-scoped modules only |
| `--timeout` | `2.0` | Per-connection timeout in seconds; validated against 0.1–60.0 (out of bounds exits 2) |
| `--concurrency` | `64` | Max concurrent connections (single source of truth: `DEFAULT_CONCURRENCY`); validated against 1–4096 (out of bounds exits 2) |
| `--format` | `text` | `text` (default), `json`, `csv` or `html` |
| `--scan-range` | `private` | Restriction policy: `private`, `public`, or `any` |
| `--allow-range` | — | Extra CIDR ranges that may be scanned even in `private` mode |
| `--deny-range` | — | CIDR ranges that are never scanned (deny wins over allow/mode) |
| `--self-test` | off | Loopback smoke test, no network needed |
| `--osi-model` | off | Print the ISO/OSI 7-layer mapping of stegolinopy's protocols, then exit |
| `--analyze-pcap` | — | Read a classic libpcap capture and print its conversations as a report (`--format` applies); no scan, no history recording |
| `--wake` | — | Send Wake-on-LAN magic packets to these MAC literals (repeatable) and exit — the explicit opt-in for waking; MAC literals only, no scan, no history recording |
| `--history-list` | off | Print the most recent recorded scans and exit; `--history-limit` caps the rows, `--format json` makes it machine-readable |
| `--history-diff` | — | Compare two recorded scans by id (`OLD NEW`): what the newer run added and what it resolved; no scan |
| `--history-limit` | `20` | How many recent scans `--history-list` shows |
| `--lang` | system locale | UI language: `en`, `de`, `fr` (or `STEGOLINOPYPY_LANG` env) |
| `-v, --verbose` | off | DEBUG logging |

Text output is a summary line (`Scanned N targets, M findings`) followed by one
`[severity] module: summary (target) [L# Layer]` line per finding. JSON output serializes each
finding's capture as hex and frames as objects:

```json
{"module": "tlsprobe", "severity": "info", "summary": "...", "target": {"host": "...", "port": 443},
 "key": "", "data": {}, "capture": "1603030001...", "frames": [{"direction": "c2s", "size": 621}], "osi_layer": 7}
```

### Scan restriction policy

By default stegolinopy only scans private/reserved ranges — a safety guard against
accidentally probing the public internet. In `private` mode "private/reserved" means
(`PRIVATE_RANGES` in `engine/restriction.py`): RFC 1918 (`10/8`, `172.16/12`, `192.168/16`),
loopback (`127/8`, `::1`), link-local (`169.254/16`, `fe80::/10`), carrier-grade NAT
(`100.64/10`), documentation/test nets (`192.0.2/24`, `198.51.100/24`, `203.0.113/24`),
multicast/reserved (`224/4`, `240/4`, `ff00::/8`), and IPv6 unique-local (`fc00::/7`).
Hostnames are deliberately not accepted — resolve them to IP addresses first. Blocked
targets abort with exit code 2:

```bash
$ stegolinopy 8.8.8.8 -p 53
Blocked by scan restriction policy (mode=private):
target '8.8.8.8' is not allowed: not a private/reserved range (mode='private')
```

Override per invocation:

```bash
stegolinopy 8.8.8.8 -p 53 --scan-range any                 # allow everything
stegolinopy 10.0.0.0/8 -p 22 --scan-range public           # only public ranges
stegolinopy 192.168.0.0/16 -p 22 --scan-range any --deny-range 192.168.1.50
```

The GUI exposes the same policy as a segmented control (Private only / Public only /
Any; radio buttons in the ttk fallback); any scan that touches a public address asks for confirmation first.

### Interface language

All CLI and GUI text is translated at runtime; English, German, and French ship by default:

```bash
stegolinopy 192.168.1.10 -p 80 --lang de     # German output
stegolinopy 192.168.1.10 -p 80 --lang fr     # French output
STEGOLINOPYPY_LANG=de stegolinopy 192.168.1.10    # env override
```

Without `--lang`, the system locale decides (English fallback). In the GUI, use the **Language** dropdown next to the scan-restriction row. Translation keys live in `src/stegolinopy/translations_en.py`, `translations_de.py`, and `translations_fr.py` — all tables must stay key-for-key identical (currently 724 keys each; `tests/test_i18n.py` enforces parity). See [section 13](#13-internationalization).

## 5. Exit codes and environment variables

The CLI is script-friendly; exit codes are stable:

| Code | Meaning |
|---|---|
| `0` | Success (scan completed, `--self-test`, `--osi-model`) |
| `1` | No targets parsed, or an unexpected error (message on stderr) |
| `2` | A target was blocked by the restriction policy, an invalid or oversized range spec, an invalid port spec, or an out-of-bounds `--timeout`/`--concurrency` (bounds: 0.1–60.0 s / 1–4096) |
| `130` | Interrupted (Ctrl-C) |

Environment variables (all optional):

| Variable | Effect |
|---|---|
| `STEGOLINOPYPY_LANG` | Force the UI language (`en`, `de`, ...); CLI `--lang` wins over it |
| `STEGOLINOPYPY_LOG_LEVEL` | Logging level: name (`debug`) or number (`10`); overrides the `--verbose` default |
| `NVD_API_KEY` | NVD API 2.0 key — lifts the CVE rate limit from ~5 to ~50 requests/30 s; never logged |
| `STEGOLINOPYPY_PROJECT_ROOT` | Lets the GUI's **Run Tests** button find the repository when running from an installed package |
| `STEGOLINOPYPY_GUI_TESTS` | Set to `1` to include the GUI tests (they open real windows); excluded by default |
| `STEGOLINOPYPY_FUZZ_SEED` | Seeds the parser fuzz corpus; default `20261226` keeps CI reproducible |
| `STEGOLINOPYPY_HISTORY_DB` | Path to the scan-history database (default `~/.stegolinopy/history.db`) |
| `STEGOLINOPYPY_PROFILES` | Path to the timing-template JSON (default `~/.stegolinopy/profiles.json`) |
| `STEGOLINOPYPY_WEB_PASSWORD` | The web app's shared login password — setting it gates every route behind a session cookie; a non-loopback bind then refuses to start without it (or `--insecure`) |

## 6. The GUI tour

```bash
stegolinopy-gui
```

![The stegolinopy GUI](img/gui.png)

| # | Area | What to try |
|---|---|---|
| 1 | **Brand bar** | The compact web-style header pinned on top: brand title, a `v…` version chip, the tagline and the clickable mascot on the left (click it to cycle the personality); the language picker and the dark-mode toggle on the right; it repaints when you flip the theme or switch language |
| 2 | **Tabs** | 📡 Scan / 🔬 Analysis / 🌐 Devices / 🛡 CVE / 🌊 Flow / 🕘 History / 🧰 Tools — the Scan tab holds the scan form, progress, the pipeline-stage strip, the findings table and the help pane, the Analysis tab the hexdump + layer tree, the Devices tab the network graph, the CVE tab the vulnerability dashboard, the Flow tab the protocol-dataflow animation, the History tab the recorded-scan browser, and the Tools tab the two remaining developer tools |
| 3 | **Inputs** | Enter targets in the single **Range** field, a port list, timeout, concurrency — every field validates its content before anything starts (timeout 0.1–60.0 s, concurrency 1–4096, ports 0–65535) and a hover tooltip explains what it accepts |
| 4 | **Range field** | The single **Range** input takes the whole scan target: a start-end range (`10.0.0.1-10.0.0.50`), a CIDR (`10.0.0.0/24`), or a single IP — the engine expands it to the smallest set of CIDR blocks (IPv4/IPv6, endpoint order self-corrects, no CIDR math needed); one range covers at most 65,536 addresses |
| 5 | **Scan restriction** | Segmented control: **Private only** (default) / **Public only** / **Any** — mirrors the CLI `--scan-range` flag; public-IP scans ask for confirmation |
| 6 | **Port presets** | One click fills the ports field: **Top ports** (58 well-known), **Well-known (1-1024)**, **All ports** (1-65535, concurrency-bounded), **Custom**. Beside them, **Timing templates**: pick a named timeout+concurrency preset (**fast** / **balanced** / **patient**, plus your own saved ones) to apply it to both spinboxes; 💾 saves the current pair as a new template, 🗑 deletes a user template |
| 7 | **Modules** | Checkboxes are generated from the registry — tick only what you need |
| 8 | **Buttons** | Scan form: `▶ Start Scan`, `⏹ Stop`, `🧪 Self-Test`. Toolbar: `Export JSON`, `Export PCAP`, `Export CSV`, `Export HTML`, `Import JSON`, `Import PCAP`. Tools tab: `🧪 Run Tests`, `🧩 OSI Model`. Brand bar: `🌗` theme toggle, the language picker and the clickable mascot |
| 9 | **Findings tables** | **Protocol Findings** (Scan tab: severity, module, **OSI Layer** (L4/L7/...), target, summary, **Capture** (bytes seen), **Frames** (TCP segments), **Timing** (probe duration)) holds every non-CVE finding; the **CVEs** table (severity, CVE ID, CVSS score, status, summary) lives on the CVE tab — CVE findings appear only there. Click a column header to sort; click a header to learn what it means. Rows light up under the pointer. The **Filter** bar above the Scan-tab table live-narrows both tables (free text over every cell + severity dropdown + a **severity-chip dashboard**: one live count pill per level, click a pill to filter, click it again to clear); right-click (or ctrl-click) a row for quick actions: analyze, copy, filter by severity/module/host |
| 10 | **CVE dashboard tab** | 🛡 Gradient hero strip with clickable severity badges (click one to narrow the findings tables, click again to clear), the CVE table, and an inline record pane showing the selected CVE's full NVD record + applicability notice |
| 11 | **Devices tab** | 🌐 Hybrid network graph answering "who is on this network?": passive fill (the OS ARP cache, instant, no packets sent) + live TCP sweep (common ports 22/80/443/445/3389 across the applied range, streamed as hosts answer) + a bounded reverse-DNS naming pass. Honours the scan-restriction policy; plots around the applied CIDR cover. Hover a pill for the device's full record, or use the detail table below the graph (status, IP, hostname, MAC, vendor, open ports + service names, latency, interface) — pill and row selections stay in sync |
| 12 | **Analysis pane** | Hexdump + protocol layer tree + TCP Frames summary for the selected finding |
| 13 | **"What is this good for?" pane** | Click a module checkbox, a port preset (or `?`), a table header, or a findings row — the pane explains what that information is and why it matters |
| 14 | **OSI Model window** | The ISO/OSI 7-layer model; click a layer to see which protocols and stegolinopy components live there, plus the findings from the last scan at that layer |
| 15 | **Scan animation** | While a scan runs, a galloping pixel-art mascot shimmers alongside a progress bar, a live finding counter and a sparkline of the findings count over time; a click on the brand-bar mascot picks the personality (stegosaurus / tyrannosaurus / diplodocus) — each gallops at its own tempo, and a high-severity finding makes it exclaim |

Every window body is a scrollable page: the mouse wheel (or the scrollbars) scrolls it when it is taller or wider than the window, and the window opens sized to fit its content.

Keyboard shortcuts: `Cmd/Ctrl+Enter` starts a scan, `Cmd/Ctrl+L` clears findings, `Esc` cancels a running scan. Hover tooltips explain every control.

Tips:

- The **Capture** column is `-` for `portscan` and `icmp` by design — those modules only check liveness and never read response bytes. `banner`, `httpprobe`, `tlsprobe`, `snmp`, `discovery`, `sshprobe`, `ntpprobe`, `quicprobe`, `wsprobe`, `dnsprobe`, `smtpprobe`, `ftpprobe`, `redisprobe`, `mqttprobe`, `modbusprobe`, `vncprobe` and `ldapprobe` carry real wire captures.
- **Double-click** a row (or right-click → Analyze) to open the analysis pane. Double-click a **CVE** row for the full NVD detail window.
- Clicking a **module checkbox** or a **port preset** explains, in the help pane, what that probe/preset is good for — no guessing required.
- The **galloping mascot** is your scan-in-progress indicator: when it stops galloping, the scan is done. A click on the brand-bar mascot chooses its personality — stegosaurus (steady), tyrannosaurus (fast, RAWRR!) or diplodocus (sleepy, z Z z) — and the choice lasts for the session.
- Scans run in a worker thread with bounded concurrency, so the UI never freezes; **Stop** cancels cooperatively via `ScanContext`.
- **Nothing crashes on bad input**: the range field turns start-end ranges, CIDRs (IPv4 *and* IPv6) and single IPs into the smallest set of CIDR blocks, and garbage gets a translated error bubble instead of a traceback; timeout (0.1–60.0 s) and concurrency (1–4096) are validated against the same bounds the CLI enforces with exit code 2; the flow window's port field warns and falls back instead of crashing on out-of-range values. Hover any input to see what it accepts.
- The **Scan restriction** row defaults to *Private only*: public addresses are blocked with a clear error, exactly like the CLI. Switch to *Any* (or use `--scan-range any`) to scan the internet — the GUI then asks you to confirm before each scan that touches a public IP.
- The **OSI Layer** column maps every finding to where it lives in the ISO/OSI model: open TCP ports are L4 Transport, banners/HTTP/SNMP/SMTP/FTP/Redis/MQTT/Modbus/VNC/LDAP are L7 Application, ICMP is L3 Network, ARP/MAC and the WoL magic packet are L2 Data Link. The **OSI Model** button opens a window that explains each layer; its layer buttons (L1-L7) are tinted when findings were observed there, and selecting a layer lists the findings from the last run at that layer.
- **Run Tests** opens a dedicated window that streams `pytest tests/` output live — the main window stays usable, and the test suite uses real local servers, no mocks.
- The **History** tab lists every recorded scan (sqlite3 store, `STEGOLINOPYPY_HISTORY_DB` redirects it): select exactly two runs and **Compare** to see which findings are new and which got resolved since; select one and **Delete** to forget it. The CLI records real scans the same way and reads them back with `--history-list` / `--history-diff OLD NEW`. Capture bytes and frames are *not* persisted (history is for comparison, not re-analysis).
- **Export PCAP** writes the collected wire captures as a classic libpcap file that opens in Wireshark/tcpdump — and `stegolinopy --analyze-pcap` reads it straight back (see [section 10](#10-analyzing-captured-bytes)).

## 7. The protocol dataflow animation

```bash
stegolinopy-flow
```

![Protocol dataflow](img/flow.png)

The animation window shows what actually happens on the wire, step by step: DNS resolution → TCP handshake → TLS handshake → HTTP exchange → application data, between a client and server lane. Use Play / Pause / Step / Reset and the speed control to walk through the sequence. It's the quickest way to build intuition for the layered protocol model that stegolinopy parses.

## 8. The analysis pipeline animation + data explorer

```bash
stegolinopy-analysis    # or: python -m stegolinopy.gui_analysis
```

Two linked views in one window:

- **Pipeline animation** — tokens travel through the real analysis pipeline (Targets → Engine → Modules → Capture → Parser → Findings → GUI), with a per-stage log line showing what actually happened at that stage (target lists, capture sizes, severity sets).
- **Data explorer** — pick a finding from the combobox and everything retrievable for it is rendered: capture stats and finding metadata, hexdump, the application-layer tree (TLS/HTTP/SSH/raw), the **packet framing tree** (IPv4/TCP/UDP/ICMP headers via `parse_packets()`), the TCP Frames summary, and the Finding JSON.

The Scan tab's pipeline-stage strip shows the seven stages live as a scan runs; the standalone command runs the full animation + data explorer with demo data.

## 9. The web app

```bash
pip install "stegolinopy[web]"     # the built SPA ships inside the package — no Node needed
stegolinopy-web                    # serves http://127.0.0.1:8765
```

A local browser UI over the same Tk-free scan engine — the tkinter GUI keeps running in parallel, untouched. The SPA has five tabs — Scan, Devices, CVE, Flow, and History — plus a cycling header mascot and a light/dark theme toggle. Scans run as asyncio tasks with live progress and findings streaming over a WebSocket feed: the scan inputs with the restriction-policy picker, a findings table with severity chips and free-text filtering, a detail drawer (finding JSON, raw hexdump, OSI tree), and JSON/CSV/HTML/PCAP exports. The Devices tab streams live discovery (passive ARP-cache read + bounded TCP sweep + reverse-DNS naming) over its own feed, the CVE tab lists every recorded NVD hit, and the Flow tab animates protocol steps from the same engine data the GUI animates from. Translation is client-side, from the same EN/DE/FR tables the CLI uses. JSON/PCAP import and json/csv/html export controls live in the History tab — which tags every recorded run with its origin, scan or import — while the Scan tab carries the built-in self-test button and the pipeline-stage strip animates live during a run.

`stegolinopy-web` is a console script: `pyproject.toml` declares it under `[project.scripts]` (`stegolinopy-web = "stegolinopy.web.server:main"`), and pip generates the small wrapper in your virtual environment's `bin/` at install time. `python -m stegolinopy.web` starts the same server; `--host` and `--port` override the defaults (`127.0.0.1:8765`). History and language behave exactly as in the CLI — `STEGOLINOPYPY_HISTORY_DB` and `STEGOLINOPYPY_LANG` apply (see [section 5](#5-exit-codes-and-environment-variables)).

**Session authentication (opt-in).** Set `STEGOLINOPYPY_WEB_PASSWORD` and every route except a small public allowlist is gated behind an HMAC-signed session cookie (HttpOnly, SameSite=Strict, a 7-day TTL), with a login overlay in the SPA and a sign-out button in the header; logins are throttled to 5 per client per 60 s. With no password, a loopback bind stays auth-free (your own machine), but `--host 0.0.0.0` — or the container — then refuses to start unless you also pass `--insecure`, so an unauthenticated app is never exposed by accident. The restriction policy is enforced server-side on every request. A `Dockerfile` and `docker-compose.yml` containerize the app with a persistent history volume (`docker compose up --build -d` → http://localhost:8765, the password set via the environment or a `.env` file); caveat: Docker's VM cannot reach the LAN at layer 2, so `arpscan`, `discovery`, and `wol` do not work in-container.

Architecture, the full REST/WebSocket reference, and the frontend contributor workflow: [web app docs](web.md).

## 10. Analyzing captured bytes

Every finding from `banner`, `httpprobe`, `tlsprobe`, `snmp`, `discovery`, `sshprobe`, `ntpprobe`, `quicprobe`, `wsprobe`, `dnsprobe`, `smtpprobe`, `ftpprobe`, `redisprobe`, `mqttprobe`, `modbusprobe`, `vncprobe` and `ldapprobe` carries the genuine bytes that flowed on the wire (where the protocol transfers them). `tlsprobe` captures them without root privileges by tunneling the connection through a local tee proxy (`WireCapture`) — it listens on loopback, forwards every byte to the real target, and records both directions.

![Analysis pane](img/analysis.png)

The pane shows three things:

1. **Hexdump** — classic offset / hex / ASCII dump (`parse_bytes` feeds off the same data).
2. **Protocol layer tree** — `parse_bytes()` identifies TLS records (content type, version, length), handshake messages (ClientHello, ServerHello, ...), and parses handshake fields deeply: version, random, session ID, cipher suites, compression, and named extensions (SNI `server_name`, ALPN, key_share, ...). HTTP responses get status line + headers with byte offsets. SSH banners are parsed too. Anything unrecognized falls back to generic raw-data stats.
3. **TCP Frames summary** — `parse_frames()` turns the per-segment `(direction, size)` records from `WireCapture.frames()` into a layer: total bytes client→server vs server→client, with one child node per segment. This is where you see how the handshake was split across the wire.

Programmatic access:

```python
from stegolinopy.analysis import parse_bytes, parse_frames, hexdump

layer = parse_bytes(data)        # Layer tree
print(hexdump(data))             # offset / hex / ASCII

summary = parse_frames(frames)   # frames = [(direction, size), ...]
```

`parse_packets(data)` goes one level deeper on raw wire bytes: it scans a capture for IPv4 datagram boundaries and decodes each header — version, IHL, TTL, protocol, source/destination, checksum — plus the transport layer by protocol number (TCP ports/seq/ack/flags/window, UDP ports/length, ICMP type/code/id/seq) as a Layer tree with named fields, byte offsets, and well-known port names. UDP on ports 53/5353 additionally decodes a DNS message.

```python
from stegolinopy.analysis import parse_packets

for pkt in parse_packets(capture):   # list[Layer]: one per datagram
    print(pkt.name, [f.name for f in pkt.fields])
```

Whole capture files can be read back too. `stegolinopy.analysis.pcapreader.read_pcap()` parses a classic libpcap file (magic `0xa1b2c3d4`, either byte order, DLT_EN10MB — the format the GUI's **Export PCAP** writes and Wireshark/tcpdump produce): it dissects every frame (Ethernet → IPv4 → TCP/UDP/ICMP) into typed `PcapPacket` records, groups packets into bidirectional `Conversation`s under a canonical endpoint key, and reassembles TCP streams at their absolute wire sequence numbers (gaps zero-filled). `PcapFile.to_findings()` bridges the result into one info-level finding per conversation (module `pcap`), whose `capture` is the reassembled stream — so imported conversations open in the same hexdump/layer-tree pane as live findings. Malformed input raises `ValueError` only (the fuzz contract); nanosecond-stamp and pcap-ng files are rejected with a clear message.

```python
from stegolinopy.analysis.pcapreader import read_pcap

parsed = read_pcap(open("capture.pcap", "rb").read())
print(parsed.packet_count, len(parsed.conversations))
for conv in parsed.conversations.values():
    print(conv.proto_name, conv.packets, conv.payload_bytes)
stream = parsed.tcp_streams[("10.0.0.1", "10.0.0.2", 1111, 2222)]  # bytes
```

The CLI exposes the same reader as `stegolinopy --analyze-pcap capture.pcap [--format json]`; missing or malformed files exit 1 with a translated error.

Three more specialised entry points round out the toolkit:

- `parse_packets_v6(data)` frames IPv6 datagrams; `parse_ipv6_header()` decodes the 40-byte fixed header (version, traffic class, flow label, payload length, next header, hop limit, source/destination).
- `parse_dns(data)` decodes a DNS message (RFC 1035): header flags, question sections, and A/AAAA/NS/CNAME/MX/TXT/SRV resource records with compression-pointer handling.
- `parse_certificate_chain(body)` decodes the TLS Certificate handshake body into one layer per certificate: version, serial, signature algorithm, issuer/subject DN, validity, SPKI algorithm, public-key size, and extension OIDs — pure ASN.1 DER walking, no crypto library. `parse_bytes()` calls it automatically for Certificate handshake messages.

On top of the Layer tree, `stegolinopy.analysis.protocols` offers: `ja3_fingerprint()` / `ja4_fingerprint()` (TLS ClientHello fingerprints), `parse_quic_initial()` (QUIC long-header packets — truncated input never raises), `parse_ntp()` (the 48-byte NTP header), `parse_websocket_handshake()`, `detect_http2_preface()` + `parse_http2_frames()`, `parse_ssh_kexinit()` (SSH algorithm negotiation), `os_fingerprint()` (banner → OS guess), and `payload_entropy()` / `classify_entropy()` (text / structured / compressed / encrypted). Every one of them degrades gracefully on truncated input — the fuzz suite hammers exactly that:

```python
from stegolinopy.analysis import (
    ja3_fingerprint, parse_ntp, parse_quic_initial,
    parse_websocket_handshake, classify_entropy, payload_entropy,
)

print(ja3_fingerprint(client_hello_bytes))     # MDOf of the ClientHello
ntp = parse_ntp(datagram)                       # stratum, poll, precision, ref clock
quic = parse_quic_initial(packet)                 # long-header fields, DCID/SCID
ws = parse_websocket_handshake(request_bytes)     # Sec-WebSocket-Key/Accept
print(classify_entropy(payload))                   # text / structured / compressed / encrypted
```

## 11. Scanning programmatically (Python API)

The whole pipeline is importable — no CLI, no GUI. `parse_targets()` + `ScanRunner` + the registry
are the three building blocks, and the formatters turn a `ScanReport` into any output format:

```python
import asyncio

from stegolinopy.engine.restriction import RestrictionPolicy
from stegolinopy.engine.runner import ScanRunner
from stegolinopy.engine.targets import parse_targets
from stegolinopy.history import HistoryStore
from stegolinopy.modules import default_registry
from stegolinopy.output import findings_to_csv, findings_to_html


async def scan() -> None:
    registry = default_registry()
    print(registry.names())          # all 23 registered module names (wol is opt-in)
    # registry.get("sshprobe")       # pick individual modules by name

    # One range spec + port specs -> concrete Target list (hostnames are
    # deliberately not accepted). The policy is enforced here: blocked
    # targets raise ScanPolicyError.
    targets = parse_targets("192.168.1.0/24", ["22", "80", "443"],
                            policy=RestrictionPolicy(mode="any"))

    # on_progress receives (completed_pairs, total_pairs, elapsed_seconds)
    runner = ScanRunner(registry.all(), concurrency=32,
                        on_progress=lambda done, total, secs: print(f"{done}/{total}"))
    report = await runner.run(targets)

    print(report.to_json())
    open("report.csv", "w").write(findings_to_csv(report))
    open("report.html", "w").write(findings_to_html(report))

    HistoryStore().record(report)    # feeds --history-list / --history-diff


asyncio.run(scan())
```

Per-run behaviour lives in `ScanContext` (`timeout`, `ssl_context`, cooperative cancellation):

```python
from stegolinopy.core.models import ScanContext

ctx = ScanContext(timeout=5.0)
# ... inside a long-running module loop, modules call ctx.check() ...
# ctx.cancel() from another thread/Task aborts the run cleanly
```

Reading the history back (the same sqlite3 store the CLI and GUI write to):

```python
from stegolinopy.history import HistoryStore

store = HistoryStore()                      # or HistoryStore(path=":memory:")
for rec in store.list_scans(limit=10):
    print(rec.id, rec.started_at, rec.n_findings)
findings = store.load_findings(scan_id=12)  # reconstructed Finding objects
```

Timing templates (the GUI's **fast / balanced / patient** presets) are plain data too —
`ProfileStore().list_profiles()` merges the built-ins with your own saved templates
(`STEGOLINOPYPY_PROFILES` redirects the JSON file).

## 12. Writing your own module

The extension model is deliberately tiny. Create `src/stegolinopy/modules/mymodule.py`:

```python
from stegolinopy.core.module import ScanModule
from stegolinopy.core.models import Finding, ScanContext, Target

class MyModule(ScanModule):
    name = "mymodule"

    async def run(self, target: Target, ctx: ScanContext) -> list[Finding]:
        if target.port is None:          # host-scoped module? drop port targets
            return []
        ctx.check()                      # honour cooperative cancellation in loops
        # ... your scan logic (use asyncio.open_connection, ssl, socket) ...
        return [Finding(module=self.name, target=target,
                        severity="info", summary="found something",
                        data={"extra": 1})]
```

Register it in `src/stegolinopy/modules/__init__.py`:

```python
from .mymodule import MyModule

def default_registry() -> ModuleRegistry:
    registry = ModuleRegistry()
    # ... existing registrations ...
    registry.register(MyModule())
    return registry
```

That's it. The GUI checkbox appears automatically, the CLI picks it up, and JSON exports include it. If your module reads response lines, route them through `core.netio`: `read_line_bounded()` for one-shot reads, `BoundedLineReader` for sequential multi-line reads on one connection (its leftover bytes live in your own memory, so they survive a peer that closes right after its response — the stateless helper cannot). If your module reads response bytes, route the connection through `WireCapture`, attach the captured bytes and frames (`capture.frames()`) to the finding, and the analysis pane lights up for free. Keep `data` JSON-serializable; pick a severity from the `info`/`low`/`medium`/`high` scale; and give findings a module name that matches the OSI mapping if you want the OSI Layer column populated (see `analysis/osi_model.py`).

## 13. Internationalization

Every user-facing string goes through `stegolinopy.i18n.tr(key, **kwargs)`. Lookup order at runtime: the active language table → the English fallback → the key itself (so a missing key is visible, never a crash).

```python
from stegolinopy.i18n import tr, set_language

set_language("de")
print(tr("stego_intro"))     # German text from translations_de.py
```

Adding a language:

1. Create `src/stegolinopy/translations_xx.py` with `TABLE: dict[str, str]` containing **every** key from `translations_en.py` (currently 724 keys — `tests/test_i18n.py` fails if the tables drift apart).
2. Add the code to `SUPPORTED_LANGUAGES` and a display name to `LANGUAGE_NAMES` in `src/stegolinopy/i18n.py`, and call `register_language("xx", TABLE)` from your translations module — tables self-register via `stegolinopy/__init__.py`.
3. The CLI `--lang` choices and the GUI dropdown pick the language up automatically; `detect_language()` honours `STEGOLINOPYPY_LANG` and the system locale.

Keys are grouped by area (`cli_*`, `gui_*`, `osi_*`, `stego_*`, `module.*`, `column.*`, `preset.*`, `flow.*`, `pipeline.*`) — keep new keys in the matching group in **both** tables.

## 14. Development workflow

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pre-commit install          # runs ruff + mypy + bandit + vulture on commit
```

Quality gates, all enforced in CI:

| Tool | What it checks | Config |
|---|---|---|
| **ruff** | style, imports, bugbear/simplify/comprehension rules | `pyproject.toml [tool.ruff]`, line length 120 |
| **mypy** | static types | `check_untyped_defs`, `warn_unused_ignores`, no implicit optional |
| **bandit** | security SAST | `# nosec` only where justified (e.g. GUI subprocess) |
| **vulture** | dead code | min confidence 80 |
| **pytest** | behaviour | real local servers, no mocks; coverage gate `--cov-fail-under=75` in the CI invocation (branch coverage) |

Run everything locally the way CI does:

```bash
ruff check src/ tests/ scripts/ docs/make_images.py
mypy
bandit --quiet --recursive src/
vulture src/stegolinopy
STEGOLINOPYPY_GUI_TESTS=1 pytest tests/ -v --cov=stegolinopy --cov-fail-under=75 --cov-report=term-missing
```

GUI tests are excluded from a plain `pytest tests/` run (they open real
windows and would scramble the desktop); set `STEGOLINOPYPY_GUI_TESTS=1`
to include them. The coverage gate (`--cov-fail-under=75`) lives in the CI
invocation rather than `pyproject.toml` on purpose: without the GUI tests
`gui.py` drags the total far below 75%, so a gate in `pyproject.toml` would
fail every plain local run. They also need a
display; on headless machines they skip anyway (CI uses `xvfb-run` on
Ubuntu to keep them).

## 15. Troubleshooting

- **`icmp` finds nothing / "raw socket unavailable" in debug logs** — raw ICMP sockets need privileges: on Linux run as root or grant `CAP_NET_RAW` (`sudo setcap cap_net_raw+ep $(which python3)` or use `sudo`); macOS does not allow unprivileged raw ICMP for normal users. The module degrades gracefully — it logs a debug line and continues; TCP-based modules need no privileges at all.
- **`wol` doesn't wake a machine** — routers do not forward `255.255.255.255`, so the magic packet only reaches NICs on the local broadcast domain; the sending host must be on the same L2 segment (or use directed-broadcast/unicast tooling, out of scope). Waking is explicit opt-in (`stegolinopy --wake 3c:22:fb:00:11:22`) and accepts MAC literals only — there are no hostname or ARP-cache lookups.
- **The Devices tab is empty** — enter a range and start a scan: the passive ARP fill only plots entries inside the scanned CIDR cover, and the live sweep is capped so an enormous range cannot exhaust the machine. Blocked-by-policy hosts are skipped and counted, never dialled.
- **GUI won't start (`No module named tkinter` / Tcl/Tk error)** — tkinter ships with the official python.org and Homebrew installers; on Debian/Ubuntu it's a separate package (`sudo apt install python3-tk`). The CLI and the whole `stegolinopy.analysis` parsing toolkit work fine without Tkinter (views are lazy-loaded).
- **CVE findings missing for a service** — product detection maps known port names to NVD CPE products and parses banner hints (`Server: nginx/1.20.1`, `SSH-2.0-OpenSSH_8.9`). Vendor names must match the NVD CPE dictionary exactly (OpenSSH lives under `openbsd`, not `openssh`); services without a CPE entry (telnet, ntp, tftp, ...) yield an info finding with a hint. API failures never abort the scan.
- **NVD lookups crawl** — the unauthenticated rate limit is ~5 requests/30 s; export `NVD_API_KEY` (free, from the [NVD developer portal](https://nvd.nist.gov/developers/request-an-api-key)) to lift it to ~50 requests/30 s.
- **Public-IP scans refused (exit code 2)** — that's the default `private` restriction policy; override with `--scan-range any` (or the GUI's *Any* control + confirmation dialog).
- **A full 1-65535 sweep is slow** — raise `--concurrency` (default 64) and lower `--timeout`; the GUI's *All ports* preset is concurrency-bounded on purpose.

## 16. Where to go next

- [Example usage reference](example_usage.md) — every CLI flag, exit codes, environment variables, the Python API, raw capture, custom modules.
- [Web app docs](web.md) — architecture, the REST/WebSocket reference, Docker, and the frontend contributor workflow.
- Run the test suite: `pytest tests/` — real local TCP/TLS/HTTP fixtures, no mocks.
- The three GitHub Actions workflows (`.github/workflows/`) show stegolinopy running as CI: scheduled scans, SAST, and package builds.
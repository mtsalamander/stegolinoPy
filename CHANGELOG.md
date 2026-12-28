# Changelog

All notable changes to stegolinopy are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
- Hover tooltips on every input field — range, ports, timeout, concurrency,
  language, flow module/host/port, pipeline finding selector: each field
  explains what it accepts, in all three languages (12 new i18n keys; the
  tables now hold 690 keys each, still key-symmetric)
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
  in as they answer and measures each connect latency, then a bounded
  reverse-DNS pass names the discovered hosts; devices are plotted as pills
  around the applied CIDR cover's hub node (hover a pill for its full
  record), and a detail table below the graph lists every device with status,
  IP, hostname, MAC, vendor, open ports + service names, latency and
  interface — clicking a pill or a row selects the device in both views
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
- Forty-six new translation keys across the CVE, Devices, Wake-on-LAN,
  mascot-personality and device-detail-table features (tab labels, tool-group
  titles, CVE + device + WOL + personality strings, device table column
  headings + status words), EN/DE/FR tables stay key-symmetric

- Input validation everywhere: the timing bounds (`TIMEOUT_MIN/MAX` =
  0.1–60.0 s, `CONCURRENCY_MIN/MAX` = 1–4096) live in `core/models.py` as
  the single source of truth and are enforced by both front ends — the GUI
  re-checks its spinboxes before every scan, device sweep and profile save
  (translated error bubble instead of a crash), the CLI exits 2 on
  out-of-range or NaN timing values; the flow window validates host/port
  (ports 0–65535, friendly warning instead of a crash), and saving a timing
  profile with an empty name now reports the right error message

### Fixed

- The Analysis tab's protocol-analysis pane (hexdump + OSI layer tree) looked
  empty on the dark palette: the hexdump `tk.Text` left its foreground at Tk's
  default (`systemTextColor` — black on a light Aqua appearance), painting
  black-on-black. `HexdumpView` now sets an explicit palette foreground and
  re-colors itself on every theme flip (regression test in test_gui.py)
- `RuntimeError: Event loop is closed` when a scan probed many hosts or the
  Devices tab swept a network: `probe_host` unpacked results before
  filtering out the cancelled ones, and the sweep let orphaned tasks touch a
  closed loop — fixed with filter-before-unpack and per-sweep task
  containment (`finally` cleanup); regression test added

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

[0.3.0]: https://github.com/mtsalamander/stegolinopy/releases/tag/v0.3.0
[0.2.0]: https://github.com/mtsalamander/stegolinopy/releases/tag/v0.2.0

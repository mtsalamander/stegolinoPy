# stegolinopy

Last updated: 2026-12-25 00:53

A modular network scanner built with modern Python engineering principles: simple, robust, extendable, and secure.

**Status: private experimentation.** This project is a personal sandbox for exploring what can be achieved with Python with respect to networking — protocol parsing, async I/O, raw-socket behaviour, TLS handshake inspection, and GUI visualisation — all with the standard library alone. It is not a hardened security tool, not maintained for production use, and not intended for scanning networks you do not own or have permission to test. Use responsibly and only where you have authorization.

Zero runtime dependencies: Python stdlib only (`asyncio`, `socket`, `ssl`, `ipaddress`, `tkinter`). Install the `gui` extra (`pip install stegolinopy[gui]`) for the modern CustomTkinter look; the GUIs fall back to classic ttk styling when CustomTkinter is not installed.

Bilingual user interface: **English** and **German**. The language is auto-detected from the system locale (or `STEGOLINOPYPY_LANG` / CLI `--lang`), and the GUI has a language dropdown.

[![CI](../../actions/workflows/ci.yml/badge.svg)](../../actions/workflows/ci.yml)
[![Security Scan](../../actions/workflows/security-scan.yml/badge.svg)](../../actions/workflows/security-scan.yml)
[![Network Scan](../../actions/workflows/network-scan.yml/badge.svg)](../../actions/workflows/network-scan.yml)

## Architecture

- **core/**: Stable contracts (models, module protocol, scan context)
- **engine/**: Orchestration (target parsing, runner)
- **modules/**: Each scan type is an independent module
- **analysis/**: Raw wire capture (tee proxy) and byte-level protocol parsing (IPv4/IPv6/TCP/UDP/ICMP framing, DNS, X.509 DER, TLS fingerprints, QUIC, NTP, entropy)
- **analysis/nvd.py**: NVD CVE API client for the `cve` module (service->CPE mapping, banner version parsing, throttled stdlib-urllib client)
- **services.py**: Well-known port -> service name/description catalog used to label findings and explain ports in the GUI
- **i18n.py** / **translations_en.py** / **translations_de.py**: runtime language switching (`tr(key, **kwargs)`; EN fallback, self-registering tables)
- **output/**: Report formatters (text, JSON)
- **logging_setup.py**: Console logging setup shared by CLI and GUIs (`STEGOLINOPYPY_LOG_LEVEL` env override)
- **gui.py** / **gui_flow.py** / **gui_analysis.py** / **gui_osi.py**: Tkinter main window, protocol dataflow animation, analysis-pipeline animation + data explorer, ISO/OSI teaching window
- **gui_theme.py** / **gui_common.py**: Shared theme/palette (ttk + optional CustomTkinter) and reusable GUI building blocks

Adding a new scan type = one new file in `modules/`, registered in `modules/__init__.py`. No core changes needed.

## Installation

```bash
pip install .
```

Or from source:

```bash
pip install -e .
```

## Usage

Full illustrated guide: [docs/tutorial.md](docs/tutorial.md) · Reference: [docs/example_usage.md](docs/example_usage.md)

### Command line

```bash
# Scan single host
stegolinopy example.com -p 80 443

# Scan CIDR range
stegolinopy 192.168.1.0/24 -p 22,80,443

# Multiple hosts
stegolinopy host1 host2 host3 -p 1-1024

# JSON output
stegolinopy example.com -p 443 --format json

# Verbose logging
stegolinopy example.com -p 80 --verbose

# Scan restriction policy (default: private only)
stegolinopy 8.8.8.8 -p 53 --scan-range any          # allow public IPs
stegolinopy 10.0.0.0/8 -p 22 --scan-range public    # only public ranges allowed
stegolinopy 0.0.0.0/0 -p 1-1024 --deny-range 192.168.0.0/16  # extra deny list

# Force the UI language (default: system locale; STEGOLINOPYPY_LANG env works too)
stegolinopy example.com -p 80 --lang de
```

By default stegolinopy refuses to scan public (non-private) addresses — a safety guard
against accidentally probing the internet. `--scan-range {private,public,any}` selects
the mode and `--allow-range`/`--deny-range` add explicit CIDR exceptions (deny wins).
Blocked targets exit with code 2 and a clear error message.

The `cve` module queries the public NVD API 2.0 and throttles itself to the
unauthenticated rate limit (5 requests/30 s). For faster bulk scans, set an
[NVD API key](https://nvd.nist.gov/developers/request-an-api-key) in the
environment and the client will use it automatically:

```bash
export NVD_API_KEY=your-key-here
stegolinopy 192.168.1.0/24 -p 80,443
```

### GUI

```bash
stegolinopy-gui        # or: python -m stegolinopy.gui
```

Features:

- Targets/ports/timeout/concurrency inputs
- **Scan restriction policy** — a segmented control (Private only / Public only / Any; radio buttons in the ttk fallback) mirrors the CLI `--scan-range` flag; scanning public addresses always asks for confirmation first
- **Port presets** — one click fills the ports field with the top well-known ports, 1-1024, or the full 1-65535 range (full sweeps are concurrency-bounded)
- **IP range helper** — dedicated From/To fields plus an "Apply range" button convert any IP range into the smallest set of CIDR blocks and write them into the Targets field (IPv4 and IPv6, endpoint order self-corrects — no CIDR math needed)
- Module checkboxes (generated from the registry)
- **"What is this good for?" pane** — click a module checkbox, a port preset (or the `?` button), a table column header, or a findings row, and the pane explains what that piece of information means and why it matters (module purpose, port service catalog via `services.describe_port`, column semantics)
- **Galloping stegosaurus** — while a scan runs, an animated ASCII stegosaurus gallops (4 legs, wagging tail) next to a shimmering progress bar and a live finding counter, introducing itself in the current language; it stops when the scan finishes. This is all artwork I was able to create. Yes, it is really a stegosaurus. Or at least it should look like one... :-)
- **Language dropdown** — switch between English and German at runtime; all open windows re-render immediately (main window, flow animator, pipeline animator, OSI explorer)
- **Scrollable pages** — every window body scrolls (mouse wheel or scrollbars) when it is taller or wider than the window; the window also opens sized to fit its content
- **Start Scan** / **Stop** — bounded-concurrency scan in a worker thread
- **Self-Test** — runs all selected modules against a local server
- **Run Tests** — executes `pytest tests/` as a subprocess and shows output
- **Flow** — animated client/server protocol dataflow window (click a lane to explain the step)
- **Pipeline** — analysis-pipeline animation + data explorer (see below)
- **OSI model** — the 7-layer model with every protocol stegolinopy speaks mapped onto it (see "ISO/OSI model" below)
- **Analyze** — hexdump + protocol layer tree of the selected finding
- **Export JSON** — full report including hex-encoded captures
- **Keyboard shortcuts** — `Cmd/Ctrl+Enter` starts a scan, `Cmd/Ctrl+L` clears findings, `Esc` cancels a running scan; hover tooltips explain every control
- **CVE details window** — double-clicking a CVE finding opens a dedicated non-modal window with every NVD field (ID, severity, CVSS score, dates, CPE, description) plus a plain-language justification of why the entry was reported
- **Two findings tables** — CVE findings live only in the dedicated CVE table (right); the Protocol Findings table (left) holds everything else (portscan, banner, httpprobe, tlsprobe, snmp, icmp, arpscan). Both share the same model, sorting and severity colours.
- Results table has a **Capture** column showing captured byte counts, a **Frames** column showing per-finding TCP segment counts, and an **OSI Layer** column mapping every finding to where it lives in the ISO/OSI model (L4 Transport for open ports, L7 Application for banners/HTTP/SNMP, L3 Network for ICMP, L2 Data Link for ARP/MAC).
- **Findings per OSI layer** — one button per layer (L1-L7) shows a live count of findings observed there; click one to filter the table to that layer, click again to clear.

Double-click a row (or select and click Analyze) to open the protocol analysis pane. Only findings that actually transferred bytes on the wire have captures (`banner`, `httpprobe`, `tlsprobe`); `portscan` only checks liveness.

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

The GUI's **Pipeline** button opens it with the current scan's targets/findings.

### Python API

```python
import asyncio
from stegolinopy import parse_targets, ScanRunner, default_registry, format_text
from stegolinopy.core.models import ScanContext

async def scan():
    targets = parse_targets(["example.com"], ["80", "443"])
    registry = default_registry()
    runner = ScanRunner(registry.all(), concurrency=64)

    report = await runner.run(targets, ctx=ScanContext(timeout=2.0))
    print(format_text(report))

asyncio.run(scan())
```

## Internationalization

All user-facing strings (CLI messages, GUI labels, report output) go through `stegolinopy.i18n.tr(key, **kwargs)`. Two languages ship out of the box:

- **English** (`translations_en.py`) — the fallback table
- **German** (`translations_de.py`)

Language selection order: CLI `--lang` → `STEGOLINOPYPY_LANG` environment variable → system locale → English. The GUI additionally exposes a runtime language dropdown.

Adding a language: create `translations_xx.py` with a `TABLE: dict[str, str]`, call `register_language("xx", TABLE)` and extend `LANGUAGE_NAMES` — tables self-register via `stegolinopy/__init__.py`, and the GUI dropdown picks the language up automatically. Every key must exist in the English fallback table; unknown keys render as the key itself (visible in UI, easy to catch). `tests/test_i18n.py` enforces that the EN and DE tables stay key-symmetric.

## Logging

Every entry point (CLI and all GUIs) configures console logging via `stegolinopy/logging_setup.py`. The level defaults to INFO (DEBUG with `--verbose`) and can be overridden with the `STEGOLINOPYPY_LOG_LEVEL` environment variable (level name or number, e.g. `debug` or `10`).

## Built-in Modules

- **portscan**: TCP connect port scanner (liveness only, no capture)
- **banner**: Banner grabbing from open ports (captures banner bytes)
- **httpprobe**: HTTP/HTTPS HEAD request probe (captures raw response)
- **icmp**: ICMP echo (ping) host discovery (raw socket; degrades gracefully without privileges)
- **tlsprobe**: TLS certificate inspection (captures the real handshake via tee proxy)
- **snmp**: SNMP v2c hardware discovery (queries MIB-2 sysDescr/sysName/sysObjectID on routers/switches/APs/printers, classifies the device)
- **arpscan**: ARP cache / MAC discovery (maps local-link IPs to hardware addresses with OUI vendor lookup)
- **cve**: NVD CVE lookup for the software behind each open port (identifies product/version from the banner, queries the NVD API 2.0, maps CVSS severities onto findings)
- **rdns**: Reverse/forward DNS resolution (PTR record behind each target IP, plus the A records behind the resulting hostname — both directions cross-checked)
- **osfingerprint**: OS family estimation (IP TTL heuristic — initial TTL 64/128/255 — combined with OS-revealing service banners; degrades gracefully without ICMP privileges)
- **discovery**: Local discovery services (SSDP/UPnP M-SEARCH on UDP/1900, mDNS PTR query on UDP/5353, NetBIOS node-status on UDP/137 — one finding per service that answers)

## ISO/OSI model

`stegolinopy.analysis.osi_model` maps every protocol and stegolinopy component onto the 7-layer model; `Finding.osi_layer()` exposes each finding's layer. The mapping table (`LAYER_MAP`, `OSI_LAYERS`) backs:

- the GUI's **OSI Model** window (also `python -m stegolinopy.gui_osi`) — besides the protocol/component list per layer, it shows the findings from the last scan run that live at the selected layer
- the findings table's **OSI Layer** column (e.g. `L4 Transport`, `L2 Data Link`)
- the CLI text report (`[L7 Application]` suffix per finding line)
- the JSON export (`osi_layer` field per finding)

## Raw wire capture

`stegolinopy.analysis.capture.WireCapture` is a local TCP tee proxy: it listens on loopback, forwards every byte to the real target, and records both directions. `tlsprobe` uses it to capture genuine TLS handshake bytes (no raw-socket privileges needed). Captured bytes are hex-encoded in JSON exports and shown in the GUI's hexdump/layer-tree pane.

`WireCapture.frames()` additionally returns per-segment records `(direction, size)` in arrival order, so you can see how traffic was split into TCP segments (client→server vs server→client).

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

`stegolinopy.services` is the port catalog: `lookup(port)` returns the service name/description/purpose for a port, `describe_port(port)` renders a one-line explanation used by the GUI, and `TOP_PORTS`/`SERVICE_CATALOG` back the GUI's port presets.

## Adding Custom Modules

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

The GUI module checkboxes are generated from the registry automatically.

## Testing

```bash
pytest tests/
```

Tests use real local servers (loopback TCP/TLS/HTTP fixtures), no mocks. TLS fixtures generate a self-signed cert with the system `openssl`.

## GitHub Actions

- **CI** (`.github/workflows/ci.yml`): runs the test suite on every push/PR across Python 3.10–3.14 on Ubuntu and macOS; builds and validates the package (sdist/wheel).
- **Security Scan** (`.github/workflows/security-scan.yml`): weekly bandit SAST, pip-audit dependency CVE check, and CodeQL analysis.
- **Network Scan** (`.github/workflows/network-scan.yml`): weekly scheduled stegolinopy scan (and manual dispatch with custom targets/ports); uploads results as an artifact.

## License

MIT License - see LICENSE file for details

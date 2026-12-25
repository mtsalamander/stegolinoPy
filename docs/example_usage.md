# Example Usage

Last updated: 2026-12-25 00:53

> **Private experimentation.** stegolinopy is a personal project for exploring Python's networking capabilities (stdlib only). Use it solely on networks you own or are authorized to test.

## Command Line

```bash
# Scan common ports on a host
stegolinopy example.com -p 22 80 443

# Scan a subnet
stegolinopy 192.168.1.0/24 -p 1-1024

# Multiple hosts, JSON output
stegolinopy host1 host2 host3 -p 80,443 --format json

# With custom timeout and concurrency
stegolinopy example.com -p 80 --timeout 5 --concurrency 128

# Scan restriction policy (default: private only — public IPs are blocked)
stegolinopy 8.8.8.8 -p 53 --scan-range any
stegolinopy 10.0.0.0/8 -p 22 --scan-range public
stegolinopy 192.168.0.0/16 -p 22 --deny-range 192.168.1.50

# Interface language (default: system locale; STEGOLINOPYPY_LANG env works too)
stegolinopy example.com -p 80 --lang de
```

## CVE lookup module

The `cve` module identifies the software behind each scanned port (from the service catalog name and the banner), then queries the NVD CVE API and reports matching vulnerabilities as Findings. Product detection works two ways: a known port name is mapped to its NVD CPE product (`ssh` → `openbsd:openssh`, `http`/`https` → `apache:http_server`, …), and any unrecognized banner is scanned for product hints (`Server: nginx/1.20.1`, `SSH-2.0-OpenSSH_8.9`, …), so HTTP services on non-standard ports are detected too. Vendor names in the mapping must match the NVD CPE dictionary exactly (OpenSSH is listed under `openbsd`, not `openssh`) or the lookup silently matches zero CVEs. The module is throttled to respect the free-API rate limit (~5 requests per 30 s without an API key):

```bash
stegolinopy 192.168.1.1 -p 22,80,443   # cve findings appear alongside portscan/banner
```

To lift the unauthenticated rate limit, set an [NVD API key](https://nvd.nist.gov/developers/request-an-api-key) in the environment (`export NVD_API_KEY=...`); the client picks it up automatically and sends it with every request.

Double-click a CVE finding in the GUI for full details (ID, CVSS score, severity, published/modified dates, description, product, version, CPE match string). Services with no CPE entry in the NVD dictionary (telnet, ntp, tftp, …) produce an info finding with a lookup hint; API failures produce an info finding with the error — the module never aborts the scan. The CVE checkbox in the GUI is always on; the module never blocks a scan.

## Host detail modules: rdns, osfingerprint, discovery

Three host-level modules add name/identity dimensions that port and banner findings cannot provide. All three are host-scoped: they report nothing for targets with an explicit port, and silence (no finding) is normal when a host does not answer:

- **rdns** — reverse-resolves every target IP (PTR) and forward-resolves the resulting hostname back to addresses, so both directions are cross-checked. Resolver calls run in worker threads; resolver errors are swallowed.
- **osfingerprint** — estimates the OS family from two independent signals: the TTL of an ICMP echo reply (initial TTL 64 → Linux/Unix, 128 → Windows, 255 → network device) and OS-revealing banner strings from the well-known service ports (FTP/SSH/Telnet/SMTP/POP3/IMAP/HTTP). Signals vote; the plurality wins. Confidence is `high` when TTL and banners agree, `medium` for a single consistent source, `low` when signals contradict. The TTL probe needs unprivileged ICMP (Linux: yes, macOS as a normal user: no) and degrades gracefully — the capability is checked once per process, not per host.
- **discovery** — asks each target which local discovery services it offers, with three unprivileged UDP probes run concurrently: SSDP/UPnP (`M-SEARCH *` on UDP/1900 — routers, media servers, IoT devices), mDNS (a DNS PTR query for the target's own reverse name on UDP/5353 — macOS/Avahi hosts answer with their `<hostname>.local`), and NetBIOS node status (NBSTAT, QTYPE 0x0021, on UDP/137 — Windows/Samba hosts answer with their registered name table and MAC address). One finding per service that answers; the raw response bytes are attached as a capture.

```bash
# Host names, OS guess and discovery services for a whole subnet at once
stegolinopy 192.168.1.0/24 -p 22,80,443
```

## GUI

```bash
stegolinopy-gui
```

| Button | What it does |
|---|---|
| Start Scan | Runs selected modules against the targets in a worker thread |
| Stop | Cooperative cancellation of the running scan |
| Scan restriction | Segmented control: Private only (default) / Public only / Any — same policy as the CLI `--scan-range` flag; public-IP scans ask for confirmation |
| Self-Test | Runs all selected modules against a local loopback server |
| Run Tests | Executes `pytest tests/` and shows the output |
| Flow | Opens the animated protocol dataflow window |
| Pipeline | Opens the analysis-pipeline animation + data explorer |
| OSI Model | Opens the ISO/OSI 7-layer teaching window (each layer lists its protocols and stegolinopy components, plus the findings from the last scan run at the selected layer) |
| Analyze | Shows hexdump + layer tree of the selected finding |
| Export JSON | Writes the full report (captures hex-encoded, frames as objects) |

The Protocol Findings table's **Capture** column shows how many bytes each finding captured, the **Frames** column shows how many TCP segments it saw, and the **OSI Layer** column maps every finding onto the ISO/OSI model (L4 Transport for open ports, L7 Application for banners/HTTP/SNMP, L3 Network for ICMP, L2 Data Link for ARP/MAC). CVE findings are shown only in the separate CVE table. The **Findings per OSI layer** row (one button per layer L1-L7) shows live per-layer counts; click a layer button to filter the table to that layer, click again to clear. Rows with `-` (e.g. portscan) have no wire data; rows like banner/httpprobe/tlsprobe carry real captured bytes. Double-clicking a row with frames also renders the `TCP Frames` summary (per-direction byte counts, one child per segment) above the parsed protocol tree.

## Interface language (i18n)

English and German ship out of the box. `--lang {en,de}` / `STEGOLINOPYPY_LANG` / the GUI's Language dropdown select the language; the system locale is the default. All strings route through `stegolinopy.i18n.tr(key, **kwargs)` with English as the fallback table — adding a language means adding one `translations_xx.py` table and registering it (see the tutorial, section 10).

## Protocol dataflow animation

```bash
stegolinopy-flow
```

Client/server lanes animate DNS → TCP → TLS → HTTP → APP steps with Play/Pause/Step/Reset and speed control.

## Analysis pipeline animation + data explorer

```bash
stegolinopy-analysis    # or: stegolinopy-gui -> Pipeline button
```

Tokens animate through the real pipeline stages (Targets → Engine → Modules → Capture → Parser → Findings → GUI) with a per-stage log; the data explorer pane shows, for the selected finding, its stats, hexdump, application-layer tree, packet framing (IPv4/TCP/UDP/ICMP), TCP Frames summary, and Finding JSON.

## Python API

```python
import asyncio
from stegolinopy import parse_targets, ScanRunner, default_registry, format_text
from stegolinopy.core.models import ScanContext

async def scan():
    targets = parse_targets(["example.com"], ["80", "443"])
    registry = default_registry()
    runner = ScanRunner(registry.all(), concurrency=64)
    ctx = ScanContext(timeout=2.0)

    report = await runner.run(targets, ctx=ctx)
    print(format_text(report))

asyncio.run(scan())
```

## Analyzing captured bytes

```python
from stegolinopy.analysis import parse_bytes, parse_frames, parse_packets, hexdump

data = b"\x16\x03\x03\x00\x01\x00"
layer = parse_bytes(data)          # Layer tree: TLS records, handshake messages
print(hexdump(data))              # offset / hex / ASCII dump

frames = [("c2s", 512), ("s2c", 1024)]   # from WireCapture.frames()
summary = parse_frames(frames)     # TCP Frames layer: per-direction totals

for pkt in parse_packets(data):    # IPv4/TCP/UDP/ICMP framing layers
    print(pkt.name, [f.name for f in pkt.fields])
```

The parser identifies TLS record streams (with deep handshake field parsing: version, random, session ID, cipher suites, extensions like SNI/ALPN), HTTP responses (headers with offsets), SSH banners, and falls back to generic raw-data stats. `parse_packets()` adds wire-level framing on top: it scans the capture for IPv4 datagram boundaries and decodes each header plus its transport layer (TCP ports/seq/ack/flags/window, UDP ports/length, ICMP type/code) with well-known port names.

## Raw wire capture

`tlsprobe` captures the genuine TLS handshake bytes by tunneling the connection through a local tee proxy:

```python
from stegolinopy.analysis.capture import WireCapture

capture = WireCapture("example.com", 443)
proxy_port = capture.start()
# ... connect to 127.0.0.1:proxy_port, do the handshake ...
wire = capture.stop()              # bytes that flowed through the proxy
frames = capture.frames()          # per-segment (direction, size) records
```

## Writing a Custom Module

```python
from stegolinopy.core.module import ScanModule
from stegolinopy.core.models import Finding, ScanContext, Target

class MyModule(ScanModule):
    name = "mymodule"

    async def run(self, target: Target, ctx: ScanContext) -> list[Finding]:
        if target.port is None:
            return []
        # ... scan logic ...
        return [Finding(module=self.name, target=target,
                        severity="info", summary="found something",
                        data={"extra": 1})]
```

Register it in `src/stegolinopy/modules/__init__.py` inside `default_registry()`. The GUI module checkboxes update automatically.
# netprobe

A modular network scanner built with modern Python engineering principles: simple, robust, extendable, and secure.

Zero runtime dependencies: Python stdlib only (`asyncio`, `socket`, `ssl`, `ipaddress`, `tkinter`).

[![CI](../../actions/workflows/ci.yml/badge.svg)](../../actions/workflows/ci.yml)
[![Security Scan](../../actions/workflows/security-scan.yml/badge.svg)](../../actions/workflows/security-scan.yml)
[![Network Scan](../../actions/workflows/network-scan.yml/badge.svg)](../../actions/workflows/network-scan.yml)

## Architecture

- **core/**: Stable contracts (models, module protocol, scan context)
- **engine/**: Orchestration (target parsing, runner)
- **modules/**: Each scan type is an independent module
- **analysis/**: Raw wire capture (tee proxy) and byte-level protocol parsing
- **output/**: Report formatters (text, JSON)
- **gui.py** / **gui_flow.py**: Tkinter GUI and protocol dataflow animation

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
netprobe example.com -p 80 443

# Scan CIDR range
netprobe 192.168.1.0/24 -p 22,80,443

# Multiple hosts
netprobe host1 host2 host3 -p 1-1024

# JSON output
netprobe example.com -p 443 --format json

# Verbose logging
netprobe example.com -p 80 --verbose
```

### GUI

```bash
netprobe-gui        # or: python -m netprobe.gui
```

Features:

- Targets/ports/timeout/concurrency inputs
- Module checkboxes (generated from the registry)
- **Start Scan** / **Stop** — bounded-concurrency scan in a worker thread
- **Self-Test** — runs all selected modules against a local server
- **Run Tests** — executes `pytest tests/` in-process and shows output
- **Flow** — animated client/server protocol dataflow window
- **Analyze** — hexdump + protocol layer tree of the selected finding
- **Export JSON** — full report including hex-encoded captures
- Results table has a **Capture** column showing captured byte counts and a **Frames** column showing per-finding TCP segment counts.

Double-click a row (or select and click Analyze) to open the protocol analysis pane. Only findings that actually transferred bytes on the wire have captures (`banner`, `httpprobe`, `tlsprobe`); `portscan` only checks liveness.

### Protocol dataflow animation

```bash
netprobe-flow        # or: python -m netprobe.gui_flow
```

Animated client/server lanes (DNS, TCP, TLS, HTTP, ICMP, APP) with Play/Pause/Step/Reset and speed control.

### Python API

```python
import asyncio
from netprobe import parse_targets, ScanRunner, default_registry, format_text

async def scan():
    targets = parse_targets(["example.com"], ["80", "443"])
    registry = default_registry()
    runner = ScanRunner(registry.all(), concurrency=64)

    report = await runner.run(targets, ctx_timeout=2.0)
    print(format_text(report))

asyncio.run(scan())
```

## Built-in Modules

- **portscan**: TCP connect port scanner (liveness only, no capture)
- **banner**: Banner grabbing from open ports (captures banner bytes)
- **httpprobe**: HTTP/HTTPS HEAD request probe (captures raw response)
- **icmp**: ICMP echo (ping) host discovery (raw socket; degrades gracefully without privileges)
- **tlsprobe**: TLS certificate inspection (captures the real handshake via tee proxy)

## Raw wire capture

`netprobe.analysis.capture.WireCapture` is a local TCP tee proxy: it listens on loopback, forwards every byte to the real target, and records both directions. `tlsprobe` uses it to capture genuine TLS handshake bytes (no raw-socket privileges needed). Captured bytes are hex-encoded in JSON exports and shown in the GUI's hexdump/layer-tree pane.

`WireCapture.frames()` additionally returns per-segment records `(direction, size)` in arrival order, so you can see how traffic was split into TCP segments (client→server vs server→client).

## Byte-level protocol analysis

`netprobe.analysis.parser.parse_bytes()` turns captured payloads into a `Layer` tree:

- **TLS**: record framing (content type, version, length) + handshake messages (ClientHello, ServerHello, ...) with deep field parsing: version, random, session ID, cipher suites, compression, extensions (SNI server_name, ALPN, supported versions, key_share, ...)
- **HTTP**: status line, headers with byte offsets/lengths
- **SSH**: banner parsing
- Anything else: generic raw-data stats

`netprobe.analysis.parser.parse_frames()` summarizes the segment records into a `TCP Frames` layer (per-direction byte counts and one child layer per segment). The GUI's **Frames** column shows the segment count per finding; double-clicking a row renders the frame summary plus the parsed protocol tree.

## Adding Custom Modules

1. Create a new file in `src/netprobe/modules/`:

```python
from netprobe.core.module import ScanModule
from netprobe.core.models import Finding, ScanContext, Target

class MyModule(ScanModule):
    name = "mymodule"

    async def run(self, target: Target, ctx: ScanContext) -> list[Finding]:
        # Your scan logic here
        return [Finding(...)]
```

2. Register it in `src/netprobe/modules/__init__.py`:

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
- **Network Scan** (`.github/workflows/network-scan.yml`): weekly scheduled netprobe scan (and manual dispatch with custom targets/ports); uploads results as an artifact.

## License

MIT License - see LICENSE file for details
# Example Usage

## Command Line

```bash
# Scan common ports on a host
netprobe example.com -p 22 80 443

# Scan a subnet
netprobe 192.168.1.0/24 -p 1-1024

# Multiple hosts, JSON output
netprobe host1 host2 host3 -p 80,443 --format json

# With custom timeout and concurrency
netprobe example.com -p 80 --timeout 5 --concurrency 128
```

## GUI

```bash
netprobe-gui
```

| Button | What it does |
|---|---|
| Start Scan | Runs selected modules against the targets in a worker thread |
| Stop | Cooperative cancellation of the running scan |
| Self-Test | Runs all selected modules against a local loopback server |
| Run Tests | Executes `pytest tests/` and shows the output |
| Flow | Opens the animated protocol dataflow window |
| Analyze | Shows hexdump + layer tree of the selected finding |
| Export JSON | Writes the full report (captures hex-encoded, frames as objects) |

The results table's **Capture** column shows how many bytes each finding captured, and the **Frames** column shows how many TCP segments it saw. Rows with `-` (e.g. portscan) have no wire data; rows like banner/httpprobe/tlsprobe carry real captured bytes. Double-clicking a row with frames also renders the `TCP Frames` summary (per-direction byte counts, one child per segment) above the parsed protocol tree.

## Protocol dataflow animation

```bash
netprobe-flow
```

Client/server lanes animate DNS → TCP → TLS → HTTP → APP steps with Play/Pause/Step/Reset and speed control.

## Python API

```python
import asyncio
from netprobe import parse_targets, ScanRunner, default_registry, format_text
from netprobe.core.models import ScanContext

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
from netprobe.analysis import parse_bytes, parse_frames, hexdump

data = b"\x16\x03\x03\x00\x01\x00"
layer = parse_bytes(data)          # Layer tree: TLS records, handshake messages
print(hexdump(data))              # offset / hex / ASCII dump

frames = [("c2s", 512), ("s2c", 1024)]   # from WireCapture.frames()
summary = parse_frames(frames)     # TCP Frames layer: per-direction totals
```

The parser identifies TLS record streams (with deep handshake field parsing: version, random, session ID, cipher suites, extensions like SNI/ALPN), HTTP responses (headers with offsets), SSH banners, and falls back to generic raw-data stats.

## Raw wire capture

`tlsprobe` captures the genuine TLS handshake bytes by tunneling the connection through a local tee proxy:

```python
from netprobe.analysis.capture import WireCapture

capture = WireCapture("example.com", 443)
proxy_port = capture.start()
# ... connect to 127.0.0.1:proxy_port, do the handshake ...
wire = capture.stop()              # bytes that flowed through the proxy
frames = capture.frames()          # per-segment (direction, size) records
```

## Writing a Custom Module

```python
from netprobe.core.module import ScanModule
from netprobe.core.models import Finding, ScanContext, Target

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

Register it in `src/netprobe/modules/__init__.py` inside `default_registry()`. The GUI module checkboxes update automatically.
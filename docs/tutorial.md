# netprobe Tutorial

A visual, step-by-step guide to installing, scanning, and analyzing with netprobe.

## Table of Contents

1. [What netprobe is](#1-what-netprobe-is)
2. [Installation](#2-installation)
3. [The architecture at a glance](#3-the-architecture-at-a-glance)
4. [Your first scan (CLI)](#4-your-first-scan-cli)
5. [The GUI tour](#5-the-gui-tour)
6. [The protocol dataflow animation](#6-the-protocol-dataflow-animation)
7. [Analyzing captured bytes](#7-analyzing-captured-bytes)
8. [Writing your own module](#8-writing-your-own-module)
9. [Where to go next](#9-where-to-go-next)

---

## 1. What netprobe is

netprobe is a modular network scanner built entirely on the Python standard library —
zero runtime dependencies. It ships five built-in scan modules:

| Module | What it does | Captures wire bytes? |
|---|---|---|
| `portscan` | TCP connect scan (open / closed / filtered) | no |
| `banner` | Grabs the banner from an open port | yes |
| `httpprobe` | HTTP/HTTPS HEAD probe, parses the response | yes |
| `icmp` | ICMP echo (ping) host discovery | no |
| `tlsprobe` | TLS certificate inspection, captures the real handshake | yes |

Every scan produces a `ScanReport` of `Finding`s, viewable as text, JSON, or in the GUI.

## 2. Installation

```bash
git clone https://github.com/mtsalamander/stegolinoPy.git
cd stegolinoPy
python -m venv .venv && source .venv/bin/activate
pip install -e .
```

Three console commands become available: `netprobe`, `netprobe-gui`, `netprobe-flow`.

Sanity check everything works:

```bash
netprobe --self-test
# Self-test OK: 1 findings against local server
```

This spins up a loopback server, scans it with every registered module, and prints the findings — no network access required.

## 3. The architecture at a glance

![Architecture](img/architecture.png)

The design principle: **stable contracts in `core/`, everything else plugs into them.**

- `core/` — the contracts: `Target`, `Finding`, `ScanContext`, the `ScanModule` protocol, and the `ModuleRegistry`. Nothing here changes often.
- `engine/` — orchestration: `parse_targets()` turns hosts/CIDRs/ports into `Target` objects; `ScanRunner` executes modules with bounded concurrency.
- `modules/` — one file per scan type. The GUI's module checkboxes are generated from this registry.
- `analysis/` — the byte-level toolkit: `WireCapture` (tee proxy), `parse_bytes()` (protocol parser), `parse_frames()` (TCP segment summary), Tkinter views.
- `output/` — text and JSON report formatters.
- `gui.py` / `gui_flow.py` — the main window and the dataflow animation.

Adding a scan type never touches the core: one new file in `modules/`, one registration line (see [section 8](#8-writing-your-own-module)).

## 4. Your first scan (CLI)

```bash
# Scan common ports on one host
netprobe 127.0.0.1 -p 22 443

# A whole subnet
netprobe 192.168.1.0/24 -p 1-1024

# Multiple targets, machine-readable output
netprobe host1 host2 -p 80,443 --format json > report.json
```

Useful flags:

| Flag | Meaning |
|---|---|
| `-p, --ports` | Ports: individual (`80 443`), lists (`80,443`), ranges (`1-1024`) |
| `--timeout` | Per-connection timeout in seconds (default 2.0) |
| `--concurrency` | Max concurrent connections (default 64) |
| `--format` | `text` (default) or `json` |
| `--self-test` | Loopback smoke test, no network needed |
| `--verbose` | DEBUG logging |

JSON output serializes each finding's capture as hex and frames as objects:

```json
{"module": "tlsprobe", "severity": "info", "summary": "...",
 "capture": "1603030001...", "frames": [{"direction": "c2s", "size": 621}, ...]}
```

## 5. The GUI tour

```bash
netprobe-gui
```

![The netprobe GUI](img/gui.png)

| # | Area | What to try |
|---|---|---|
| 1 | **Inputs** | Enter targets (hosts, IPs, CIDRs), a port list, timeout, concurrency |
| 2 | **Modules** | Checkboxes are generated from the registry — tick only what you need |
| 3 | **Buttons** | `Start Scan`, `Stop`, `Self-Test`, `Run Tests`, `Flow`, `Analyze`, `Export JSON` |
| 4 | **Results table** | Severity, module, target, summary, **Capture** (bytes seen), **Frames** (TCP segments) |
| 5 | **Analysis pane** | Hexdump + protocol layer tree + TCP Frames summary for the selected finding |

Tips:

- The **Capture** column is `-` for `portscan` and `icmp` by design — those modules only check liveness and never read response bytes. `banner`, `httpprobe`, and `tlsprobe` carry real wire captures.
- **Double-click** a row (or select it and press `Analyze`) to open the analysis pane.
- Scans run in a worker thread with bounded concurrency, so the UI never freezes; **Stop** cancels cooperatively.
- **Run Tests** executes `pytest tests/` in-process and shows the output — the test suite uses real local servers, no mocks.

## 6. The protocol dataflow animation

```bash
netprobe-flow
```

![Protocol dataflow](img/flow.png)

The animation window shows what actually happens on the wire, step by step: DNS resolution → TCP handshake → TLS handshake → HTTP exchange → application data, between a client and server lane. Use Play / Pause / Step / Reset and the speed control to walk through the sequence. It's the quickest way to build intuition for the layered protocol model that netprobe parses.

## 7. Analyzing captured bytes

Every finding from `banner`, `httpprobe`, and `tlsprobe` carries the genuine bytes that flowed on the wire. `tlsprobe` captures them without root privileges by tunneling the connection through a local tee proxy (`WireCapture`) — it listens on loopback, forwards every byte to the real target, and records both directions.

![Analysis pane](img/analysis.png)

The pane shows three things:

1. **Hexdump** — classic offset / hex / ASCII dump (`parse_bytes` feeds off the same data).
2. **Protocol layer tree** — `parse_bytes()` identifies TLS records (content type, version, length), handshake messages (ClientHello, ServerHello, ...), and parses handshake fields deeply: version, random, session ID, cipher suites, compression, and named extensions (SNI `server_name`, ALPN, key_share, ...). HTTP responses get status line + headers with byte offsets. SSH banners are parsed too. Anything unrecognized falls back to generic raw-data stats.
3. **TCP Frames summary** — `parse_frames()` turns the per-segment `(direction, size)` records from `WireCapture.frames()` into a layer: total bytes client→server vs server→client, with one child node per segment. This is where you see how the handshake was split across the wire.

Programmatic access:

```python
from netprobe.analysis import parse_bytes, parse_frames, hexdump

layer = parse_bytes(data)        # Layer tree
print(hexdump(data))             # offset / hex / ASCII

summary = parse_frames(frames)   # frames = [(direction, size), ...]
```

## 8. Writing your own module

The extension model is deliberately tiny. Create `src/netprobe/mymodule.py`:

```python
from netprobe.core.module import ScanModule
from netprobe.core.models import Finding, ScanContext, Target

class MyModule(ScanModule):
    name = "mymodule"

    async def run(self, target: Target, ctx: ScanContext) -> list[Finding]:
        if target.port is None:
            return []
        # ... your scan logic (use asyncio.open_connection, ssl, socket) ...
        return [Finding(module=self.name, target=target,
                        severity="info", summary="found something",
                        data={"extra": 1})]
```

Register it in `src/netprobe/modules/__init__.py`:

```python
from .mymodule import MyModule

def default_registry() -> ModuleRegistry:
    registry = ModuleRegistry()
    # ... existing registrations ...
    registry.register(MyModule())
    return registry
```

That's it. The GUI checkbox appears automatically, the CLI picks it up, and JSON exports include it. If your module reads response bytes, attach a capture and frames (`capture.frames()`) to the finding and the analysis pane lights up for free.

## 9. Where to go next

- [Example usage reference](example_usage.md) — every CLI flag, the Python API, raw capture, custom modules.
- Run the test suite: `pytest tests/` — real local TCP/TLS/HTTP fixtures, no mocks.
- The three GitHub Actions workflows (`.github/workflows/`) show netprobe running as CI: scheduled scans, SAST, and package builds.
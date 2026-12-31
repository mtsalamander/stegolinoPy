# Example Usage — Reference

Last updated: 2026-12-30 22:40

> **Private experimentation.** stegolinopy is a personal project for exploring Python's networking capabilities (stdlib only). Use it solely on networks you own or are authorized to test.

This is the exhaustive reference: every CLI flag, exit code, environment variable, module, and public API. For a guided, illustrated walkthrough see the [tutorial](tutorial.md); for the big picture see the [README](../README.md).

## Contents

- [Command line](#command-line) — flags, exit codes, environment variables
- [Scan restriction policy](#scan-restriction-policy)
- [Built-in modules](#built-in-modules)
- [CVE lookup module](#cve-lookup-module)
- [Host detail modules: rdns, osfingerprint, discovery](#host-detail-modules-rdns-osfingerprint-discovery)
- [Protocol probe modules: sshprobe, ntpprobe, quicprobe, wsprobe, dnsprobe](#protocol-probe-modules-sshprobe-ntpprobe-quicprobe-wsprobe-dnsprobe)
- [Service probe modules: smtpprobe, ftpprobe, redisprobe, mqttprobe, modbusprobe, vncprobe, ldapprobe, wol](#service-probe-modules-smtpprobe-ftpprobe-redisprobe-mqttprobe-modbusprobe-vncprobe-ldapprobe-wol)
- [GUI](#gui)
- [Scan history](#scan-history)
- [Interface language (i18n)](#interface-language-i18n)
- [Protocol dataflow animation](#protocol-dataflow-animation)
- [Analysis pipeline animation + data explorer](#analysis-pipeline-animation--data-explorer)
- [Python API](#python-api)
- [Analyzing captured bytes](#analyzing-captured-bytes)
- [Raw wire capture](#raw-wire-capture)
- [Writing a custom module](#writing-a-custom-module)
- [Output formats](#output-formats)
- [Recipes](#recipes)

## Command line

```bash
# Scan common ports on a host
stegolinopy 192.168.1.10 -p 22 80 443

# Scan a subnet
stegolinopy 192.168.1.0/24 -p 1-1024

# A whole host range, JSON output
stegolinopy 10.0.0.1-10.0.0.50 -p 80,443 --format json

# With custom timeout and concurrency
stegolinopy 192.168.1.10 -p 80 --timeout 5 --concurrency 128

# Scan restriction policy (default: private only — public IPs are blocked)
stegolinopy 8.8.8.8 -p 53 --scan-range any
stegolinopy 10.0.0.0/8 -p 22 --scan-range public
stegolinopy 192.168.0.0/16 -p 22 --deny-range 192.168.1.50

# Interface language (default: system locale; STEGOLINOPYPY_LANG env works too)
stegolinopy 192.168.1.10 -p 80 --lang de

# Loopback smoke test (no network needed)
stegolinopy --self-test

# Print the ISO/OSI mapping of stegolinopy's protocols and exit
stegolinopy --osi-model

# Analyze a classic libpcap capture instead of scanning (no scan, no history)
stegolinopy --analyze-pcap capture.pcap --format json
```

### All flags

| Flag | Short | Default | Meaning |
|---|---|---|---|
| `range` | (positional) | — | The one range to scan: a start-end range (`10.0.0.1-10.0.0.50`), a CIDR (`10.0.0.0/24`), or a single IP; IP literals only (hostnames deliberately not accepted); missing range exits 1 |
| `--ports` | `-p` | — | Port spec: individual (`80 443`), comma list (`80,443`), range (`1-1024`), any mix. Omit for host-scoped modules only |
| `--timeout` | — | `2.0` | Per-connection timeout, seconds (float); validated against 0.1–60.0 (out of bounds exits 2) |
| `--concurrency` | — | `64` | Max concurrent in-flight probes (`DEFAULT_CONCURRENCY` is the single source of truth); validated against 1–4096 (out of bounds exits 2) |
| `--format` | — | `text` | `text`, `json`, `csv` or `html` |
| `--scan-range` | — | `private` | Restriction mode: `private` / `public` / `any` |
| `--allow-range` | — | — | Comma-separated CIDRs allowed even in `private` mode |
| `--deny-range` | — | — | Comma-separated CIDRs never scanned (deny > allow > mode) |
| `--self-test` | — | off | Scan local loopback fixtures with every registered module |
| `--osi-model` | — | off | Print the 7-layer mapping table, exit 0 |
| `--analyze-pcap` | — | — | Read a classic libpcap capture (DLT_EN10MB) and print its conversations as a report (`--format` applies); no scan, no history recording |
| `--wake` | — | — | Send Wake-on-LAN magic packets to these MAC literals (repeatable) and exit — the explicit opt-in for waking; MAC literals only, no scan, no history recording |
| `--history-list` | — | off | Print the most recent recorded scans, then exit (`--history-limit` caps the rows; `--format json` for machine-readable output) |
| `--history-diff` | — | — | Compare two recorded scans by id (`OLD NEW`): new vs. resolved findings; no scan |
| `--history-limit` | — | `20` | How many recent scans `--history-list` shows |
| `--lang` | — | system locale | UI language (`en`, `de`, `fr`) |
| `--verbose` | `-v` | off | DEBUG logging |

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Success — scan completed, `--self-test`, `--osi-model`, `--analyze-pcap` on a readable capture, or `--wake` with every packet sent |
| `1` | No targets parsed, an unreadable/malformed `--analyze-pcap` file, a `--wake` packet that could not be sent, or an unexpected error (message on stderr) |
| `2` | Target blocked by the restriction policy, an invalid or oversized range spec, an invalid port spec, an invalid `--wake` MAC, or an out-of-bounds `--timeout`/`--concurrency` |
| `130` | Interrupted (Ctrl-C / `KeyboardInterrupt`) |

### Environment variables

| Variable | Effect |
|---|---|
| `STEGOLINOPYPY_LANG` | Force UI language; CLI `--lang` takes precedence |
| `STEGOLINOPYPY_LOG_LEVEL` | Logging level by name (`debug`) or number (`10`); overrides the `--verbose` default |
| `NVD_API_KEY` | NVD API 2.0 key; lifts the CVE rate limit (~5 → ~50 requests/30 s). Never logged |
| `STEGOLINOPYPY_PROJECT_ROOT` | Lets the GUI's **Run Tests** button locate the repo from an installed package |
| `STEGOLINOPYPY_GUI_TESTS` | Set to `1` to include the GUI tests in a `pytest` run (they open real windows); excluded by default |
| `STEGOLINOPYPY_FUZZ_SEED` | Seeds the parser fuzz corpus; default `20261226` keeps CI reproducible |
| `STEGOLINOPYPY_HISTORY_DB` | Path to the scan-history sqlite3 database (default `~/.stegolinopy/history.db`) |
| `STEGOLINOPYPY_PROFILES` | Path to the timing-template JSON (default `~/.stegolinopy/profiles.json`); the GUI's named timeout+concurrency presets |
| `STEGOLINOPYPY_WEB_PASSWORD` | The web app's shared login password; setting it gates every route behind a session cookie, and a non-loopback bind then refuses to start without it (or `--insecure`) |

## Scan restriction policy

Default mode `private` permits only private/reserved ranges (RFC 1918, loopback `127/8` + `::1`, link-local `169.254/16` + `fe80::/10`, CGNAT `100.64/10`, documentation nets `192.0.2/24` / `198.51.100/24` / `203.0.113/24`, multicast/reserved `224/4` / `240/4` / `ff00::/8`, IPv6 ULA `fc00::/7`). Targets are IP literals only — hostnames are deliberately not accepted — so the policy always classifies a concrete address. Blocked targets abort with exit code 2:

```bash
$ stegolinopy 8.8.8.8 -p 53
Blocked by scan restriction policy (mode=private):
target '8.8.8.8' is not allowed: not a private/reserved range (mode='private')
```

Evaluation order per target: **deny list → allow list → mode**. The GUI mirrors this as a segmented control (Private only / Public only / Any) and asks for confirmation before every scan that touches a public address.

## Built-in modules

| Module | Scope | What it does | Captures? | Notes |
|---|---|---|---|---|
| `portscan` | host:port | TCP connect scan | no | Classifies open/closed/filtered by connect behaviour + timeout |
| `banner` | host:port | Banner grabbing | yes | Bounded line reads (`core.netio.read_line_bounded`) |
| `httpprobe` | host:port | HTTP/HTTPS HEAD probe | yes | Parses status line + headers with byte offsets; security headers (HSTS, CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy) are rated findings (HSTS only over TLS, per RFC 6797) |
| `icmp` | host | ICMP echo discovery | no | Raw socket; needs root/`CAP_NET_RAW` on Linux, unavailable for normal users on macOS — degrades gracefully |
| `tlsprobe` | host:port | TLS certificate inspection | yes | Captures the real handshake via tee proxy; no privileges needed. Cert issues (expired, self-signed, weak key/signature, hostname mismatch, expiring soon) are rated findings: high / medium / low |
| `snmp` | host:port | SNMP v2c discovery | yes | MIB-2 sysDescr/sysName/sysObjectID; classifies routers/switches/APs/printers |
| `arpscan` | host | ARP cache → MAC | no | OUI vendor lookup for the hardware address |
| `cve` | host:port | NVD CVE lookup | no | See [next section](#cve-lookup-module); never blocks a scan |
| `rdns` | host | Reverse + forward DNS | no | PTR behind each IP, then A records behind the name — cross-checked; resolver errors swallowed |
| `osfingerprint` | host | OS family estimate | no | TTL heuristic (64/128/255) + OS-revealing banners; signals vote, plurality wins; confidence high/medium/low |
| `discovery` | host | SSDP/UPnP, mDNS, NetBIOS | yes | Three unprivileged UDP probes run concurrently; one finding per answering service |
| `sshprobe` | host:port | SSH identification + KEXINIT | yes | Banner + first transport packet; decodes all ten algorithm lists |
| `ntpprobe` | host | NTP mode-3 client probe | yes | UDP/123; stratum, poll interval, precision, reference clock |
| `quicprobe` | host | QUIC long-header Initial probe | yes | UDP/443; silence is normal — real servers drop probes without a full handshake |
| `wsprobe` | host:port | WebSocket upgrade (RFC 6455) | yes | TLS automatically on 443/8443, like httpprobe |
| `dnsprobe` | host | DNS resolver probe | yes | UDP/53; standard A query, RCODE / answer-record analysis |
| `smtpprobe` | host:port | SMTP greeting + EHLO extensions | yes | Reads the 220 greeting and the multi-line 250 EHLO reply (STARTTLS, AUTH, SIZE, …); read-only — never queues mail |
| `ftpprobe` | host:port | FTP greeting + SYST | yes | Asks the system type without logging in, then QUITs; never authenticates, never transfers |
| `redisprobe` | host:port | Redis PING → INFO server | yes | RESP `+PONG` (or `-NOAUTH` when requirepass is set); decodes `INFO server` into key:value pairs; never writes keys |
| `mqttprobe` | host:port | MQTT 3.1.1 CONNECT → CONNACK | yes | Decodes the CONNACK return code: how the broker treats anonymous clients; publishes/subscribes nothing |
| `modbusprobe` | host:port | Modbus TCP function 0x07 | yes | MBAP frame + Read Exception Status (ICS/SCADA fieldbus); writes nothing |
| `vncprobe` | host:port | VNC RFB greeting + security types | yes | 12-byte `RFB 003.008` greeting; decodes the offered security-type list; never authenticates |
| `ldapprobe` | host:port | LDAP anonymous bind | yes | BER-encoded BindRequest (v3, empty name/credentials) → BindResponse result code |
| `wol` | MAC literal | Wake-on-LAN magic packet — opt-in, not part of the default scans | yes | 6×0xFF + MAC×16 broadcast three times to 255.255.255.255:9; wake is an explicit act: `stegolinopy --wake 3c:22:fb:00:11:22` (MAC literals only) |

Host-scoped modules report nothing for targets with an explicit port; silence is normal when a host does not answer.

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

## Protocol probe modules: sshprobe, ntpprobe, quicprobe, wsprobe, dnsprobe

Five byte-level protocol probes turn the parser layer into end-to-end analysis: each one speaks a real protocol on the wire, captures the reply, and decodes it with the matching parser from `stegolinopy.analysis`:

- **sshprobe** — connects to a `host:port`, sends the client identity `SSH-2.0-stegolinopy_probe`, reads the server banner, then decodes the server's first transport packet (the KEXINIT, `SSH_MSG_KEXINIT`): all ten algorithm lists (key exchange, host key, encryption, MAC, compression, in both directions). Non-SSH services produce nothing.
- **ntpprobe** — sends a mode-3 NTPv4 client request to UDP/123 and reports stratum, poll interval, precision, reference clock and timestamps from the reply.
- **quicprobe** — sends a syntactically plausible long-header Initial packet (version 1, random connection IDs) to UDP/443 and decodes any Version Negotiation or Initial reply. Silence is normal: real QUIC servers drop probes that never complete a handshake.
- **wsprobe** — sends an RFC 6455 upgrade request (`GET /` + `Upgrade: websocket` + `Sec-WebSocket-Key`/`Version: 13`) and reports the answer: 101 Switching Protocols or a refusal such as 400/426. TLS is used automatically on 443/8443, like httpprobe.
- **dnsprobe** — sends a standard A-record query (recursion desired) to UDP/53 and reports the RCODE, question and answer records — handy for spotting open resolvers and DNS filtering. The probe name is a module attribute (`query_name`, default `example.com`).

The UDP probes are host-scoped (they report nothing for targets with an explicit port); sshprobe and wsprobe are port-scoped. All five attach the raw reply bytes as a capture, so the analysis pane shows the decoded layer tree (SSH KEXINIT / NTP / QUIC / WebSocket / DNS).

```bash
# The five protocol probes alongside the classic modules
stegolinopy 192.168.1.1 -p 22,80,443
```

## Service probe modules: smtpprobe, ftpprobe, redisprobe, mqttprobe, modbusprobe, vncprobe, ldapprobe, wol

Seven more read-only service probes cover the protocols that run the LAN: mail, file transfer,
directories, IoT messaging, industrial control and remote desktop. Each probe speaks its protocol
on the wire, captures the reply, and decodes it — and none of them writes anything (no mail
queued, no keys stored, no framebuffer requested). The Wake-on-LAN transmitter `wol` is covered
here too, but it is deliberately not part of a default scan — waking has a persistent physical
side effect, so it is opt-in only:

- **smtpprobe** — TCP/25: reads the 220 greeting (multi-line RFC 5321 replies handled), sends `EHLO`, decodes the multi-line 250 extension list (STARTTLS, AUTH, SIZE, …). Never sends MAIL FROM/RCPT TO.
- **ftpprobe** — TCP/21: reads the 220 greeting, asks `SYST` (read-only, no login needed), then says `QUIT`. Fingerprints the control-channel software only.
- **redisprobe** — TCP/6379: sends `PING` (expects the RESP `+PONG`, or `-NOAUTH …` when `requirepass` is set), then `INFO server` decoded into key:value pairs (redis_version, os, mode, uptime, connected clients).
- **mqttprobe** — TCP/1883: sends a clean-session CONNECT (MQTT 3.1.1, protocol level 4, recognizable client id) and decodes the CONNACK return code — accepted, bad credentials, not authorized, …
- **modbusprobe** — TCP/502: sends a Read Exception Status request (function 0x07, the simplest read-only Modbus request, no addressing needed) inside an MBAP frame; decodes the exception-status byte or the exception code.
- **vncprobe** — TCP/5900: reads the 12-byte version greeting (`RFB 003.008`), echoes it back as the client version, decodes the security-type list the server offers (None, VNC Auth, ARD, …). Never authenticates, never requests a framebuffer update.
- **ldapprobe** — TCP/389: BER-encodes a BindRequest (version 3, empty name, simple auth with empty credentials — an anonymous bind) and decodes the BindResponse result code (success, invalid credentials, insufficient access rights, …).
- **wol** — not a probe but a transmitter: sends the classic Wake-on-LAN magic packet (six 0xFF sync bytes + the MAC repeated sixteen times) three times over a broadcast UDP socket. It is deliberately not part of the default scans — wake is an explicit opt-in (`stegolinopy --wake 3c:22:fb:00:11:22`, or instantiating `WolModule()` yourself) and accepts MAC literals only; hostnames and IPs are never resolved or woken. Routers do not forward 255.255.255.255, so only the local broadcast domain hears it.

All seven probes are port-scoped (they run only against `host:port` targets; a bare host is
silently skipped) and attach the genuine reply bytes as a capture, so the analysis pane shows the
decoded layer tree.

```bash
# Mail/FTP/directory/IoT/ICS/desktop/datastore services in one sweep
stegolinopy 192.168.1.0/24 -p 21,25,389,502,1883,5900,6379

# Wake a sleeping machine — explicit opt-in, MAC literal only
stegolinopy --wake 3c:22:fb:00:11:22
```

## GUI

```bash
stegolinopy-gui        # or: python -m stegolinopy.gui
```

The main window is a seven-tab window under a compact brand bar (brand title, a `v…` version chip, the tagline, a click-to-cycle mascot, the language picker and the dark-mode toggle): 📡 **Scan** (scan form, progress card, live pipeline-stage strip, findings table, help pane), 🔬 **Analysis** (hexdump + layer tree), 🌐 **Devices** (hybrid network graph — passive ARP-cache fill, a live TCP sweep of common ports across the applied range and a bounded reverse-DNS naming pass; hover a pill for the device's full record or use the detail table below the graph), 🛡 **CVE** (dashboard: gradient hero banner with clickable severity badges, CVE table, inline record pane), 🌊 **Flow** (the protocol-dataflow animation), 🕘 **History** (the recorded-scan browser), 🧰 **Tools** (Run Tests + the OSI Model explorer).

| Button | What it does |
|---|---|
| Start Scan | Runs selected modules against the targets in a worker thread (`Cmd/Ctrl+Enter`) |
| Stop | Cooperative cancellation of the running scan (`Esc`) |
| Scan restriction | Segmented control: Private only (default) / Public only / Any — same policy as the CLI `--scan-range` flag; public-IP scans ask for confirmation |
| Self-Test | Runs all selected modules against a local loopback server |
| Run Tests | Opens a dedicated window streaming `pytest tests/` output live |
| OSI Model | Opens the ISO/OSI 7-layer teaching window (each layer lists its protocols and stegolinopy components, plus the findings from the last scan run at the selected layer) |
| Export JSON | Writes the full report (captures hex-encoded, frames as objects) |
| Export CSV | Writes the findings as an RFC-4180 CSV table (spreadsheet-ready) |
| Export HTML | Writes a self-contained HTML page with severity-tinted cells |
| Import JSON | Appends the findings of a saved JSON report back into the tables (round trip keeps captures/frames) |
| Import PCAP | Reads a classic libpcap capture and appends one info-level finding per TCP/UDP/ICMP conversation (module `pcap`); TCP streams are reassembled at their wire sequence numbers |
| Language dropdown | Switches EN/DE/FR at runtime; all open windows re-render immediately |
| 🌗 Theme | Brand-bar toggle; flips the dark/light palette and repaints every open window |
| 🦖 Mascot | Click the brand-bar mascot to cycle the personality (stegosaurus / tyrannosaurus / diplodocus) |

Keyboard shortcuts: `Cmd/Ctrl+Enter` start, `Cmd/Ctrl+L` clear findings, `Esc` cancel.

The Protocol Findings table's **Capture** column shows how many bytes each finding captured, the **Frames** column shows how many TCP segments it saw, the **Timing** column shows how long that finding's probe ran (a GUI-side per-module measurement; imported findings show `-`), and the **OSI Layer** column maps every finding onto the ISO/OSI model (L4 Transport for open ports, L7 Application for banners/HTTP/SNMP/the service probes, L3 Network for ICMP, L2 Data Link for ARP/MAC and the WoL magic packet). CVE findings are shown only in the separate CVE table (double-click for the NVD detail window). The OSI Model window's layer buttons (L1-L7) are tinted when findings were observed at that layer; selecting one lists the findings from the last scan run that live there. Rows with `-` (e.g. portscan) have no wire data; rows like banner/httpprobe/tlsprobe carry real captured bytes. Double-clicking a row with frames also renders the `TCP Frames` summary (per-direction byte counts, one child per segment) above the parsed protocol tree. Click any column header or module checkbox to get an explanation in the **"What is this good for?"** pane.

**Filtering findings:** the filter bar above the Scan tab's table has a free-text entry (case-insensitive substring match over every displayed cell of both tables) and a severity dropdown; both combine. Filtering is display-only — the model, sorting and the JSON/PCAP exports always cover the full findings list. Right-click (or ctrl-click) a findings row for quick actions: analyze, copy summary, copy target, filter by that finding's severity, module or host.

## Scan history

Every completed scan is recorded in a sqlite3 database (`history.HistoryStore`; default `~/.stegolinopy/history.db`, override with `STEGOLINOPYPY_HISTORY_DB`). Recording is best effort — a database problem never breaks a scan. The database file is owner-only (`0600`, tightened on every open; a directory stegolinopy creates for it is `0700`), and databases from before the machine-readable `key` column existed are migrated on open. The GUI's History tab embeds the browser:

- the scan list shows id, start time, duration, target and finding counts (newest first);
- **Compare** (exactly two selected runs) diffs them by finding identity — module, host, port, severity, machine-readable `key` — and lists what the newer run added and what it resolved. The `key` is language- and variance-neutral (the translated `summary` is display-only), so scans recorded in different languages still diff correctly; findings with the same identity but a different multiplicity count as new/resolved accordingly;
- **Delete** removes one run (findings included) after confirmation.

The CLI records real scans too (not `--self-test`) and reads the database back:

```bash
stegolinopy --history-list                    # newest runs first
stegolinopy --history-list --history-limit 5 --format json
stegolinopy --history-diff 3 7                 # what changed between scan #3 and #7
```

Capture bytes and frames are deliberately not persisted — history is for comparison, not re-analysis. Diffs compare findings on their machine-readable identity (module, host, port, severity, key), so runs recorded in different languages diff cleanly.

## Interface language (i18n)

English, German, and French ship out of the box. `--lang {en,de,fr}` / `STEGOLINOPYPY_LANG` / the GUI's Language dropdown select the language; the system locale is the default. All strings route through `stegolinopy.i18n.tr(key, **kwargs)` with English as the fallback table — adding a language means adding one `translations_xx.py` table (724 keys, key-symmetric with EN) and registering it (see the [tutorial, section 13](tutorial.md#13-internationalization)).

## Protocol dataflow animation

```bash
stegolinopy-flow
```

Client/server lanes animate DNS → TCP → TLS → HTTP → APP steps with Play/Pause/Step/Reset and speed control.

## Analysis pipeline animation + data explorer

```bash
stegolinopy-analysis    # or: python -m stegolinopy.gui_analysis
```

Tokens animate through the real pipeline stages (Targets → Engine → Modules → Capture → Parser → Findings → GUI) with a per-stage log; the data explorer pane shows, for the selected finding, its stats, hexdump, application-layer tree, packet framing (IPv4/TCP/UDP/ICMP), TCP Frames summary, and Finding JSON.

## Python API

### Scanning

The package root exposes the scanner (`stegolinopy.__all__`): `parse_targets`, `ScanRunner`, `default_registry`, `format_text`, `format_json`.

```python
import asyncio
from stegolinopy import parse_targets, ScanRunner, default_registry, format_text, format_json
from stegolinopy.core.models import ScanContext

async def scan():
    targets = parse_targets("192.168.1.1-192.168.1.254", ["80", "443"])   # one range spec + port specs
    registry = default_registry()
    runner = ScanRunner(registry.all(), concurrency=64)
    ctx = ScanContext(timeout=2.0)

    report = await runner.run(targets, ctx=ctx)
    print(format_text(report))
    print(format_json(report))          # same data, machine-readable

asyncio.run(scan())
```

Useful pieces beyond the root exports:

- `stegolinopy.engine.RestrictionPolicy` / `ScanPolicyError` — the scan-restriction policy (`parse_targets` accepts `policy=`)
- `stegolinopy.engine.restriction.parse_cidr_list()` — parse `--allow-range`/`--deny-range` style strings
- `stegolinopy.engine.selftest.run_selftest(modules)` — the loopback smoke test
- `stegolinopy.core.module.ScanModule` / `ModuleRegistry` — the module contract (`register`, `get`, `names`, `all`)
- `stegolinopy.core.netio.read_line_bounded()` / `BoundedLineReader` / `sanitize_header_value()` — safe I/O helpers for custom modules (`BoundedLineReader` for sequential multi-line reads on one connection)
- `stegolinopy.services.lookup(port)` / `describe_port(port)` / `TOP_PORTS` / `SERVICE_CATALOG` — the port catalog
- `stegolinopy.i18n.tr()` / `set_language()` / `detect_language()` — translation access

### Analyzing captured bytes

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

Whole capture files round-trip as well: `read_pcap()` parses a classic libpcap file (the format **Export PCAP** writes) into typed `PcapPacket` records, groups packets into bidirectional `Conversation`s, reassembles TCP streams at their wire sequence numbers, and bridges the result into findings via `PcapFile.to_findings()` (CLI `--analyze-pcap`, GUI **Import PCAP**). Malformed input raises `ValueError` only.

```python
from stegolinopy.analysis.pcapreader import read_pcap

parsed = read_pcap(open("capture.pcap", "rb").read())
print(parsed.packet_count, len(parsed.conversations))
for conv in parsed.conversations.values():
    print(conv.proto_name, conv.packets, conv.payload_bytes)
stream = parsed.tcp_streams[("10.0.0.1", "10.0.0.2", 1111, 2222)]  # reassembled bytes
```

Full export list (`stegolinopy.analysis.__all__` — pure analysis code, no Tkinter import needed): `Field`, `Layer`, `hexdump`, `parse_bytes`, `parse_frames`, `parse_packets`, `parse_packets_v6`, `parse_ipv4_header`, `parse_ipv6_header`, `parse_tcp_segment`, `parse_udp_datagram`, `parse_dns`, `read_pcap`, `PcapFile`, `PcapPacket`, `Conversation`, `CertFacts`, `cert_facts`, `parse_certificate_chain`, `ja3_fingerprint`, `ja4_fingerprint`, `parse_tls_fingerprint`, `os_fingerprint`, `parse_os_fingerprint`, `parse_ssh_kexinit`, `detect_http2_preface`, `parse_websocket_handshake`, `parse_quic_initial`, `parse_ntp`, `payload_entropy`, `classify_entropy`, `LAYER_MAP`, `layer_of`, `osi_table_text` — plus the Tkinter-backed `HexdumpView` / `LayerTreeView`, which are lazy-loaded (PEP 562) only when you ask for them. The OSI layer registry itself (`OsiLayer`, `OSI_LAYERS`, `osi_layer_for()`) lives in `stegolinopy.core.models`.

`cert_facts()` projects one DER certificate into a machine-readable `CertFacts` record (version, serial, signature algorithm, issuer/subject DN, validity window, SPKI algorithm, key bits, SAN DNS names and IP addresses) without any crypto library — malformed input degrades to empty fields instead of raising. `tlsprobe` feeds it into its severity policy; use it directly to audit certificates you obtained by other means:

```python
from stegolinopy.analysis.certs import cert_facts

facts = cert_facts(der_bytes)          # CertFacts | None (None = unreadable)
print(facts.key_bits, facts.san_dns)   # 2048 ['example.com', ...]
```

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

## Writing a custom module

```python
from stegolinopy.core.module import ScanModule
from stegolinopy.core.models import Finding, ScanContext, Target

class MyModule(ScanModule):
    name = "mymodule"

    async def run(self, target: Target, ctx: ScanContext) -> list[Finding]:
        if target.port is None:
            return []
        ctx.check()               # cooperative cancellation in loops
        # ... scan logic ...
        return [Finding(module=self.name, target=target,
                        severity="info", summary="found something",
                        data={"extra": 1})]
```

Register it in `src/stegolinopy/modules/__init__.py` inside `default_registry()`. The GUI module checkboxes update automatically. Attach a `capture` + `frames` to a finding and the analysis pane renders it for free; keep `data` JSON-serializable and `severity` within `info`/`low`/`medium`/`high`.

If your module reads response lines, use the `core.netio` helpers: `read_line_bounded()` for a one-shot read (banners, single lines), and `BoundedLineReader` for sequential multi-line reads on one connection (HTTP headers, etc.). The stateless helper can only keep bytes past the first newline by pushing them back into the stream, which fails once the peer's EOF has been processed — a server that closes right after its response would silently truncate the rest. `BoundedLineReader` keeps the leftover bytes in your own memory instead, so line splitting is exact however the peer chunks its response or when it closes.

## Output formats

**Text** (CLI default): a summary line, then one line per finding:

```
Scanned 3 targets, 5 findings

[info] portscan: port 22 is open (ssh) (192.168.1.1:22) [L4 Transport]
[info] banner: banner: SSH-2.0-OpenSSH_8.9 (192.168.1.1:22) [L7 Application]
```

**JSON** (`--format json`, GUI Export JSON): `{"targets": [{"host", "port"}], "findings": [...]}` where each finding serializes as:

```json
{"module": "tlsprobe", "target": {"host": "...", "port": 443}, "severity": "info",
 "summary": "...", "key": "", "data": {}, "capture": "1603030001...",
 "frames": [{"direction": "c2s", "size": 621}], "osi_layer": 7}
```

`capture` is hex-encoded (or `null`), `frames` is a list of `{direction, size}` objects, `osi_layer` is the layer number or `null`, and `key` is the stable machine code naming the detection kind (empty for modules that emit one kind per target — it is what the scan-history diff compares on). The GUI's **Import JSON** button reads this format back (via `stegolinopy.importer.findings_from_json`), accepting both the full report shape and a bare findings list; unknown extra keys are ignored, malformed input raises a `ValueError` naming the offending finding index.

**CSV** (`--format csv`, GUI Export CSV): RFC-4180 table, header row `severity,module,host,port,summary`, one row per finding (`port` empty when the finding is host-scoped). **HTML** (`--format html`, GUI Export HTML): a self-contained page (inline CSS, no external assets) with a severity-count summary line and one table row per finding, severity cells tinted with the same palette as the GUI table. Both shapes escape hostile content (commas, quotes, HTML metacharacters) and reject unknown severities with a `ValueError`.

## Recipes

```bash
# Which hosts in the subnet answer at all? (host-scoped modules only)
stegolinopy 192.168.1.0/24 --format json | jq -r '.findings[].target.host' | sort -u

# Count findings per module
stegolinopy 192.168.1.0/24 -p 22,80,443 --format json | jq -r '.findings[].module' | sort | uniq -c

# Only high/medium severity findings
stegolinopy 192.168.1.10 -p 1-1024 --format json | jq '.findings[] | select(.severity=="high" or .severity=="medium")'

# German output for screenshots/docs
STEGOLINOPYPY_LANG=de stegolinopy 127.0.0.1 -p 22

# French output for screenshots/docs
STEGOLINOPYPY_LANG=fr stegolinopy 127.0.0.1 -p 22

# Service probes across the classic LAN ports (FTP/SMTP/LDAP/Modbus/MQTT/VNC/Redis)
stegolinopy 192.168.1.0/24 -p 21,25,389,502,1883,5900,6379 --format json

# Wake a sleeping machine — explicit opt-in; --wake takes multiple MAC literals
stegolinopy --wake 3c:22:fb:00:11:22 3c:22:fb:00:33:44
```
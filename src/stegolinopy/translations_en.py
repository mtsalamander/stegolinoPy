"""English (en) translations for stegolinopy — the fallback source of truth.
Last updated: 2026-12-31 20:33

What it is for:
    Every user-facing string in stegolinopy is looked up by a stable key via
    stegolinopy.i18n.tr(). English is the base language: any key missing from
    the active language falls back to this table, and a key missing
    everywhere renders as its own key. Placeholders use {name} and are
    filled by tr("key", name=value).

Flow:
    On import, register_language("en", TABLE) merges this table into the
    i18n store. GUI/CLI code never contains literal user-facing English —
    it calls tr() — so new languages only need a parallel table module.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

from stegolinopy.i18n import register_language

TABLE: dict[str, str] = {
    # --- generic UI ---
    "ready": "Ready",
    "cancelling": "Cancelling...",
    "paused": "Paused",
    "flow_complete": "Flow complete",
    "pipeline_complete": "Pipeline complete",
    "step_n_of_total": "Step {index}/{total}: {lane} {label}",
    "steps_queued_module": "{count} steps queued for module '{module}'",
    "cleared": "Cleared",
    "findings_count": "{count} findings",
    "nothing_to_export": "Nothing to export",
    "exported": "Exported {count} findings to {path}",
    "exported_pcap": "Exported {packets} packets to {path}",
    "imported": "Imported {count} findings from {path}",
    "import_failed": "Could not import {path}: {error}",
    "import_empty": "The imported file contains no findings",
    "no_findings_yet": "(no findings yet — run a scan first)",
    "no_finding": "(no finding)",
    "no_data_captured": "(no data captured)",
    "layer_field": "Layer / Field",
    "packet_field": "Packet / Field",
    "name": "Name",
    "value": "Value",
    "offset": "Offset",
    "length": "Length",
    "finding": "Finding:",
    "module": "Module:",
    "host": "Host:",
    "port": "Port:",
    "protocol_log": "Protocol log",
    "client": "Client",
    "server": "Server",
    "what_is_this_good_for": "What is this good for?",
    "click_anything_help": (
        "Welcome to stegolinopy. Click anything — module checkboxes, port presets, table "
        "headers, or a findings row — and this pane explains what it is and why it matters."
    ),
    "cleared_help": "Cleared all findings. Run a scan or click a module checkbox to learn more.",
    "scan_finished_help": (
        "Scan finished: {count} finding(s). Click a row to learn what its module probes "
        "and what its port usually carries; double-click to inspect the capture."
    ),
    "scan_cancelled_declined": "Scan cancelled: you declined to scan public addresses.",
    "scan_progress": "Scanned {done}/{total} probes ({pct}%) — ETA ~{eta}s",
    "scan_done": "Scan finished: {done}/{total} probes in {elapsed:.1f}s",
    "progress_card": "Scan progress",
    "self_test_running": "Self-test running...",
    "running_pytest": "Running pytest...",
    "test_runner_failed": "Test runner failed: {exc}",
    "a_scan_is_running": "A scan is already running",
    "enter_target": "Enter a range to scan (e.g. 10.0.0.1-10.0.0.50 or 10.0.0.0/24)",
    "no_targets_parsed": "No targets parsed from input",
    "select_module": "Select at least one module",
    "restricted_target": "restricted target",
    "confirm_scan": "stegolinopy - confirm scan",
    "confirm_public_scan": (
        "You are about to scan addresses that are NOT private/reserved:\n\n"
        "  {shown}\n\n"
        "Scanning public addresses may be illegal or unwanted on networks you do not own. "
        "Only continue if you have explicit authorization.\n\n"
        "Proceed?"
    ),
    "clear_confirm": "Delete all {n} findings from the view? The scan history is not affected.",
    "blocked_by_policy": "Blocked by scan restriction policy ({policy}):\n{reason}",
    "blocked_hint": (
        "Switch the restriction mode (Private only / Public only / Any) or remove the "
        "disallowed target."
    ),
    "policy_private_info": (
        "Private-only mode (default): only private/reserved ranges (RFC 1918, loopback, "
        "link-local, CGNAT, ::1, fe80::/10, fc00::/7) may be scanned. Public IPs are blocked."
    ),
    "policy_public_info": (
        "Public-only mode: only globally routable (public) IPs may be scanned; private "
        "ranges are blocked. You will be asked to confirm before each scan."
    ),
    "policy_any_info": (
        "Any mode: all ranges allowed — including public IPs. You will be asked to confirm "
        "before each scan that touches a public IP."
    ),
    "policy_label": "Scan restriction:",
    "policy_private": "Private only",
    "policy_public": "Public only",
    "policy_any": "Any",
    "policy_status": "policy: {mode}",
    # --- port presets ---
    "preset_top": (
        "The 54 most-scanned ports (SSH, HTTPS, databases, message brokers): a fast first "
        "pass that finds the services that matter."
    ),
    "preset_wellknown": (
        "Ports 1-1024 are reserved by IANA for system services; scanning them finds "
        "standard infrastructure (DNS, SMTP, RPC, etc.)."
    ),
    "preset_all": (
        "Ports 1-65535: the complete TCP surface. Slow — raise concurrency and timeout; "
        "useful for auditing unknown hosts or finding custom services."
    ),
    "preset_custom": (
        "Type your own comma-separated list or ranges (e.g. '22,80,8000-8100') to probe "
        "exactly what you care about."
    ),
    "top_ports_preset": "Top ports preset: {count} ports",
    "wellknown_preset": "Well-known ports preset: 1-1024",
    "all_ports_preset": "All ports preset: 1-65535 (slow; use high concurrency)",
    "custom_ports": "Custom ports: enter comma-separated list or range",
    # --- buttons ---
    "start_scan": "Start Scan",
    "stop": "Stop",
    "theme": "Dark Mode",
    "self_test": "Self-Test",
    "run_tests": "Run Tests",
    "flow": "Flow",
    "osi_model": "OSI Model",
    "export_json": "Export JSON",
    "export_pcap": "Export PCAP",
    "export_csv": "Export CSV",
    "export_html": "Export HTML",
    "import_json": "Import JSON",
    "import_pcap": "Import PCAP",
    "history": "History",
    "mascot_switched": "Mascot: {name}",
    "play": "Play",
    "pause": "Pause",
    "step": "Step",
    "reset": "Reset",
    "speed": "Speed:",
    # --- history window ---
    "history_window_title": "Scan history",
    "history_col_id": "scan #",
    "history_col_started": "started",
    "history_col_duration": "duration",
    "history_col_targets": "targets",
    "history_col_findings": "findings",
    "history_compare": "Compare",
    "history_delete": "Delete",
    "history_refresh": "Refresh",
    "history_need_two": "Select exactly two scans to compare.",
    "history_need_one": "Select exactly one scan to delete.",
    "history_confirm_delete": "Delete scan #{id} from the history?",
    "history_deleted": "Deleted scan #{id}.",
    "history_empty": "No scans recorded yet.",
    "history_db": "History database: {path}",
    "history_diff_title": "Scan {old} → Scan {new}: new vs. resolved",
    "history_diff_new": "New findings ({count})",
    "history_diff_resolved": "Resolved findings ({count})",
    "history_scan_missing": "No scan with id {id} in the history database.",
    "history_col_origin": "origin",
    "history_origin_scan": "scan",
    "history_origin_import": "import",
    # --- module labels/columns ---
    "modules_frame": "Modules (click a name to learn what it probes)",
    "connection_frame": "Connection",
    "findings_frame": "Protocol Findings (double-click a row to inspect)",
    "cve_frame": "CVEs (double-click a row for full details)",
    "tab_scan": "Scan",
    "tab_analysis": "Analysis",
    "tab_tools": "Tools",
    "tab_cve": "CVE",
    "tab_devices": "Devices",
    "devices.empty_hint": (
        "Apply an IP range to map the network: ARP-cache entries appear instantly, "
        "the live sweep streams hosts in as they answer."
    ),
    "devices.summary": "{total} device(s): {live} live, {arp} ARP-only",
    "devices.blocked": "{count} host(s) skipped by the restriction policy",
    "devices.open_ports": "open port(s): {ports}",
    "devices.nothing_found": (
        "No devices found in this range — it may be idle, filtered, or beyond the sweep cap."
    ),
    "devices.col.status": "Status",
    "devices.col.ip": "IP address",
    "devices.col.hostname": "Hostname",
    "devices.col.mac": "MAC",
    "devices.col.vendor": "Vendor",
    "devices.col.ports": "Open ports",
    "devices.col.latency": "Latency",
    "devices.col.iface": "Interface",
    "devices.status.live": "live",
    "devices.status.arp": "ARP only",
    "cve.hero.tagline": "Every finding cross-referenced against the CVE catalog",
    "cve.pane.select_hint": "Select a CVE row to pin its full record here.",
    "cve_id_col": "CVE ID",
    "cve_score_col": "CVSS",
    "cve_status_col": "NVD status",
    "ports_label": "Ports:",
    "timeout_label": "Timeout (s):",
    "concurrency_label": "Concurrency:",
    "range_label": "Range:",
    "invalid_range_spec": (
        "Invalid range {spec!r}: enter a start-end range (10.0.0.1-10.0.0.50), "
        "a CIDR (10.0.0.0/24), or a single IP."
    ),
    "range_too_large": (
        "Range {spec!r} is too large: one range may cover at most {cap} addresses."
    ),
    "port_presets": "Port presets:",
    "timing_templates": "Timing templates:",
    "timing_templates_help": (
        "Named timeout+concurrency presets: select one to apply it, 💾 saves the "
        "current settings as a new template, 🗑 deletes a user template."
    ),
    "profile_save_title": "Save timing template",
    "profile_save_prompt": "Name for the new timing template:",
    "profile_save_help": "Save the current timeout and concurrency as a named timing template",
    "profile_delete_help": "Delete the selected user timing template (built-ins are read-only)",
    "profile_name_empty": "A timing template needs a name.",
    "profile_builtin_protected": "Built-in timing templates cannot be deleted.",
    "profile_applied": "Timing template '{name}': timeout {timeout}s, concurrency {concurrency}",
    "profile_saved": "Saved timing template '{name}'",
    "profile_deleted": "Deleted timing template '{name}'",
    "pytest_not_found": "pytest is not installed or not on PATH",
    "json": "JSON",
    "all_files": "All files",
    "pcap_files": "PCAP capture",
    "csv_files": "CSV table",
    "html_files": "HTML page",
    "details_frame": "Details (double-click a row)",
    "protocol_analysis": "Protocol analysis (double-click a row with capture)",
    "severity": "Severity",
    "osi_layer_col": "OSI Layer",
    "target": "Target",
    "capture": "Capture",
    "frames": "Frames",
    "timing_col": "Timing",
    "summary": "Summary",
    # --- CLI ---
    "cli_description": "Network scanner with modular architecture",
    "cli_range_help": (
        "Range to scan: start-end (10.0.0.1-10.0.0.50), CIDR (10.0.0.0/24), "
        "or a single IP (max 65,536 addresses)"
    ),
    "cli_ports_help": "Ports to scan (e.g. 80 443 1-1024)",
    "cli_timeout_help": "Timeout in seconds",
    "cli_concurrency_help": "Max concurrent connections",
    "cli_format_help": "Output format: text, json, csv, html",
    "cli_self_test_help": "Scan a local loopback server",
    "cli_osi_model_help": "Print the ISO/OSI 7-layer mapping of stegolinopy's protocols and exit",
    "cli_analyze_pcap_help": "Analyze a classic libpcap capture file instead of scanning",
    "cli_wake_help": (
        "Send Wake-on-LAN magic packets to these MAC addresses and exit — the "
        "explicit opt-in for waking; MAC literals only (3c:22:fb:00:11:22), no scan"
    ),
    "cli_verbose_help": "Verbose logging",
    "cli_scan_range_help": (
        "Which IP ranges may be scanned: private (default, RFC 1918 + reserved), public "
        "(globally routable only), any (no restriction)"
    ),
    "cli_allow_range_help": (
        "Comma-separated CIDR list explicitly allowed to be scanned (overrides --scan-range "
        "for those ranges)"
    ),
    "cli_deny_range_help": (
        "Comma-separated CIDR list explicitly blocked from scanning (deny wins over allow "
        "and --scan-range)"
    ),
    "cli_lang_help": "Output language: en, de, fr (default: system locale)",
    "cli_history_list_help": "List the most recent scans from the history database and exit",
    "cli_history_limit_help": "How many recent scans --history-list shows (default: 20)",
    "cli_history_diff_help": "Compare two recorded scans by id (OLD NEW) and exit",
    "self_test_ok": "Self-test OK: {count} findings against local server",
    "interrupted": "Interrupted",
    "no_targets_parsed_err": "No targets parsed",
    "invalid_port_range": "invalid port range: {spec!r}",
    "invalid_port": "invalid port: {port}",
    "invalid_mac": "invalid MAC address: {mac}",
    "wake_send_failed": "Wake-on-LAN packet for {mac} could not be sent — see the log for details",
    "unknown_restriction_mode": "unknown restriction mode: {mode!r}",
    "denied_by_deny_list": "denied by explicit deny list ({net})",
    "not_private_range": "not a private/reserved range (mode='private')",
    "is_private_range": "is a private/reserved range (mode='public')",
    # --- reporters ---
    "scanned_summary": "Scanned {targets} targets, {findings} findings",
    # --- OSI model ---
    "osi_title": "stegolinopy - OSI Model",
    "osi_header": (
        "ISO/OSI 7-layer model — click a layer to see which protocols and stegolinopy "
        "components live there."
    ),
    "osi_what_lives_here": "What lives here",
    "osi_tip": (
        "Tip: TCP sits at layer 4 (Transport), IP/ICMP at layer 3 (Network), "
        "Ethernet/ARP/MAC at layer 2 (Data Link), cables/radio at layer 1."
    ),
    "osi_no_components": "(no stegolinopy components mapped to this layer)",
    "osi_table_title": "ISO/OSI model -> stegolinopy mapping",
    # --- OSI layers (name + role) ---
    "osi.layer.7.name": "Application",
    "osi.layer.7.role": (
        "Network applications and protocols (HTTP, DNS, SSH, SNMP, TLS handshake content)"
    ),
    "osi.layer.6.name": "Presentation",
    "osi.layer.6.role": (
        "Data representation: encryption, compression, syntax (TLS records, ASN.1/BER)"
    ),
    "osi.layer.5.name": "Session",
    "osi.layer.5.role": "Session control between applications (TLS session resumption, NetBIOS session service)",
    "osi.layer.4.name": "Transport",
    "osi.layer.4.role": "End-to-end delivery: TCP (reliable, ordered) and UDP (best-effort)",
    "osi.layer.3.name": "Network",
    "osi.layer.3.role": "Addressing and routing: IP, ICMP, CIDR subnets, NAT",
    "osi.layer.2.name": "Data Link",
    "osi.layer.2.role": "Frame delivery on one link: Ethernet, MAC addresses, ARP, VLAN",
    "osi.layer.1.name": "Physical",
    "osi.layer.1.role": "Bits on the wire: cables, radio, hubs, signal levels",
    # --- OSI layer map entries ---
    "osi.map.http.name": "HTTP / HTTPS",
    "osi.map.http.note": "Web protocols: request/response over TCP (443/80)",
    "osi.map.dns.name": "DNS",
    "osi.map.dns.note": "Name resolution queries/replies; typically UDP/TCP port 53",
    "osi.map.ssh.name": "SSH",
    "osi.map.ssh.note": "Remote terminal protocol; its KEXINIT negotiates algorithms at L7",
    "osi.map.snmp.name": "SNMP",
    "osi.map.snmp.note": "Network device management protocol (UDP/161); queries MIB objects like sysDescr",
    "osi.map.ntp.name": "NTP",
    "osi.map.ntp.note": "Time synchronization (UDP/123)",
    "osi.map.smtpprobe.name": "SMTP",
    "osi.map.smtpprobe.note": "Mail delivery protocol (TCP/25): greeting + EHLO extensions",
    "osi.map.ftpprobe.name": "FTP",
    "osi.map.ftpprobe.note": "File transfer control protocol (TCP/21): command channel",
    "osi.map.redisprobe.name": "Redis",
    "osi.map.redisprobe.note": "In-memory data store protocol (TCP/6379): RESP commands",
    "osi.map.mqttprobe.name": "MQTT",
    "osi.map.mqttprobe.note": "IoT publish/subscribe messaging (TCP/1883): CONNECT/CONNACK",
    "osi.map.modbusprobe.name": "Modbus TCP",
    "osi.map.modbusprobe.note": "ICS/SCADA fieldbus protocol (TCP/502): MBAP framing, function codes",
    "osi.map.vncprobe.name": "VNC (RFB)",
    "osi.map.vncprobe.note": "Remote framebuffer protocol (TCP/5900): version + security handshake",
    "osi.map.ldapprobe.name": "LDAP",
    "osi.map.ldapprobe.note": "Directory access protocol (TCP/389): BER-encoded BindRequest/Response",
    "osi.map.tls.name": "TLS",
    "osi.map.tls.note": "Cryptographic protocol for HTTP/HTTPS; handshake at L7, records across L6/L4",
    "osi.map.modules.name": "stegolinopy modules",
    "osi.map.modules.note": "each built-in scan module speaks one application protocol",
    "osi.map.tls_records.name": "TLS records (encryption)",
    "osi.map.tls_records.note": "Cipher suites encrypt/authenticate application data",
    "osi.map.asn1.name": "ASN.1 / BER (SNMP)",
    "osi.map.asn1.note": "SNMP's wire encoding of OIDs/values is an ASN.1 presentation format",
    "osi.map.cert.name": "X.509 certificates",
    "osi.map.cert.note": "DER-encoded public keys/signatures from TLS servers",
    "osi.map.tls_session.name": "TLS session resumption",
    "osi.map.tls_session.note": "Session IDs/tickets allow resuming without a full handshake",
    "osi.map.netbios.name": "NetBIOS session service",
    "osi.map.netbios.note": "Windows name-based session service (TCP/139)",
    "osi.map.tcp.name": "TCP",
    "osi.map.tcp.note": "Reliable, ordered byte stream: sequence numbers, ACKs, windowing, retransmission",
    "osi.map.udp.name": "UDP",
    "osi.map.udp.note": "Connectionless datagrams: DNS, SNMP, NTP, QUIC ride on it",
    "osi.map.portscan.name": "portscan module",
    "osi.map.portscan.note": "Opens TCP connections (SYN/SYN-ACK/ACK/RST) to test port state",
    "osi.map.services.name": "Service catalog",
    "osi.map.services.note": "Port -> service mapping (services.py) describes L4 endpoints",
    "osi.map.ip.name": "IP (IPv4/IPv6)",
    "osi.map.ip.note": "Addressing and routing; packets hop between networks",
    "osi.map.icmp.name": "ICMP",
    "osi.map.icmp.note": "Diagnostics: echo request/reply (ping), TTL exceeded, destination unreachable",
    "osi.map.cidr.name": "CIDR / subnets",
    "osi.map.cidr.note": "Network prefixes like 192.168.0.0/24 define routable groups",
    "osi.map.icmpmod.name": "icmp module",
    "osi.map.icmpmod.note": "Raw ICMP echo sockets measure reachability and RTT",
    "osi.map.policy.name": "Restriction policy",
    "osi.map.policy.note": "Private/public filtering operates on L3 addresses",
    "osi.map.ethernet.name": "Ethernet",
    "osi.map.ethernet.note": "Frame delivery on a local link; MAC addresses, MTU, VLAN tags",
    "osi.map.arp.name": "ARP",
    "osi.map.arp.note": "Resolves IP addresses to MAC addresses on the local link",
    "osi.map.arpscan.name": "arpscan module",
    "osi.map.arpscan.note": "Reads the OS ARP cache to map IP -> MAC (with OUI vendor lookup)",
    "osi.map.mac.name": "MAC addresses",
    "osi.map.mac.note": "Burned-in hardware addresses; the OUI prefix identifies the vendor",
    "osi.map.wol.name": "Wake-on-LAN",
    "osi.map.wol.note": "Magic packet: 6×0xFF sync + MAC×16, broadcast to wake a sleeping NIC (UDP/9)",
    "osi.map.phy.name": "Cables / radio / hubs",
    "osi.map.phy.note": "The physical medium: bits, signal levels, link lights",
    # --- module help ---
    "help.portscan": (
        "Which TCP ports are open? Maps the attack surface of a host; closed ports are as "
        "informative as open ones (host is up)."
    ),
    "help.banner": (
        "What service/version answered on an open port? Identifies the software behind a "
        "port (e.g. 'SSH-2.0-OpenSSH') for fingerprinting."
    ),
    "help.httpprobe": (
        "What does the web server say? HTTP status, server header, and redirects reveal the "
        "stack and misconfigurations. Security headers (HSTS, CSP, X-Content-Type-Options, "
        "X-Frame-Options, Referrer-Policy) are rated as findings."
    ),
    "help.tlsprobe": (
        "Is TLS configured correctly? Certificate chain, issuer, expiry, key strength, and "
        "hostname checks reveal trust and strength problems."
    ),
    "help.icmp": (
        "Is the host reachable at all? Echo round-trip time measures latency and packet loss "
        "independently of any TCP service."
    ),
    "help.snmp": (
        "What hardware is behind this IP? Queries SNMP MIB-2 (sysDescr, sysName, sysObjectID) "
        "on routers/switches/APs/printers to identify the device."
    ),
    "help.arpscan": (
        "Which MAC address owns this IP? Reads the OS ARP cache to map local-link IPs to "
        "hardware addresses (with OUI vendor lookup)."
    ),
    "help.cve": (
        "Is the software behind an open port known to be vulnerable? Identifies the product "
        "and version from the port name and the service banner (HTTP services on any port are "
        "detected via their Server header), then queries the NVD CVE database and maps each "
        "hit onto the target. Double-click a CVE finding to see every detail and why it was reported."
    ),
    "help.rdns": (
        "What names belong to this IP? Asks DNS for the pointer (PTR) record behind each "
        "target IP, then the address record behind the resulting hostname, mapping IPs to "
        "names in both directions. Needs a reachable DNS resolver; never touches the targets."
    ),
    "help.osfingerprint": (
        "Which operating system is the target running? Estimates it from the IP TTL and "
        "from banner strings of well-known ports (SSH/FTP/SMTP/POP3/IMAP/Telnet/HTTP) and "
        "guesses the OS family with a confidence level. A heuristic, not a guarantee."
    ),
    "help.discovery": (
        "Which local discovery services does the target offer? Probes SSDP/UPnP (UDP/1900), "
        "mDNS (UDP/5353) and NetBIOS name service (UDP/137) and reports whatever answers. "
        "Silence is normal on hosts that run none of these; unanswered probes never block."
    ),
    "help.sshprobe": (
        "Is an SSH server listening, and which algorithms does it offer? Sends a client "
        "identity, grabs the server banner, and decodes the KEXINIT: offered key exchange, "
        "cipher, MAC and compression algorithms — the negotiation starting point."
    ),
    "help.ntpprobe": (
        "Is this host an NTP server, and how accurate is it? Sends a mode-3 client request "
        "to UDP/123 and reports stratum, poll interval, precision and the reference clock."
    ),
    "help.quicprobe": (
        "Does the host speak QUIC/HTTP-3? Sends a long-header Initial probe to UDP/443 and "
        "decodes any Version Negotiation or Initial reply. Real QUIC servers often drop a "
        "probe that never completes a handshake; silence is normal."
    ),
    "help.wsprobe": (
        "Does this HTTP server accept WebSocket upgrades? Sends an RFC 6455 upgrade request "
        "and reports the server's answer (101 Switching Protocols or an error status)."
    ),
    "help.dnsprobe": (
        "Is this host a DNS resolver, and what does it answer? Sends a standard A-record "
        "query to UDP/53 and reports the RCODE, answers and recursion behaviour — handy for "
        "spotting open resolvers and DNS filtering."
    ),
    "help.smtpprobe": (
        "Is this host an SMTP mail server? Reads the 220 greeting, sends EHLO and reports the "
        "advertised extensions (STARTTLS, AUTH, SIZE, ...) — read-only by design, no mail is "
        "ever queued."
    ),
    "help.ftpprobe": (
        "Is this host an FTP server? Reads the 220 greeting, asks SYST for the system type, "
        "then says QUIT — proves the control channel and fingerprints the server software "
        "without logging in or transferring files."
    ),
    "help.redisprobe": (
        "Is this host a Redis data store? Sends PING (expects +PONG), then INFO server, and "
        "decodes version, mode, uptime and client count — read-only, no keys are written."
    ),
    "help.mqttprobe": (
        "Is this host an MQTT broker? Sends a clean-session CONNECT (MQTT 3.1.1) and decodes "
        "the CONNACK return code — accepted, bad credentials, not authorized. Publishes and "
        "subscribes to nothing."
    ),
    "help.modbusprobe": (
        "Is this host a Modbus TCP server (ICS/SCADA fieldbus)? Sends a Read Exception Status "
        "request (function 0x07) inside an MBAP frame and reports the status byte or exception "
        "code — read-only, writes nothing."
    ),
    "help.vncprobe": (
        "Is this host a VNC server? Reads the RFB version greeting, echoes it back and lists "
        "the security types offered (None, VNC Auth, ARD, ...) — never authenticates."
    ),
    "help.ldapprobe": (
        "Is this host an LDAP directory server? Sends an anonymous BindRequest (version 3, "
        "empty name) and decodes the result code — success, invalid credentials, insufficient "
        "access. Reads nothing."
    ),
    "help.mascot_cycle": (
        "Who gallops while you scan? Cycles the mascot personality: the classic "
        "stegosaurus (steady gallop), the feisty tyrannosaurus (fast stride, "
        "RAWRR!) or the sleepy diplodocus (slow, long of neck, z Z z). Each "
        "personality brings its own sprite, tempo and mood; the choice lasts "
        "for this session."
    ),
    "help.wol": (
        "Can this host be woken from sleep? Sends the Wake-on-LAN magic packet "
        "(6×0xFF + MAC×16, three times) to the broadcast address. Target: a MAC "
        "literal (3c:22:fb:00:11:22) — anything else is skipped. Waking a "
        "machine is explicit opt-in (CLI: --wake), never part of a normal "
        "scan. Fire-and-forget — no reply expected."
    ),
    "help.custom": "custom module (no built-in explanation)",
    # --- control tooltips ---
    "help.start_scan": "Start the scan (Cmd/Ctrl+Enter)",
    "help.stop": "Cancel the running scan (Esc)",
    "help.theme": "Switch between the light and dark palette",
    "help.self_test": "Scan a built-in local loopback server end-to-end",
    "help.run_tests": "Run the pytest test suite and stream its output in a dedicated window",
    "help.osi_model": "ISO/OSI 7-layer teaching window",
    "help.export_json": "Export all findings to a JSON file",
    "help.export_pcap": "Export the captured wire bytes as a .pcap file (openable in Wireshark)",
    "help.export_csv": "Export all findings as a CSV table (spreadsheet-ready)",
    "help.export_html": "Export all findings as a self-contained HTML page",
    "help.import_json": "Append the findings of a saved JSON report back into the tables",
    "help.import_pcap": "Append the conversations of a classic libpcap capture to the tables",
    "help.history_compare": "Compare the two selected scans: new vs. resolved findings",
    "help.history_delete": "Delete the selected scan from the history",
    "help.history_refresh": "Reload the scan list from the database",
    "preset_help_all": "Explain all four port presets",
    # --- finding summaries ---
    "summary.port_open": "port {port} is open ({service})",
    "summary.host_alive": "host is alive (RTT: {rtt:.2f} ms)",
    "summary.banner": "banner: {text}",
    "summary.tls_cert": "TLS certificate for {subject} issued by {issuer}",
    "summary.cert_expired": "TLS certificate for {subject} expired on {not_after}",
    "summary.cert_not_yet_valid": "TLS certificate for {subject} is not valid before {not_before}",
    "summary.cert_self_signed": "TLS certificate for {subject} is self-signed",
    "summary.cert_hostname_mismatch": "TLS certificate for {subject} does not cover {host}",
    "summary.cert_weak_signature": "TLS certificate for {subject} uses weak signature algorithm {algorithm}",
    "summary.cert_weak_key": "TLS certificate for {subject} uses a weak {bits}-bit RSA key",
    "summary.cert_expiring_soon": "TLS certificate for {subject} expires on {not_after} (in {days} days)",
    "summary.header_hsts_missing": "HTTP response has no Strict-Transport-Security (HSTS)",
    "summary.header_hsts_weak": "HSTS max-age is only {max_age} s (recommended: at least 31536000)",
    "summary.header_csp_missing": "HTTP response has no Content-Security-Policy",
    "summary.header_xcto_missing": "HTTP response has no X-Content-Type-Options: nosniff",
    "summary.header_xfo_missing": "HTTP response has no clickjacking protection (XFO / CSP frame-ancestors)",
    "summary.header_referrer_missing": "HTTP response has no Referrer-Policy",
    "summary.mac": "MAC {mac}",
    "summary.mac_vendor": "MAC {mac} ({vendor})",
    "summary.snmp_device": "device: {device}",
    "summary.snmp_name": "name: {name}",
    "summary.snmp_uptime": "uptime: {uptime:.1f} s",
    "summary.snmp_services": "services: {services}",
    # --- detail modules (rdns, osfingerprint, discovery) ---
    "summary.rdns_hostname": "hostname: {hostname}",
    "summary.rdns_addresses": "addresses: {addresses}",
    "summary.os_guess": "OS family: {family} (confidence: {confidence}); {evidence}",
    "summary.os_ttl_evidence": "observed TTL {observed} implies initial TTL {initial} ({family})",
    "summary.os_banner_evidence": "port {port} banner: {banner}",
    "summary.discovery_ssdp": "SSDP/UPnP device: {server} (ST: {st})",
    "summary.discovery_mdns": "mDNS name(s): {names}",
    "summary.discovery_netbios": "NetBIOS: {count} name(s): {names}",
    # --- protocol probe modules (sshprobe, ntpprobe, quicprobe, wsprobe, dnsprobe) ---
    "summary.sshprobe_banner": "SSH banner: {banner}",
    "summary.sshprobe_kex": "KEXINIT first algorithm: {kex}",
    "summary.ntp_server": "NTP server: stratum {stratum}, mode {mode}, ref {ref}",
    "summary.quic_response": "QUIC {ptype} packet, version {version}",
    "summary.wsprobe_status": "WebSocket probe: {status}",
    "summary.dnsprobe_answer": "DNS {rcode} for {query}",
    # --- service probe modules (smtpprobe, ftpprobe, redisprobe, mqttprobe, modbusprobe, vncprobe, ldapprobe) ---
    "summary.smtpprobe": "SMTP server: {extensions} EHLO extension(s); greeting: {greeting}",
    "summary.ftpprobe": "FTP server: system {syst}; greeting: {greeting}",
    "summary.redis_server": "Redis server: version {version}, mode {mode}",
    "summary.mqtt_connack": "MQTT broker: CONNACK code {code} ({meaning})",
    "summary.modbus_status": "Modbus TCP: unit {unit}, exception status 0x{status:02x}",
    "summary.modbus_exception": "Modbus TCP: unit {unit} answered exception code 0x{code:02x}",
    "summary.vnc_version": "VNC server: RFB {version}, {types} security type(s)",
    "summary.ldapprobe": "LDAP bind: result code {code} ({name})",
    "summary.wol": "Wake-on-LAN magic packet sent to {mac} via {addr}",
    # --- CVE lookup module ---
    "summary.cve": "{id} [{severity}, CVSS {score}]: {description}",
    "summary.cve_query": "NVD lookup for {product} {version}: {count} matching CVE(s)",
    "summary.cve_no_product": "no known product mapping for service '{service}'; skipped CVE lookup",
    "summary.cve_lookup_failed": "NVD lookup failed: {error}",
    "summary.pcap": "{proto} conversation: {packets} packets, {bytes} payload bytes",
    "cve.severity_unknown": "unknown",
    # --- CVE detail messagebox ---
    "cve.dialog.title": "CVE details",
    "cve.dialog.no_data": "No CVE data recorded for this finding",
    "cve.dialog.no_data_hint": (
        "The CVE lookup returned no NVD record for this service, so only the "
        "facts recorded by the scanner itself are shown above."
    ),
    "cve.dialog.id": "CVE ID",
    "cve.dialog.severity": "Severity",
    "cve.dialog.score": "CVSS base score",
    "cve.dialog.published": "Published",
    "cve.dialog.modified": "Last modified",
    "cve.dialog.status": "NVD status",
    "cve.dialog.source": "Source",
    "cve.dialog.description": "Description",
    "cve.dialog.target": "Target",
    "cve.dialog.port": "Port / service",
    "cve.dialog.product": "Product",
    "cve.dialog.version": "Version",
    "cve.dialog.cpe": "CPE match string",
    "cve.dialog.justification": "Why this CVE is reported",
    "cve.dialog.justification.text": (
        "stegolinopy connected to {target} port {port} ({service}) and identified "
        "{product} {version} from the service banner. The NVD database was queried "
        "for the CPE {cpe}; this entry matched the queried product. "
        "stegolinopy does not verify exploitability — confirm the version against the "
        "NVD references before acting."
    ),
    "cve.dialog.justification.text.noversion": (
        "stegolinopy connected to {target} port {port} ({service}) and identified "
        "{product} from the service banner. The NVD database was queried for this "
        "product; this entry matched. The version could not be determined from the "
        "banner, so all versions of {product} are reported. Confirm the actual version "
        "against the NVD references before acting."
    ),
    # --- CVE dashboard ---
    "cve_source_col": "Source",
    "cve_source_live": "live scan",
    "cve_source_history": "scan history",
    "cve.no_hits": "No CVE hits recorded yet.",
    # --- flow animator ---
    "flow.title": "stegolinopy - protocol dataflow",
    "flow.tcp_syn": "TCP segment: SYN flag, seq=0",
    "flow.tcp_synack": "TCP segment: SYN+ACK, seq=0, ack=1",
    "flow.tcp_ack": "TCP segment: ACK, seq=1, ack=1; connection established",
    "flow.tcp_fin": "connection closed; port state determined",
    "flow.icmp_req": "ICMP type 8, code 0; checksum, identifier, sequence",
    "flow.icmp_reply": "ICMP type 0, code 0; checksum, identifier, sequence",
    "flow.snmp_get": "SNMP GET request: community 'public', OID sysDescr (UDP/161)",
    "flow.snmp_resp": "SNMP response: varbind OID -> value (sysDescr, sysName, sysObjectID)",
    "flow.arp_req": "ARP request on the local link: broadcast frame asking for an IP's owner",
    "flow.arp_reply": "ARP reply: the host answers with its MAC address (OUI reveals the vendor)",
    "flow.dns_ptr_query": "DNS query: PTR record for {host}",
    "flow.dns_ptr_answer": "DNS response: the pointer record reveals the hostname",
    "flow.discovery_ssdp": "SSDP M-SEARCH: ST ssdp:all (UDP/1900)",
    "flow.discovery_ssdp_resp": "SSDP response: SERVER, ST and USN headers",
    "flow.discovery_mdns": "mDNS PTR query for the reverse name (UDP/5353)",
    "flow.discovery_mdns_resp": "mDNS response: PTR record with the .local name",
    "flow.discovery_nbns": "NBNS node status request: QTYPE 0x0021 (UDP/137)",
    "flow.discovery_nbns_resp": "NBNS response: registered name table + MAC address",
    "flow.dns_query": "DNS query: A record for {host}",
    "flow.dns_answer": "DNS response: {host} resolves to an IP address",
    "flow.banner_read": "service banner bytes read from the open port",
    "flow.sshprobe_identity": "SSH client identification string: SSH-2.0-stegolinopy_probe",
    "flow.sshprobe_banner": "SSH server banner: the peer's software version",
    "flow.sshprobe_kexinit": "SSH KEXINIT: offered key exchange, cipher, MAC and compression algorithms",
    "flow.ntp_request": "NTP client request: mode 3, version 4, transmit timestamp (UDP/123)",
    "flow.ntp_response": "NTP server response: stratum, poll, precision, reference clock, timestamps",
    "flow.quic_probe": "QUIC long-header Initial probe with random connection IDs (UDP/443)",
    "flow.quic_response": "Server answers with Version Negotiation, Initial, or stays silent",
    "flow.ws_upgrade": "HTTP GET with Upgrade: websocket, Sec-WebSocket-Key, version 13",
    "flow.ws_response": "Server accepts (101 Switching Protocols) or declines (e.g. 400/426)",
    "flow.dnsprobe_query": "DNS query: A record for the probe name (UDP/53, recursion desired)",
    "flow.dnsprobe_answer": "DNS response: RCODE, answer and authority records",
    "flow.smtpprobe_greeting": "SMTP greeting: 220 service ready (TCP/25)",
    "flow.smtpprobe_ehlo": "EHLO client identity: offers to start TLS/authentication",
    "flow.smtpprobe_extensions": "250 response: advertised extensions (STARTTLS, AUTH, SIZE, ...)",
    "flow.ftpprobe_greeting": "FTP greeting: 220 service ready (TCP/21)",
    "flow.ftpprobe_syst": "SYST: asks the server for its system type",
    "flow.ftpprobe_quit": "QUIT: 221 goodbye, control channel closes",
    "flow.redisprobe_ping": "PING: is the data store alive? (TCP/6379)",
    "flow.redisprobe_pong": "+PONG: RESP simple-string reply",
    "flow.redisprobe_info": "INFO server: asks for version, mode, uptime",
    "flow.redisprobe_info_response": "$<len> bulk reply: key:value server fields",
    "flow.mqttprobe_connect": "CONNECT: protocol name MQTT, level 4, clean session (TCP/1883)",
    "flow.mqttprobe_connack": "CONNACK: session-present flag + return code",
    "flow.mqttprobe_disconnect": "DISCONNECT: client hangs up politely",
    "flow.modbusprobe_request": "MBAP frame: Read Exception Status, function 0x07 (TCP/502)",
    "flow.modbusprobe_response": "MBAP reply: exception status byte or exception code",
    "flow.vncprobe_greeting": "RFB version greeting: 'RFB 003.008' (TCP/5900)",
    "flow.vncprobe_client_version": "client echoes the server's version greeting",
    "flow.vncprobe_security_types": "security type list: None, VNC Auth, ARD, ...",
    "flow.ldapprobe_bind_request": "BER BindRequest: anonymous bind, LDAP version 3 (TCP/389)",
    "flow.ldapprobe_bind_response": "BindResponse: result code, matchedDN, diagnostic message",
    "flow.label.wol_magic": "WOL magic packet",
    "flow.wol_magic": "6×0xFF sync stream + MAC×16 = 102 bytes, broadcast ×3 to 255.255.255.255:9",
    "flow.http_head": "HTTP/1.1 request: HEAD / with Host header",
    "flow.http_200": "HTTP response: status line and headers",
    "flow.tls_clienthello": "TLS: client version, cipher suites, SNI",
    "flow.tls_serverhello": "TLS: selected version and cipher suite",
    "flow.tls_cert": "TLS: server certificate chain",
    "flow.tls_keyex_server": "TLS: key share parameters",
    "flow.tls_keyex_client": "TLS: client key share",
    "flow.tls_finished_client": "TLS: client finished; handshake encrypted",
    "flow.tls_finished_server": "TLS: server finished; secure channel established",
    "flow.app_data": "encrypted application data (e.g. HTTP request)",
    "flow.tcp_fin_close": "connection closed",
    "flow.lane_no_step": "[{lane}] lane (no step queued)",
    # --- test runner ---
    "testrunner.title": "stegolinopy - test runner",
    "testrunner.done_ok": "pytest finished: all tests passed (exit 0).",
    "testrunner.done_fail": "pytest finished with exit code {code}.",
    "testrunner.stopped": "Stopped by user.",
    "testrunner.close": "Close",
    # --- pipeline animator ---
    "pipeline.title": "stegolinopy - analysis pipeline",
    "pipeline.targets_queued": "{count} targets queued; press Play to animate the pipeline",
    "pipeline.stage.targets": "Targets",
    "pipeline.stage.engine": "Engine",
    "pipeline.stage.modules": "Modules",
    "pipeline.stage.capture": "Capture",
    "pipeline.stage.parser": "Parser",
    "pipeline.stage.findings": "Findings",
    "pipeline.stage.gui": "GUI",
    "pipeline.tokens.targets": "{count} targets: {hosts}",
    "pipeline.tokens.engine": "plan {count} findings under bounded concurrency",
    "pipeline.tokens.modules": "modules: {mods}",
    "pipeline.tokens.capture": "{bytes} B captured, {frames} segment-frame records",
    "pipeline.tokens.parser": "parse: {kinds} -> layer trees",
    "pipeline.tokens.findings": "{count} findings: severities {sev}",
    "pipeline.tokens.gui": "render rows, hexdump, layer trees, packet framing",
    "pipeline.status": "{done}/{total}: {label}",
    "none": "(none)",
    # --- services catalog (descriptions/purposes) ---
    "svc.ftp-data": "FTP data: file transfer data connections",
    "svc.ftp": "FTP control: file transfer command/control channel",
    "svc.ssh": "Secure Shell: remote terminal login and tunnelling",
    "svc.telnet": "Telnet: plaintext remote login (insecure)",
    "svc.smtp": "SMTP: mail delivery/routing between servers",
    "svc.domain": "DNS: domain name resolution (queries/replies)",
    "svc.dhcp-server": "DHCP server: dynamic host configuration (server)",
    "svc.dhcp-client": "DHCP client: dynamic host configuration (client)",
    "svc.tftp": "TFTP: trivial file transfer (no authentication)",
    "svc.pop3": "POP3: mailbox retrieval (plaintext)",
    "svc.rpcbind": "SunRPC: remote procedure call portmapper",
    "svc.ntp": "NTP: time synchronization",
    "svc.msrpc": "Microsoft RPC: Windows RPC endpoint mapper",
    "svc.netbios-ns": "NetBIOS name service: Windows name resolution",
    "svc.netbios-dgm": "NetBIOS datagram: Windows NetBIOS datagrams",
    "svc.netbios-ssn": "NetBIOS session: Windows NetBIOS session service",
    "svc.imap": "IMAP: mailbox access (stays on server)",
    "svc.snmp": "SNMP: network device monitoring/management",
    "svc.snmptrap": "SNMP trap: asynchronous SNMP notifications",
    "svc.ldap": "LDAP: directory services (Active Directory)",
    "svc.https": "HTTPS / TLS: encrypted web traffic",
    "svc.microsoft-ds": "SMB: Windows file/printer sharing",
    "svc.submissions": "SMTPS: mail submission over TLS",
    "svc.modbus": "Modbus TCP: ICS/SCADA fieldbus gateway",
    "svc.syslog": "syslog: system log forwarding (UDP)",
    "svc.submission": "SMTP submission: message submission (RFC 8314)",
    "svc.ldaps": "LDAPS: LDAP over TLS",
    "svc.rsync": "rsync: file synchronization",
    "svc.ftps": "FTPS: FTP over TLS",
    "svc.imaps": "IMAPS: IMAP over TLS",
    "svc.pop3s": "POP3S: POP3 over TLS",
    "svc.socks": "SOCKS proxy: generic proxy tunnelling",
    "svc.ms-sql-s": "Microsoft SQL Server: database listener",
    "svc.oracle": "Oracle TNS: database listener",
    "svc.pptp": "PPTP: VPN tunnelling",
    "svc.mqtt": "MQTT: IoT publish/subscribe broker",
    "svc.nfs": "NFS: network file system",
    "svc.zookeeper": "Apache ZooKeeper: distributed coordination",
    "svc.docker": "Docker API: unauthenticated Docker daemon API",
    "svc.docker-tls": "Docker TLS API: TLS Docker daemon API",
    "svc.grafana": "Grafana: metrics dashboards (dev default)",
    "svc.mysql": "MySQL: database listener",
    "svc.ms-wbt-server": "RDP: remote desktop protocol",
    "svc.postgresql": "PostgreSQL: database listener",
    "svc.amqp": "RabbitMQ: message broker (AMQP)",
    "svc.vnc": "VNC: graphical remote desktop",
    "svc.redis": "Redis: in-memory data store",
    "svc.weblogic": "Oracle WebLogic: application server console",
    "svc.http": "HTTP (unencrypted)",
    "svc.http-alt": "HTTP (alternative): common HTTP proxy/dev server",
    "svc.https-alt": "HTTPS (alternative): common TLS web port",
    "svc.kafka": "Apache Kafka: event streaming broker",
    "svc.elasticsearch": "Elasticsearch: search engine REST API",
    "svc.elasticsearch-transport": "Elasticsearch transport: cluster inter-node transport",
    "svc.memcached": "Memcached: in-memory cache",
    "svc.mongodb": "MongoDB: document database",
    "svc.ollama": "Ollama: local LLM API server",
    "svc.db2": "IBM DB2: database listener",
    "svc.unknown": "unknown",
    "osi_help_layer": "Layer {number}: {name} — {role}",
    "osi_window_findings_section": "Last scan run — findings at this layer:",
    "osi_window_finding_line": "  • [{severity}] {module} -> {target}: {summary}",
    "sorted_by": "Sorted by {column} ({direction})",
    "sort_forward": "ascending",
    "sort_reverse": "descending",
    "export_findings": "Export findings",
    "self_test_failed": "Self-test failed: {exc}",
    "error_prefix": "Error: {message}",
    "no_port_target": "no port (ICMP/hostname-only target)",
    "unmapped_module": "unmapped (custom module)",
    "module_target": "module: {module}   target: {target}",
    "flow_target": "{host}:{port}",
    "stego_findings": "{count} findings",
    "stego_scanning": "  (scanning...)",
    "stego_intro": "I'm a mighty stegosaurus,\nin case you did not recognize\nme at first glance.",
    "personality.stego": "Stegosaurus",
    "personality.trex": "Tyrannosaurus",
    "personality.diplodocus": "Diplodocus",
    "trex_intro": (
        "RAWRR! I am the tyrannosaurus,\n"
        "small arms but mighty strides —\n"
        "no host on this subnet hides from me."
    ),
    "diplodocus_intro": (
        "z Z z ... I am the diplodocus,\n"
        "slow and ancient, long of neck —\n"
        "every scan deserves a nap."
    ),
    "capture_bytes": "{size} B",
    "window_title": "stegolinopy - network scanner",
    "tagline": "Zero-dependency network scanning with a pixel-art heart",
    "language_label": "Language:",
    # --- data explorer stats pane ---
    "stats.module": "Module:",
    "stats.target": "Target:",
    "stats.severity": "Severity:",
    "stats.summary": "Summary:",
    "stats.capture": "Capture:",
    "stats.frames": "Frames:",
    "stats.bytes": "{size} bytes",
    "stats.bytes_none": "(none)",
    "stats.frame_records": "{count} segment record(s)",
    "stats.c2s": "Client -> Server: {size} B",
    "stats.s2c": "Server -> Client: {size} B",
    "stats.data_fields": "Data fields:",
    "finding_combo_none": "(no findings)",
    "empty_table_placeholder": "no findings yet — run a scan or click a module checkbox",
    # --- findings filter bar ---
    "filter_label": "Filter",
    "filter_placeholder": "type to filter findings…",
    "filter_severity_all": "all severities",
    "filter_no_matches": "no findings match the current filter",
    "findings_shown_of_total": "{shown} of {total} findings",
    "help.filter_findings": "Live-filter both tables over every cell; the dropdown narrows to one severity.",
    # --- input-field help tooltips (hover over the entry widgets) ---
    "help.range_input": (
        "Target range: a single IP (10.0.0.1), a start-end range (10.0.0.1-10.0.0.50), "
        "or a CIDR network (10.0.0.0/24). IPv4 and IPv6; hostnames are not accepted; "
        "one range covers at most 65,536 addresses."
    ),
    "help.ports_input": (
        "Ports to scan: single ports and inclusive ranges, comma-separated "
        "(e.g. 22,80,443,1-1024). Empty = each module uses its default ports."
    ),
    "help.timeout_input": "Per-probe timeout in seconds (0.1-60).",
    "help.concurrency_input": "How many probes run in parallel (1-4096). Higher is faster but noisier.",
    "help.language": "Interface language; labels and messages re-render immediately.",
    "help.flow_host": (
        "The target shown in the animation: an IP literal, a CIDR network, or a hostname "
        "(display only - nothing is scanned)."
    ),
    "help.flow_port": "The port shown in the animation (0-65535). Empty = no port.",
    "help.flow_module": "Choose which protocol module to animate.",
    "help.finding_selector": "Pick a finding to inspect it: hexdump, layer trees, and the raw JSON.",
    # --- input validation errors ---
    "invalid_timeout": "Timeout must be a number between {lo} and {hi} seconds.",
    "invalid_concurrency": "Concurrency must be a whole number between {lo} and {hi}.",
    "flow_port_invalid": "Port must be between 0 and 65535 - the animation will not show a port.",
    # --- findings-row context menu ---
    "ctx_analyze": "Analyze finding",
    "ctx_copy_summary": "Copy summary",
    "ctx_copy_target": "Copy target (host:port)",
    "ctx_filter_severity": "Filter by this severity",
    "ctx_filter_module": "Filter by this module",
    "ctx_filter_host": "Filter by this host",
    "copied_to_clipboard": "Copied to clipboard",
    # --- findings-row help block ---
    "finding_row_header": "[{severity}] {module} -> {target}",
    "osi_model_prefix": "OSI model:",
    "app_title": "stegolinopy",
    # --- flow animator step labels ---
    "flow.label.dns_query": "Query A",
    "flow.label.dns_answer": "Answer",
    "flow.label.dns_ptr_query": "PTR query",
    "flow.label.ssdp_search": "M-SEARCH",
    "flow.label.ssdp_response": "200 OK",
    "flow.label.mdns_query": "PTR query",
    "flow.label.mdns_response": "PTR answer",
    "flow.label.nbns_query": "NBSTAT",
    "flow.label.nbns_response": "name table",
    "flow.label.arp_who_has": "Who has {ip}?",
    "flow.label.arp_is_at": "Is at {mac}",
    "flow.label.snmp_get": "GET (v2c)",
    "flow.label.snmp_getresponse": "GETRESPONSE",
    "flow.label.icmp_echo_request": "Echo Request",
    "flow.label.icmp_echo_reply": "Echo Reply",
    "flow.label.http_head": "HEAD /",
    "flow.label.http_200": "200 OK",
    "flow.label.tls_clienthello": "ClientHello",
    "flow.label.tls_serverhello": "ServerHello",
    "flow.label.tls_certificate": "Certificate",
    "flow.label.tls_serverkeyexchange": "ServerKeyExchange",
    "flow.label.tls_clientkeyexchange": "ClientKeyExchange",
    "flow.label.tls_finished": "Finished",
    "flow.label.app_data": "App Data",
    "flow.label.tcp_syn": "SYN",
    "flow.label.tcp_synack": "SYN-ACK",
    "flow.label.tcp_ack": "ACK",
    "flow.label.tcp_fin": "FIN",
    "flow.label.tcp_fin_rst": "FIN/RST",
    "flow.label.banner": "Banner",
    "flow.label.ssh_identity": "Client identity",
    "flow.label.ssh_kexinit": "KEXINIT",
    "flow.label.ntp_request": "NTP request",
    "flow.label.ntp_response": "NTP response",
    "flow.label.quic_probe": "Initial probe",
    "flow.label.quic_response": "QUIC response",
    "flow.label.ws_upgrade_request": "WS upgrade",
    "flow.label.ws_upgrade_response": "101 / error",
    "flow.label.smtp_greeting": "220 greeting",
    "flow.label.ehlo_request": "EHLO",
    "flow.label.smtp_extensions": "250 extensions",
    "flow.label.ftp_greeting": "220 greeting",
    "flow.label.ftp_syst": "SYST",
    "flow.label.ftp_quit": "QUIT / 221",
    "flow.label.redis_ping": "PING",
    "flow.label.redis_pong": "+PONG",
    "flow.label.redis_info": "INFO server",
    "flow.label.redis_info_response": "$bulk info",
    "flow.label.mqtt_connect": "CONNECT",
    "flow.label.mqtt_connack": "CONNACK",
    "flow.label.mqtt_disconnect": "DISCONNECT",
    "flow.label.modbus_request": "Read Exception Status",
    "flow.label.modbus_response": "MBAP reply",
    "flow.label.vnc_greeting": "RFB greeting",
    "flow.label.vnc_client_version": "client version",
    "flow.label.vnc_security_types": "security types",
    "flow.label.ldap_bind_request": "BindRequest",
    "flow.label.ldap_bind_response": "BindResponse",
    # --- flow directions (display labels; internals keep the raw form) ---
    "flow.dir.client_to_server": "client -> server",
    "flow.dir.server_to_client": "server -> client",
    "flow.dir.client_to_broadcast": "client -> broadcast",
    "flow.dir.host_to_client": "host -> client",
    # --- OSI window / help pane ---
    "osi_layer_line": "L{number} {name}",
    "preset_help_line": "{name}: {text}",
    "more_targets": "... ({count} total)",
    # --- web app ---
    "invalid_request": "Invalid request — {field}: {reason}",
    "not_found": "Not found",
    "web_static_missing": (
        "The built web interface is missing (looked in {static_dir}). "
        "Build it with: cd web && npm install && npm run build"
    ),
    "web_too_many_scans": "Too many scans are running at once (max {max}).",
    "web_unknown_module": "Unknown module: {name}.",
    "web_ws_reconnecting": "Connection lost — reconnecting…",
    "web_scan_cancelled": "Scan cancelled",
    "web_proceed": "Proceed",
    "web_cancel": "Cancel",
    "web_hexdump": "Hexdump",
    "web_close": "Close",
    "web_theme_light": "Light theme",
    "web_theme_dark": "Dark theme",
    "web_import_too_large": "The file exceeds the {limit_mb} MiB limit",
    "web_import_invalid": "Could not import the file.",
    "web_devices_networks": "Networks (CIDR)",
    "web_devices_discover": "Discover",
    "web_device_missing": "Unknown device discovery",
    "web_flow_module": "Protocol module",
    "web_flow_host": "Target host",
    "web_flow_show": "Show flow",
    "web_flow_endpoint_broadcast": "Broadcast",
    "web_pipeline_needs_job": "Run a scan first to see the pipeline stages.",
    "web_auth_title": "Authentication required",
    "web_auth_prompt": "This server is password-protected. Enter the password to continue.",
    "web_auth_password": "Password",  # nosec  # a UI label, not a credential
    "web_auth_submit": "Sign in",
    "web_auth_invalid": "Wrong password.",
    "web_auth_required": "Authentication required.",
    "web_auth_throttled": "Too many failed sign-ins. Try again in {seconds} seconds.",
    "web_auth_not_configured": "No password is configured on this server.",
    "web_auth_logout": "Sign out",
    "web_auth_checking": "Checking sign-in…",
    "web_scan_failed": "The scan hit an internal error — the server log has the details.",
    "web_devices_failed": "Device discovery hit an internal error — the server log has the details.",
    "web_selftest_failed": "The self-test probe hit an internal error — the server log has the details.",
}

register_language("en", TABLE)

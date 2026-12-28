"""Animated protocol dataflow visualization (client/server lanes).
Last updated: 2026-12-28 22:10

What it is for:
    Teaches/illustrates what a scan module actually does on the wire: an
    animated sequence of packets between client and server lanes, derived
    from the real protocol structure of each module.

Flow:
    build_steps(module) produces the Step list (e.g. TLS: ClientHello ->
    ServerHello -> Certificate -> ...; ICMP: Echo Request -> Echo Reply).
    FlowAnimator animates them across canvas lanes with play/pause/speed
    controls (gui_common.TransportControls). Launch with: python -m stegolinopy.gui_flow

Look:
    The canvas is a dark "network scope" in both palettes: glowing lane
    lines, endpoint nodes with OSI-layer badges, packets drawn as glowing
    rounded capsules with a fading comet trail, a direction ribbon per lane,
    and a progress line that fills as steps complete. Lane colors come from
    gui_theme.LANE_COLORS (palette-aware); everything else reads gui_theme
    globals, so the window follows the light/dark switch. Clicking a lane
    logs its first step.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import ipaddress
import tkinter as tk
from tkinter import ttk
from typing import Any, NamedTuple

from stegolinopy import gui_theme
from stegolinopy.analysis.osi_model import OSI_LAYERS
from stegolinopy.gui_common import TransportControls, append_log
from stegolinopy.gui_scroll import ScrollablePage
from stegolinopy.gui_theme import apply_theme
from stegolinopy.i18n import add_language_observer, remove_language_observer, tr

ctk = gui_theme.ctk

# Raw direction strings used for animation logic -> display translation key.
_DIRECTION_KEYS = {
    "client->server": "flow.dir.client_to_server",
    "server->client": "flow.dir.server_to_client",
    "client->broadcast": "flow.dir.client_to_broadcast",
    "host->client": "flow.dir.host_to_client",
}


def _dir_key(direction: str) -> str:
    return _DIRECTION_KEYS.get(direction, "")


def _dir_label(direction: str) -> str:
    key = _dir_key(direction)
    return tr(key) if key else direction


# Lane OSI layer number per protocol family (L7 = application, etc.).
_LANES: dict[str, int] = {
    # lane: OSI layer number
    "DNS": 7,
    "TCP": 4,
    "TLS": 6,
    "HTTP": 7,
    "ICMP": 3,
    "APP": 7,
    "UDP": 4,
    "ARP": 2,
}

_CANVAS_W = 940
_CANVAS_H = 380
_NODE_W = 110
_LANE_X0 = 130
_LANE_X1 = 810
_LANE_GAP = 46
_LANE_TOP = 70
_TRAIL_LEN = 6              # comet-trail segments per packet

#: Emoji glyph per protocol lane (drawn in the lane badge).
_LANE_ICON = {
    "DNS": "\U0001f50e",   # 🔎
    "TCP": "\U0001f517",   # 🔗
    "TLS": "\U0001f512",   # 🔒
    "HTTP": "\U0001f310",  # 🌐
    "ICMP": "\U0001f4df",  # 📟
    "APP": "\U0001f4e6",   # 📦
    "UDP": "\U0001f4e1",   # 📡
    "ARP": "\U0001f9ed",   # 🧭
}


class Step(NamedTuple):
    """One animated packet/step in the dataflow."""

    lane: str
    direction: str
    label: str
    detail: str


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _tcp_handshake() -> list[Step]:
    return [
        Step("TCP", "client->server", tr("flow.label.tcp_syn"), tr("flow.tcp_syn")),
        Step("TCP", "server->client", tr("flow.label.tcp_synack"), tr("flow.tcp_synack")),
        Step("TCP", "client->server", tr("flow.label.tcp_ack"), tr("flow.tcp_ack")),
    ]


def build_steps(module_name: str, host: str, port: int | None) -> list[Step]:
    """Build the protocol steps for a module, derived from real protocol structure."""
    if module_name == "icmp":
        return [
            Step("ICMP", "client->server", tr("flow.label.icmp_echo_request"), tr("flow.icmp_req")),
            Step("ICMP", "server->client", tr("flow.label.icmp_echo_reply"), tr("flow.icmp_reply")),
        ]
    if module_name == "snmp":
        return [
            Step("UDP", "client->server", tr("flow.label.snmp_get"), tr("flow.snmp_get")),
            Step("UDP", "server->client", tr("flow.label.snmp_getresponse"), tr("flow.snmp_resp")),
        ]
    if module_name == "arpscan":
        return [
            Step("ARP", "client->broadcast", tr("flow.label.arp_who_has", ip="<ip>"), tr("flow.arp_req")),
            Step("ARP", "host->client", tr("flow.label.arp_is_at", mac="<mac>"), tr("flow.arp_reply")),
        ]
    if module_name == "wol":
        return [
            Step("UDP", "client->broadcast", tr("flow.label.wol_magic"), tr("flow.wol_magic")),
        ]
    if module_name == "rdns":
        if _is_ip(host):
            return [
                Step("DNS", "client->server", tr("flow.label.dns_ptr_query"), tr("flow.dns_ptr_query", host=host)),
                Step("DNS", "server->client", tr("flow.label.dns_answer"), tr("flow.dns_ptr_answer")),
            ]
        return [
            Step("DNS", "client->server", tr("flow.label.dns_query"), tr("flow.dns_query", host=host)),
            Step("DNS", "server->client", tr("flow.label.dns_answer"), tr("flow.dns_answer", host=host)),
        ]
    if module_name == "osfingerprint":
        return [
            Step("ICMP", "client->server", tr("flow.label.icmp_echo_request"), tr("flow.icmp_req")),
            Step("ICMP", "server->client", tr("flow.label.icmp_echo_reply"), tr("flow.icmp_reply")),
            Step("APP", "server->client", tr("flow.label.banner"), tr("flow.banner_read")),
            Step("TCP", "client->server", tr("flow.label.tcp_fin"), tr("flow.tcp_fin_close")),
        ]
    if module_name == "discovery":
        return [
            Step("UDP", "client->server", tr("flow.label.ssdp_search"), tr("flow.discovery_ssdp")),
            Step("UDP", "server->client", tr("flow.label.ssdp_response"), tr("flow.discovery_ssdp_resp")),
            Step("UDP", "client->server", tr("flow.label.mdns_query"), tr("flow.discovery_mdns")),
            Step("UDP", "server->client", tr("flow.label.mdns_response"), tr("flow.discovery_mdns_resp")),
            Step("UDP", "client->server", tr("flow.label.nbns_query"), tr("flow.discovery_nbns")),
            Step("UDP", "server->client", tr("flow.label.nbns_response"), tr("flow.discovery_nbns_resp")),
        ]
    if module_name == "sshprobe":
        return [
            Step("TCP", "client->server", tr("flow.label.ssh_identity"), tr("flow.sshprobe_identity")),
            Step("APP", "server->client", tr("flow.label.banner"), tr("flow.sshprobe_banner")),
            Step("APP", "server->client", tr("flow.label.ssh_kexinit"), tr("flow.sshprobe_kexinit")),
        ]
    if module_name == "ntpprobe":
        return [
            Step("UDP", "client->server", tr("flow.label.ntp_request"), tr("flow.ntp_request")),
            Step("UDP", "server->client", tr("flow.label.ntp_response"), tr("flow.ntp_response")),
        ]
    if module_name == "quicprobe":
        return [
            Step("UDP", "client->server", tr("flow.label.quic_probe"), tr("flow.quic_probe")),
            Step("UDP", "server->client", tr("flow.label.quic_response"), tr("flow.quic_response")),
        ]
    if module_name == "wsprobe":
        return [
            Step("HTTP", "client->server", tr("flow.label.ws_upgrade_request"), tr("flow.ws_upgrade")),
            Step("HTTP", "server->client", tr("flow.label.ws_upgrade_response"), tr("flow.ws_response")),
            Step("TCP", "client->server", tr("flow.label.tcp_fin"), tr("flow.tcp_fin_close")),
        ]
    if module_name == "dnsprobe":
        return [
            Step("DNS", "client->server", tr("flow.label.dns_query"), tr("flow.dnsprobe_query")),
            Step("DNS", "server->client", tr("flow.label.dns_answer"), tr("flow.dnsprobe_answer")),
        ]
    if module_name == "smtpprobe":
        return [
            Step("APP", "server->client", tr("flow.label.smtp_greeting"), tr("flow.smtpprobe_greeting")),
            Step("APP", "client->server", tr("flow.label.ehlo_request"), tr("flow.smtpprobe_ehlo")),
            Step("APP", "server->client", tr("flow.label.smtp_extensions"), tr("flow.smtpprobe_extensions")),
            Step("TCP", "client->server", tr("flow.label.tcp_fin"), tr("flow.tcp_fin_close")),
        ]
    if module_name == "ftpprobe":
        return [
            Step("APP", "server->client", tr("flow.label.ftp_greeting"), tr("flow.ftpprobe_greeting")),
            Step("APP", "client->server", tr("flow.label.ftp_syst"), tr("flow.ftpprobe_syst")),
            Step("APP", "server->client", tr("flow.label.ftp_quit"), tr("flow.ftpprobe_quit")),
            Step("TCP", "client->server", tr("flow.label.tcp_fin"), tr("flow.tcp_fin_close")),
        ]
    if module_name == "redisprobe":
        return [
            Step("APP", "client->server", tr("flow.label.redis_ping"), tr("flow.redisprobe_ping")),
            Step("APP", "server->client", tr("flow.label.redis_pong"), tr("flow.redisprobe_pong")),
            Step("APP", "client->server", tr("flow.label.redis_info"), tr("flow.redisprobe_info")),
            Step("APP", "server->client", tr("flow.label.redis_info_response"), tr("flow.redisprobe_info_response")),
            Step("TCP", "client->server", tr("flow.label.tcp_fin"), tr("flow.tcp_fin_close")),
        ]
    if module_name == "mqttprobe":
        return [
            Step("APP", "client->server", tr("flow.label.mqtt_connect"), tr("flow.mqttprobe_connect")),
            Step("APP", "server->client", tr("flow.label.mqtt_connack"), tr("flow.mqttprobe_connack")),
            Step("APP", "client->server", tr("flow.label.mqtt_disconnect"), tr("flow.mqttprobe_disconnect")),
            Step("TCP", "client->server", tr("flow.label.tcp_fin"), tr("flow.tcp_fin_close")),
        ]
    if module_name == "modbusprobe":
        return [
            Step("APP", "client->server", tr("flow.label.modbus_request"), tr("flow.modbusprobe_request")),
            Step("APP", "server->client", tr("flow.label.modbus_response"), tr("flow.modbusprobe_response")),
            Step("TCP", "client->server", tr("flow.label.tcp_fin"), tr("flow.tcp_fin_close")),
        ]
    if module_name == "vncprobe":
        return [
            Step("APP", "server->client", tr("flow.label.vnc_greeting"), tr("flow.vncprobe_greeting")),
            Step("APP", "client->server", tr("flow.label.vnc_client_version"), tr("flow.vncprobe_client_version")),
            Step("APP", "server->client", tr("flow.label.vnc_security_types"), tr("flow.vncprobe_security_types")),
            Step("TCP", "client->server", tr("flow.label.tcp_fin"), tr("flow.tcp_fin_close")),
        ]
    if module_name == "ldapprobe":
        return [
            Step("APP", "client->server", tr("flow.label.ldap_bind_request"), tr("flow.ldapprobe_bind_request")),
            Step("APP", "server->client", tr("flow.label.ldap_bind_response"), tr("flow.ldapprobe_bind_response")),
            Step("TCP", "client->server", tr("flow.label.tcp_fin"), tr("flow.tcp_fin_close")),
        ]

    steps: list[Step] = []
    if not _is_ip(host):
        steps.append(Step("DNS", "client->server", tr("flow.label.dns_query"), tr("flow.dns_query", host=host)))
        steps.append(Step("DNS", "server->client", tr("flow.label.dns_answer"), tr("flow.dns_answer", host=host)))
    steps.extend(_tcp_handshake())

    if module_name == "portscan":
        steps.append(Step("TCP", "client->server", tr("flow.label.tcp_fin_rst"), tr("flow.tcp_fin")))
    elif module_name == "banner":
        steps.append(Step("APP", "server->client", tr("flow.label.banner"), tr("flow.banner_read")))
        steps.append(Step("TCP", "client->server", tr("flow.label.tcp_fin"), tr("flow.tcp_fin_close")))
    elif module_name == "httpprobe":
        steps.append(Step("HTTP", "client->server", tr("flow.label.http_head"), tr("flow.http_head")))
        steps.append(Step("HTTP", "server->client", tr("flow.label.http_200"), tr("flow.http_200")))
        steps.append(Step("TCP", "client->server", tr("flow.label.tcp_fin"), tr("flow.tcp_fin_close")))
    elif module_name == "tlsprobe":
        steps.extend(
            [
                Step("TLS", "client->server", tr("flow.label.tls_clienthello"), tr("flow.tls_clienthello")),
                Step("TLS", "server->client", tr("flow.label.tls_serverhello"), tr("flow.tls_serverhello")),
                Step("TLS", "server->client", tr("flow.label.tls_certificate"), tr("flow.tls_cert")),
                Step("TLS", "server->client", tr("flow.label.tls_serverkeyexchange"), tr("flow.tls_keyex_server")),
                Step("TLS", "client->server", tr("flow.label.tls_clientkeyexchange"), tr("flow.tls_keyex_client")),
                Step("TLS", "client->server", tr("flow.label.tls_finished"), tr("flow.tls_finished_client")),
                Step("TLS", "server->client", tr("flow.label.tls_finished"), tr("flow.tls_finished_server")),
                Step("APP", "client->server", tr("flow.label.app_data"), tr("flow.app_data")),
                Step("TCP", "client->server", tr("flow.label.tcp_fin"), tr("flow.tcp_fin_close")),
            ]
        )
    return steps


def _osi_badge(lane: str) -> str:
    """The OSI layer name for a lane (e.g. "TLS" -> "L6 Presentation"), "" if unknown.

    The layer name comes from the translated osi.layer.<n>.name key so the
    badge follows the UI language; OSI_LAYERS only provides the numbering.
    """
    entry = _LANES.get(lane)
    if entry is None:
        return ""
    layer_number = entry
    if not any(layer.number == layer_number for layer in OSI_LAYERS):
        return ""
    return f"L{layer_number} {tr(f'osi.layer.{layer_number}.name')}"


class FlowAnimator(tk.Toplevel):
    """Toplevel window animating protocol dataflow between client and server."""

    def __init__(self, master, module_names, host="127.0.0.1", port=443, default_module=None):
        super().__init__(master)
        apply_theme()
        self.title(tr("flow.title"))
        # Fullscreen on first display; re-asserted after map for macOS.
        self.geometry(f"{self.winfo_screenwidth()}x{self.winfo_screenheight()}+0+0")

        self._module_names = list(module_names) or ["portscan"]
        self._playing = False
        self._steps: list[Step] = []
        self._index = 0
        self._tick_ms = 25
        # Bumped on reset/close/language-change: pending after() callbacks
        # carry the generation they were scheduled in and no-op when stale.
        self._gen = 0
        self._lane_y: dict[str, int] = {}
        self._lane_ribbon: dict[str, int] = {}
        self._lane_done = 0
        self._lane_total = 0
        self._progress_line: int | None = None

        self._build()
        # Honour caller-supplied target fields (the main window seeds them
        # from the current scan range); _build() created them empty.
        self._host_var.set(host)
        self._port_var.set("" if port is None else str(port))
        self._module_var.set(
            default_module if default_module in self._module_names else self._module_names[0]
        )
        self._reset()
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self._observer = self._on_language_changed
        add_language_observer(self._observer)
        gui_theme.add_theme_observer(self._on_theme_changed)
        # macOS sometimes maps the window smaller than requested on first
        # display; re-assert the geometry shortly after to guarantee it.
        self.after(150, self._enforce_geometry)

    def _enforce_geometry(self) -> None:
        """Re-apply the fullscreen geometry after first map (macOS quirk)."""
        if not self.winfo_exists():
            return
        self.geometry(f"{self.winfo_screenwidth()}x{self.winfo_screenheight()}+0+0")

    def _build(self) -> None:
        page = ScrollablePage(self)
        page.pack()
        self._page = page
        body = page.body

        controls = ttk.Frame(body, padding=(10, 6))
        controls.pack(fill="x")

        ttk.Label(controls, text=tr("module")).pack(side="left")
        self._module_var = tk.StringVar(value=self._module_names[0])
        if ctk is not None:
            combo: Any = ctk.CTkOptionMenu(
                controls, values=self._module_names, variable=self._module_var,
                command=lambda _v: self._reset(), width=110, corner_radius=8,
                fg_color=gui_theme.BORDER, button_color=gui_theme.ROW_HOVER,
                button_hover_color=gui_theme.TEXT_MUTED, text_color=gui_theme.TEXT,
                dropdown_hover_color=gui_theme.ROW_HOVER,
                dropdown_text_color=gui_theme.TEXT, dynamic_resizing=False,
            )
        else:
            combo = ttk.Combobox(
                controls, textvariable=self._module_var, values=self._module_names, state="readonly", width=12
            )
            combo.bind("<<ComboboxSelected>>", lambda _e: self._reset())
        combo.pack(side="left", padx=(6, 16))
        gui_theme.add_tooltip(combo, tr("help.flow_module"))

        ttk.Label(controls, text=tr("host")).pack(side="left")
        self._host_var = tk.StringVar(value="127.0.0.1")
        if ctk is not None:
            host_entry: Any = ctk.CTkEntry(
                controls, textvariable=self._host_var, width=110, corner_radius=8,
                fg_color=gui_theme.CARD, border_color=gui_theme.BORDER,
                text_color=gui_theme.TEXT, placeholder_text_color=gui_theme.TEXT_MUTED,
            )
        else:
            host_entry = ttk.Entry(controls, textvariable=self._host_var, width=18)
        host_entry.pack(side="left", padx=(6, 16))
        gui_theme.add_tooltip(host_entry, tr("help.flow_host"))

        ttk.Label(controls, text=tr("port")).pack(side="left")
        self._port_var = tk.StringVar(value="443")
        if ctk is not None:
            port_entry: Any = ctk.CTkEntry(
                controls, textvariable=self._port_var, width=56, corner_radius=8,
                fg_color=gui_theme.CARD, border_color=gui_theme.BORDER,
                text_color=gui_theme.TEXT, placeholder_text_color=gui_theme.TEXT_MUTED,
            )
        else:
            port_entry = ttk.Entry(controls, textvariable=self._port_var, width=8)
        port_entry.pack(side="left", padx=(6, 16))
        gui_theme.add_tooltip(port_entry, tr("help.flow_port"))

        self._transport = TransportControls(
            controls,
            on_toggle=self._toggle_play,
            on_step=self._step_once,
            on_reset=self._reset,
        )
        self._transport.pack(side="left", fill="x", expand=True)

        canvas_frame = ttk.Frame(body, padding=(10, 0))
        canvas_frame.pack(fill="both", expand=True)
        self._canvas = tk.Canvas(
            canvas_frame, width=_CANVAS_W, height=_CANVAS_H, bg=gui_theme.CANVAS_BG, highlightthickness=0
        )
        self._canvas.pack(fill="both", expand=True)
        self._canvas.bind("<Button-1>", self._on_canvas_click)

        log_frame = ttk.LabelFrame(body, text=tr("protocol_log"), padding=(10, 4))
        log_frame.pack(fill="x", padx=10, pady=(6, 8))
        self._log = tk.Text(
            log_frame, height=5, wrap="none", state="disabled",
            bg=gui_theme.CARD, fg=gui_theme.TEXT, insertbackground=gui_theme.TEXT,
            font=gui_theme.FONT_MONO, relief="flat",
        )
        self._log.pack(side="left", fill="both", expand=True)
        log_scroll = ttk.Scrollbar(log_frame, orient="vertical", command=self._log.yview)
        self._log.configure(yscrollcommand=log_scroll.set)
        log_scroll.pack(side="right", fill="y")
        page.bind_scrollregion()

    def _read_host_port(self) -> tuple[str, int | None, str | None]:
        """Read the host/port fields and validate the port.

        The host is free text by design — the animation only *shows* it,
        nothing is scanned. The port must be 0-65535; invalid ports never
        crash or block the animation, they fall back to "no port" and return
        a translated warning the caller can surface in the status line.
        """
        host = self._host_var.get().strip() or "127.0.0.1"
        port_text = self._port_var.get().strip()
        port: int | None = None
        warning: str | None = None
        if port_text:
            try:
                value = int(port_text)
            except ValueError:
                value = -1
            if 0 <= value <= 65535:
                port = value
            else:
                warning = tr("flow_port_invalid")
        return host, port, warning

    def _reset(self) -> None:
        self._playing = False
        self._gen += 1
        self._transport.set_playing(False)
        self._index = 0
        self._lane_done = 0
        self._lane_total = 0
        self._progress_line = None
        host, port, port_warning = self._read_host_port()
        module = self._module_var.get()
        self._steps = build_steps(module, host, port)
        self._log.configure(state="normal")
        self._log.delete("1.0", "end")
        self._log.configure(state="disabled")
        status = tr("steps_queued_module", count=len(self._steps), module=module)
        if port_warning:
            status = f"{status} — {port_warning}"
        self._transport.set_status(status)
        self._redraw(host, port, module)

    def _redraw(self, host: str, port: int | None, module: str) -> None:
        canvas = self._canvas
        canvas.delete("all")
        self._lane_y.clear()
        self._lane_ribbon.clear()

        lanes: list[str] = []
        for step in self._steps:
            if step.lane not in lanes:
                lanes.append(step.lane)
        if not lanes:
            return

        self._lane_total = len(self._steps)
        y0 = _LANE_TOP
        for i, lane in enumerate(lanes):
            y = y0 + i * _LANE_GAP
            self._lane_y[lane] = y
            color = gui_theme.LANE_COLORS.get(lane, gui_theme.TEXT_MUTED)
            # glowing lane: wide faint line under a bright hairline
            canvas.create_line(_LANE_X0, y, _LANE_X1, y, fill=color, dash=(2, 6), width=3, stipple="gray50")
            canvas.create_line(_LANE_X0, y, _LANE_X1, y, fill=color, dash=(2, 6), width=1)
            # lane badge: protocol name + OSI layer
            badge = _osi_badge(lane)
            canvas.create_text(
                _LANE_X0 + 4, y - 10, anchor="w",
                text=f"{_LANE_ICON.get(lane, '')} {lane}".strip(), fill=color,
                font=("TkDefaultFont", 9, "bold"),
            )
            if badge:
                canvas.create_text(
                    _LANE_X0 + 4, y + 10, anchor="w", text=badge, fill=gui_theme.TEXT_MUTED,
                    font=("TkDefaultFont", 8),
                )
            # direction ribbon: how many steps travel this way, as dots
            fwd = sum(1 for s in self._steps if s.lane == lane and s.direction == "client->server")
            rev = sum(1 for s in self._steps if s.lane == lane and s.direction != "client->server")
            ribbon_y = y + _LANE_GAP // 2
            for k in range(fwd):
                canvas.create_oval(_LANE_X1 - 8 - k * 8, ribbon_y - 2, _LANE_X1 - 2 - k * 8, ribbon_y + 2,
                                  fill=color, outline="", tags=("ribbon",))
            for k in range(rev):
                canvas.create_oval(_LANE_X0 + 2 + k * 8, ribbon_y - 2, _LANE_X0 + 8 + k * 8, ribbon_y + 2,
                                  fill=color, outline="", tags=("ribbon",))

        top = y0 - 34
        bottom = y0 + (len(lanes) - 1) * _LANE_GAP + 34
        self._draw_endpoint(20, top, 20 + _NODE_W, bottom, tr("client"), gui_theme.LANE_COLORS.get("DNS", gui_theme.TEXT_MUTED))
        self._draw_endpoint(
            _CANVAS_W - 20 - _NODE_W, top, _CANVAS_W - 20, bottom, tr("server"),
            gui_theme.LANE_COLORS.get("TCP", gui_theme.TEXT_MUTED)
        )

        target = tr("flow_target", host=host, port=port) if port is not None else host
        canvas.create_text(
            _CANVAS_W // 2, 18, text=tr("module_target", module=module, target=target),
            fill=gui_theme.TEXT_MUTED, font=("TkDefaultFont", 10),
        )
        # progress line under the title: fills as steps complete
        self._progress_line = canvas.create_line(
            _CANVAS_W // 2 - 160, 34, _CANVAS_W // 2 + 160, 34, fill=gui_theme.BORDER, width=3
        )

    def _draw_endpoint(self, x0: int, y0: int, x1: int, y1: int, label: str, color: str) -> None:
        """A rounded endpoint node with a glow ring and the endpoint name."""
        canvas = self._canvas
        canvas.create_oval(x0 - 6, y0 - 6, x1 + 6, y1 + 6, outline=color, width=1, stipple="gray25")
        canvas.create_rectangle(x0, y0, x1, y1, fill=gui_theme.CARD, outline=color, width=2)
        canvas.create_text(
            (x0 + x1) // 2, (y0 + y1) // 2, text=label, fill=color,
            font=("TkDefaultFont", 11, "bold"),
        )

    def _toggle_play(self) -> None:
        if self._playing:
            self._playing = False
            self._transport.set_playing(False)
            self._transport.set_status(tr("paused"))
            return
        if self._index >= len(self._steps):
            self._reset()
        self._playing = True
        self._transport.set_playing(True)
        self._play_next()

    def _play_next(self) -> None:
        if not self._playing:
            return
        if self._index >= len(self._steps):
            self._playing = False
            self._transport.set_playing(False)
            self._transport.set_status(tr("flow_complete"))
            return
        step = self._steps[self._index]
        self._index += 1
        self._transport.set_status(self._step_status(step))
        self._run_step(step)

    def _step_status(self, step: Step) -> str:
        return tr(
            "step_n_of_total",
            index=self._index,
            total=len(self._steps),
            lane=step.lane,
            label=step.label,
        )

    def _step_once(self) -> None:
        if self._playing:
            return
        if self._index >= len(self._steps):
            self._reset()
            return
        step = self._steps[self._index]
        self._index += 1
        self._transport.set_status(self._step_status(step))
        self._run_step(step)

    def _run_step(self, step: Step) -> None:
        y = self._lane_y.get(step.lane)
        if y is None:
            self._finish_step(step)
            return
        color = gui_theme.LANE_COLORS.get(step.lane, gui_theme.TEXT_MUTED)
        if step.direction == "client->server":
            x0, x1 = _LANE_X0, _LANE_X1
        else:
            x0, x1 = _LANE_X1, _LANE_X0
        # packet: glowing rounded capsule + comet trail + floating label
        trail = [
            self._canvas.create_oval(x - 4, y - 4, x + 4, y + 4, fill=color, outline="", stipple="gray50")
            for x in (x0, x0, x0)
        ]
        packet = self._canvas.create_oval(x0 - 7, y - 7, x0 + 7, y + 7, fill=color, outline=gui_theme.ACCENT_TEXT, width=1)
        label = self._canvas.create_text(x0, y - 16, text=step.label, fill=color, font=("TkDefaultFont", 9, "bold"))
        self._animate(packet, label, trail, step, x0, x1, y, 0, self._gen)

    def _animate(self, packet, label_id, trail, step: Step, x0, x1, y, t, gen: int) -> None:
        # Stale generation: a reset/close happened mid-flight; drop the chain.
        if gen != self._gen:
            return
        duration = max(1, int(650 / self._transport.speed))
        total = max(1, duration // self._tick_ms)
        t += 1
        frac = min(1.0, t / total)
        x = x0 + (x1 - x0) * frac
        self._canvas.coords(packet, x - 7, y - 7, x + 7, y + 7)
        self._canvas.coords(label_id, x, y - 16)
        # comet trail: each segment lags one tick behind the previous
        for i, seg in enumerate(trail):
            lag = max(0.0, frac - (i + 1) * 0.04)
            tx = x0 + (x1 - x0) * lag
            self._canvas.coords(seg, tx - 4, y - 4, tx + 4, y + 4)
        if frac < 1.0:
            self.after(self._tick_ms, lambda: self._animate(packet, label_id, trail, step, x0, x1, y, t, gen))
        else:
            for seg in trail:
                self._canvas.delete(seg)
            self._canvas.delete(packet)
            self._canvas.delete(label_id)
            self._finish_step(step)

    def _finish_step(self, step: Step) -> None:
        self._log_step(step)
        self._lane_done += 1
        if self._progress_line is not None and self._lane_total:
            frac = self._lane_done / self._lane_total
            canvas = self._canvas
            x_mid = _CANVAS_W // 2
            canvas.coords(
                self._progress_line,
                x_mid - 160, 34, x_mid - 160 + int(320 * frac), 34,
            )
        if self._playing:
            gen = self._gen
            self.after(max(80, int(350 / self._transport.speed)),
                      lambda: self._play_next_if_gen(gen))

    def _play_next_if_gen(self, gen: int) -> None:
        if gen == self._gen:
            self._play_next()

    def _log_step(self, step: Step) -> None:
        append_log(
            self._log,
            f"[{step.lane}] {step.label}  ({_dir_label(step.direction)})\n    {step.detail}",
        )

    def _on_canvas_click(self, event) -> None:
        """Explain what the clicked lane/step means on click."""
        lane = None
        for name, y in self._lane_y.items():
            if abs(y - event.y) <= _LANE_GAP // 2:
                lane = name
                break
        if lane is None:
            return
        # Find the step that produced this lane.
        step = next((s for s in self._steps if s.lane == lane), None)
        if step is not None:
            self._log_step(step)
        else:
            append_log(self._log, tr("flow.lane_no_step", lane=lane))

    def _on_language_changed(self) -> None:
        """Language switched: _reset() rebuilds steps and redraws translated."""
        try:
            alive = self.winfo_exists()
        except tk.TclError:  # interpreter already destroyed
            alive = False
        if not alive:
            return
        self._reset()

    def _on_theme_changed(self) -> None:
        """Theme observer: redraw the canvas/log with the new palette colors."""
        try:
            alive = self.winfo_exists()
        except tk.TclError:
            alive = False
        if not alive:
            return
        host, port, _port_warning = self._read_host_port()
        self._redraw(host, port, self._module_var.get())
        self._log.configure(bg=gui_theme.CARD, fg=gui_theme.TEXT,
                            insertbackground=gui_theme.TEXT)
        self._transport.apply_palette()

    def _on_close(self) -> None:
        self._playing = False
        self._gen += 1
        remove_language_observer(self._observer)
        gui_theme.remove_theme_observer(self._on_theme_changed)
        self._page.destroy()
        self.destroy()


def main() -> int:
    from stegolinopy.logging_setup import setup_logging
    from stegolinopy.modules import default_registry

    setup_logging()
    root = ctk.CTk() if ctk is not None else tk.Tk()
    root.withdraw()
    app = FlowAnimator(root, default_registry().names())
    # wait_window blocks until the Toplevel is destroyed; a withdrawn root's
    # mainloop() would never return on its own.
    app.wait_window(app)
    root.destroy()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

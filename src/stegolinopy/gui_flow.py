"""Animated protocol dataflow visualization (client/server lanes).

What it is for:
    Teaches/illustrates what a scan module actually does on the wire: an
    animated sequence of packets between client and server lanes, derived
    from the real protocol structure of each module.

Flow:
    build_steps(module) produces the Step list (e.g. TLS: ClientHello ->
    ServerHello -> Certificate -> ...; ICMP: Echo Request -> Echo Reply).
    FlowAnimator animates them across canvas lanes with play/pause/speed
    controls (gui_common.TransportControls). Launch with: python -m stegolinopy.gui_flow
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinoPy
# ------------------------------------------------------------------------------

from __future__ import annotations

import ipaddress
import tkinter as tk
from tkinter import ttk
from typing import Any, NamedTuple

from stegolinopy import gui_theme
from stegolinopy.gui_common import TransportControls, append_log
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

LAYERS = {
    "DNS": "#4f46e5",
    "TCP": "#16a34a",
    "TLS": "#ea580c",
    "HTTP": "#9333ea",
    "ICMP": "#64748b",
    "APP": "#0891b2",
    "UDP": "#0d9488",
    "ARP": "#e11d48",
}

_CANVAS_W = 940
_CANVAS_H = 380
_NODE_W = 110
_LANE_X0 = 130
_LANE_X1 = 810
_LANE_GAP = 46
_LANE_TOP = 70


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


class FlowAnimator(tk.Toplevel):
    """Toplevel window animating protocol dataflow between client and server."""

    def __init__(self, master, module_names, host="127.0.0.1", port=443, default_module=None):
        super().__init__(master)
        apply_theme()
        self.title(tr("flow.title"))
        self.geometry("980x680")
        self.minsize(820, 560)

        self._module_names = list(module_names) or ["portscan"]
        self._playing = False
        self._steps: list[Step] = []
        self._index = 0
        self._tick_ms = 25
        self._lane_y: dict[str, int] = {}

        self._build()
        self._module_var.set(
            default_module if default_module in self._module_names else self._module_names[0]
        )
        self._reset()
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self._observer = self._on_language_changed
        add_language_observer(self._observer)

    def _build(self) -> None:
        controls = ttk.Frame(self, padding=(10, 8))
        controls.pack(fill="x")

        ttk.Label(controls, text=tr("module")).pack(side="left")
        self._module_var = tk.StringVar(value=self._module_names[0])
        if ctk is not None:
            combo: Any = ctk.CTkOptionMenu(
                controls, values=self._module_names, variable=self._module_var,
                command=lambda _v: self._reset(), width=110, corner_radius=8,
                fg_color="#e2e8f0", button_color="#cbd5e1", button_hover_color="#94a3b8",
                text_color=gui_theme.TEXT,
            )
        else:
            combo = ttk.Combobox(
                controls, textvariable=self._module_var, values=self._module_names, state="readonly", width=12
            )
            combo.bind("<<ComboboxSelected>>", lambda _e: self._reset())
        combo.pack(side="left", padx=(6, 16))
        self._module_combo = combo

        ttk.Label(controls, text=tr("host")).pack(side="left")
        self._host_var = tk.StringVar(value="127.0.0.1")
        if ctk is not None:
            host_entry: Any = ctk.CTkEntry(
                controls, textvariable=self._host_var, width=140, corner_radius=8,
                fg_color="white", border_color=gui_theme.BORDER, text_color=gui_theme.TEXT,
            )
        else:
            host_entry = ttk.Entry(controls, textvariable=self._host_var, width=18)
        host_entry.pack(side="left", padx=(6, 16))

        ttk.Label(controls, text=tr("port")).pack(side="left")
        self._port_var = tk.StringVar(value="443")
        if ctk is not None:
            port_entry: Any = ctk.CTkEntry(
                controls, textvariable=self._port_var, width=70, corner_radius=8,
                fg_color="white", border_color=gui_theme.BORDER, text_color=gui_theme.TEXT,
            )
        else:
            port_entry = ttk.Entry(controls, textvariable=self._port_var, width=8)
        port_entry.pack(side="left", padx=(6, 16))

        self._transport = TransportControls(
            controls,
            on_toggle=self._toggle_play,
            on_step=self._step_once,
            on_reset=self._reset,
        )
        self._transport.pack(side="left")

        canvas_frame = ttk.Frame(self, padding=(10, 0))
        canvas_frame.pack(fill="both", expand=True)
        self._canvas = tk.Canvas(
            canvas_frame, width=_CANVAS_W, height=_CANVAS_H, bg=gui_theme.CARD, highlightthickness=0
        )
        self._canvas.pack(fill="both", expand=True)
        self._canvas.bind("<Button-1>", self._on_canvas_click)

        log_frame = ttk.LabelFrame(self, text=tr("protocol_log"), padding=(10, 4))
        log_frame.pack(fill="x", padx=10, pady=(8, 0))
        self._log = tk.Text(log_frame, height=8, wrap="none", state="disabled")
        self._log.pack(side="left", fill="both", expand=True)
        log_scroll = ttk.Scrollbar(log_frame, orient="vertical", command=self._log.yview)
        self._log.configure(yscrollcommand=log_scroll.set)
        log_scroll.pack(side="right", fill="y")

    def _reset(self) -> None:
        self._playing = False
        self._transport.set_playing(False)
        self._index = 0
        host = self._host_var.get().strip() or "127.0.0.1"
        port_text = self._port_var.get().strip()
        port = int(port_text) if port_text.isdigit() else None
        module = self._module_var.get()
        self._steps = build_steps(module, host, port)
        self._log.configure(state="normal")
        self._log.delete("1.0", "end")
        self._log.configure(state="disabled")
        self._transport.set_status(tr("steps_queued_module", count=len(self._steps), module=module))
        self._redraw(host, port, module)

    def _redraw(self, host: str, port: int | None, module: str) -> None:
        canvas = self._canvas
        canvas.delete("all")
        self._lane_y.clear()

        lanes: list[str] = []
        for step in self._steps:
            if step.lane not in lanes:
                lanes.append(step.lane)
        if not lanes:
            return

        y0 = _LANE_TOP
        for i, lane in enumerate(lanes):
            y = y0 + i * _LANE_GAP
            self._lane_y[lane] = y
            color = LAYERS.get(lane, "#333333")
            canvas.create_line(_LANE_X0, y, _LANE_X1, y, fill=color, dash=(4, 4), width=1)
            canvas.create_text(
                _LANE_X0 + 4, y - 10, anchor="w", text=lane, fill=color, font=("TkDefaultFont", 9, "bold")
            )

        top = y0 - 34
        bottom = y0 + (len(lanes) - 1) * _LANE_GAP + 34
        canvas.create_rectangle(20, top, 20 + _NODE_W, bottom, fill="#f1f5f9", outline="#cbd5e1")
        canvas.create_text(
            20 + _NODE_W // 2, (top + bottom) // 2, text=tr("client"), font=("TkDefaultFont", 11, "bold")
        )
        canvas.create_rectangle(
            _CANVAS_W - 20 - _NODE_W, top, _CANVAS_W - 20, bottom, fill="#f1f5f9", outline="#cbd5e1"
        )
        canvas.create_text(
            _CANVAS_W - 20 - _NODE_W // 2,
            (top + bottom) // 2,
            text=tr("server"),
            font=("TkDefaultFont", 11, "bold"),
        )

        target = tr("flow_target", host=host, port=port) if port is not None else host
        canvas.create_text(
            _CANVAS_W // 2, 18, text=tr("module_target", module=module, target=target), font=("TkDefaultFont", 10)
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
        color = LAYERS.get(step.lane, "#333333")
        if step.direction == "client->server":
            x0, x1 = _LANE_X0, _LANE_X1
        else:
            x0, x1 = _LANE_X1, _LANE_X0
        packet = self._canvas.create_oval(x0 - 6, y - 6, x0 + 6, y + 6, fill=color, outline="")
        label = self._canvas.create_text(x0, y - 16, text=step.label, fill=color)
        self._animate(packet, label, step, x0, x1, y, 0)

    def _animate(self, packet, label_id, step: Step, x0, x1, y, t) -> None:
        duration = max(1, int(650 / self._transport.speed))
        total = max(1, duration // self._tick_ms)
        t += 1
        frac = min(1.0, t / total)
        x = x0 + (x1 - x0) * frac
        self._canvas.coords(packet, x - 6, y - 6, x + 6, y + 6)
        self._canvas.coords(label_id, x, y - 16)
        if frac < 1.0:
            self.after(self._tick_ms, lambda: self._animate(packet, label_id, step, x0, x1, y, t))
        else:
            self._canvas.delete(packet)
            self._canvas.delete(label_id)
            self._finish_step(step)

    def _finish_step(self, step: Step) -> None:
        self._log_step(step)
        if self._playing:
            self.after(max(80, int(350 / self._transport.speed)), self._play_next)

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
        """Language switched: rebuild the steps and redraw in the new language."""
        self._playing = False
        self._transport.set_playing(False)
        host = self._host_var.get().strip() or "127.0.0.1"
        port_text = self._port_var.get().strip()
        port = int(port_text) if port_text.isdigit() else None
        module = self._module_var.get()
        self._index = 0
        self._steps = build_steps(module, host, port)
        self._log.configure(state="normal")
        self._log.delete("1.0", "end")
        self._log.configure(state="disabled")
        self._transport.set_status(tr("steps_queued_module", count=len(self._steps), module=module))
        self._redraw(host, port, module)

    def _on_close(self) -> None:
        self._playing = False
        remove_language_observer(self._observer)
        self.destroy()


def main() -> int:
    from stegolinopy.logging_setup import setup_logging
    from stegolinopy.modules import default_registry

    setup_logging()
    root = ctk.CTk() if ctk is not None else tk.Tk()
    root.withdraw()
    app = FlowAnimator(root, default_registry().names())
    app.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

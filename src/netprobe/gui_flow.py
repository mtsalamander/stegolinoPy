"""Animated protocol dataflow visualization (client/server lanes).

What it is for:
    Teaches/illustrates what a scan module actually does on the wire: an
    animated sequence of packets between client and server lanes, derived
    from the real protocol structure of each module.

Flow:
    build_steps(module) produces the Step list (e.g. TLS: ClientHello ->
    ServerHello -> Certificate -> ...; ICMP: Echo Request -> Echo Reply).
    FlowAnimator animates them across canvas lanes with play/pause/speed
    controls (gui_common.TransportControls). Launch with: python -m netprobe.gui_flow
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : netprobe
# Repository     : https://github.com/mtsalamander/stegolinoPy
# ------------------------------------------------------------------------------

from __future__ import annotations

import ipaddress
import tkinter as tk
from tkinter import ttk
from typing import NamedTuple

from netprobe.gui_common import TransportControls, append_log
from netprobe.i18n import tr

LAYERS = {
    "DNS": "#1565c0",
    "TCP": "#2e7d32",
    "TLS": "#e65100",
    "HTTP": "#6a1b9a",
    "ICMP": "#546e7a",
    "APP": "#00838f",
    "UDP": "#00695c",
    "ARP": "#ad1457",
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
        Step("TCP", "client->server", "SYN", "TCP segment: SYN flag, seq=0"),
        Step("TCP", "server->client", "SYN-ACK", "TCP segment: SYN+ACK, seq=0, ack=1"),
        Step("TCP", "client->server", "ACK", "TCP segment: ACK, seq=1, ack=1; connection established"),
    ]


def build_steps(module_name: str, host: str, port: int | None) -> list[Step]:
    """Build the protocol steps for a module, derived from real protocol structure."""
    if module_name == "icmp":
        return [
            Step("ICMP", "client->server", "Echo Request", "ICMP type 8, code 0; checksum, identifier, sequence"),
            Step("ICMP", "server->client", "Echo Reply", "ICMP type 0, code 0; checksum, identifier, sequence"),
        ]
    if module_name == "snmp":
        return [
            Step("UDP", "client->server", "GET (v2c)", "SNMP GET request: community 'public', OID sysDescr (UDP/161)"),
            Step("UDP", "server->client", "GETRESPONSE", "SNMP response: varbind OID -> value (sysDescr, sysName, sysObjectID)"),
        ]
    if module_name == "arpscan":
        return [
            Step("ARP", "client->broadcast", "Who has <ip>?", "ARP request on the local link: broadcast frame asking for an IP's owner"),
            Step("ARP", "host->client", "Is at <mac>", "ARP reply: the host answers with its MAC address (OUI reveals the vendor)"),
        ]

    steps: list[Step] = []
    if not _is_ip(host):
        steps.append(Step("DNS", "client->server", "Query A", f"DNS query: A record for {host}"))
        steps.append(Step("DNS", "server->client", "Answer", f"DNS response: {host} resolves to an IP address"))
    steps.extend(_tcp_handshake())

    if module_name == "portscan":
        steps.append(Step("TCP", "client->server", "FIN/RST", "connection closed; port state determined"))
    elif module_name == "banner":
        steps.append(Step("APP", "server->client", "Banner", "service banner bytes read from the open port"))
        steps.append(Step("TCP", "client->server", "FIN", "connection closed"))
    elif module_name == "httpprobe":
        steps.append(Step("HTTP", "client->server", "HEAD /", "HTTP/1.1 request: HEAD / with Host header"))
        steps.append(Step("HTTP", "server->client", "200 OK", "HTTP response: status line and headers"))
        steps.append(Step("TCP", "client->server", "FIN", "connection closed"))
    elif module_name == "tlsprobe":
        steps.extend(
            [
                Step("TLS", "client->server", "ClientHello", "TLS: client version, cipher suites, SNI"),
                Step("TLS", "server->client", "ServerHello", "TLS: selected version and cipher suite"),
                Step("TLS", "server->client", "Certificate", "TLS: server certificate chain"),
                Step("TLS", "server->client", "ServerKeyExchange", "TLS: key share parameters"),
                Step("TLS", "client->server", "ClientKeyExchange", "TLS: client key share"),
                Step("TLS", "client->server", "Finished", "TLS: client finished; handshake encrypted"),
                Step("TLS", "server->client", "Finished", "TLS: server finished; secure channel established"),
                Step("APP", "client->server", "App Data", "encrypted application data (e.g. HTTP request)"),
                Step("TCP", "client->server", "FIN", "connection closed"),
            ]
        )
    return steps


class FlowAnimator(tk.Toplevel):
    """Toplevel window animating protocol dataflow between client and server."""

    def __init__(self, master, module_names, host="127.0.0.1", port=443, default_module=None):
        super().__init__(master)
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

    def _build(self) -> None:
        controls = ttk.Frame(self, padding=(10, 8))
        controls.pack(fill="x")

        ttk.Label(controls, text=tr("module")).pack(side="left")
        self._module_var = tk.StringVar(value=self._module_names[0])
        combo = ttk.Combobox(
            controls, textvariable=self._module_var, values=self._module_names, state="readonly", width=12
        )
        combo.pack(side="left", padx=(6, 16))
        combo.bind("<<ComboboxSelected>>", lambda _e: self._reset())

        ttk.Label(controls, text=tr("host")).pack(side="left")
        self._host_var = tk.StringVar(value="127.0.0.1")
        ttk.Entry(controls, textvariable=self._host_var, width=18).pack(side="left", padx=(6, 16))

        ttk.Label(controls, text=tr("port")).pack(side="left")
        self._port_var = tk.StringVar(value="443")
        ttk.Entry(controls, textvariable=self._port_var, width=8).pack(side="left", padx=(6, 16))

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
            canvas_frame, width=_CANVAS_W, height=_CANVAS_H, bg="#fafafa", highlightthickness=0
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
        canvas.create_rectangle(20, top, 20 + _NODE_W, bottom, fill="#eceff1", outline="#90a4ae")
        canvas.create_text(
            20 + _NODE_W // 2, (top + bottom) // 2, text=tr("client"), font=("TkDefaultFont", 11, "bold")
        )
        canvas.create_rectangle(
            _CANVAS_W - 20 - _NODE_W, top, _CANVAS_W - 20, bottom, fill="#eceff1", outline="#90a4ae"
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
            self._transport.set_status("Paused")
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
            self._transport.set_status("Flow complete")
            return
        step = self._steps[self._index]
        self._index += 1
        self._transport.set_status(f"Step {self._index}/{len(self._steps)}: {step.lane} {step.label}")
        self._run_step(step)

    def _step_once(self) -> None:
        if self._playing:
            return
        if self._index >= len(self._steps):
            self._reset()
            return
        step = self._steps[self._index]
        self._index += 1
        self._transport.set_status(f"Step {self._index}/{len(self._steps)}: {step.lane} {step.label}")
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
        append_log(self._log, f"[{step.lane}] {step.label}  ({step.direction})\n    {step.detail}")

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
            append_log(self._log, f"[{lane}] lane (no step queued)")

    def _on_close(self) -> None:
        self._playing = False
        self.destroy()


def main() -> int:
    from netprobe.modules import default_registry

    root = tk.Tk()
    root.withdraw()
    app = FlowAnimator(root, default_registry().names())
    app.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

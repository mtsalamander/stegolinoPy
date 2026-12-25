"""WebSocket upgrade probe (TCP, HTTP-style).
Last updated: 2026-12-25 15:40

What it is for:
    Tells whether an HTTP server accepts WebSocket upgrades: sends an
    RFC 6455 handshake request (GET + Upgrade/Connection/Sec-WebSocket-*
    headers) and reports the server's answer — 101 Switching Protocols, or
    a refusal such as 400/426. TLS is used automatically for ports
    443/8443, like httpprobe.

Flow:
    1. Target has no port -> nothing to do, return [].
    2. Connect (optionally TLS for 443/8443) and send the upgrade request.
    3. Read response lines up to the blank line separating headers from
       body (bounded); parse the handshake with
       analysis.protocols.parse_websocket_handshake.
    4. Emit one Finding with the status line, parsed headers, and the raw
       response bytes as the capture; connection errors emit nothing.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import asyncio
import base64
import logging
import os

from stegolinopy.analysis.protocols import parse_websocket_handshake
from stegolinopy.core.models import Finding, ScanContext, Target
from stegolinopy.core.module import ScanModule
from stegolinopy.core.netio import BoundedLineReader, sanitize_header_value
from stegolinopy.i18n import tr

logger = logging.getLogger(__name__)

_MAX_HEADERS = 16


class WsProbeModule(ScanModule):
    """Send a WebSocket upgrade request and capture the server's answer."""

    name = "wsprobe"

    async def run(self, target: Target, ctx: ScanContext) -> list[Finding]:
        if target.port is None:
            return []

        use_tls = target.port in (443, 8443)
        raw = b""
        headers: list[str] = []
        try:
            ssl_ctx = ctx.get_ssl_context() if use_tls else None
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(target.host, target.port, ssl=ssl_ctx),
                timeout=ctx.timeout,
            )
            try:
                writer.write(self._upgrade_request(target.host).encode())
                await writer.drain()

                lines = BoundedLineReader(reader, ctx.timeout)
                for _ in range(_MAX_HEADERS):
                    # Bounded read: a hostile server streaming data without
                    # newlines must not be able to exhaust memory, and the
                    # leftover bytes survive a close-after-response race.
                    line = await lines.next_line()
                    if not line:
                        break
                    raw += line
                    text = line.decode("utf-8", errors="replace").strip()
                    if text:
                        headers.append(text)
                    if text == "":
                        break
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    logger.debug("wsprobe writer close failed", exc_info=True)
        except Exception:
            logger.debug("wsprobe module failed on %s", target, exc_info=True)

        if not raw:
            return []

        status_line = headers[0] if headers else ""
        layers = parse_websocket_handshake(raw)
        logger.info("wsprobe: %s -> %s", target, status_line or "(no response)")
        return [
            Finding(
                module=self.name,
                target=target,
                severity="info",
                summary=tr("summary.wsprobe_status", status=status_line or "(no response)"),
                data={
                    "status_line": status_line,
                    "headers": headers,
                    "websocket_upgrade": bool(layers),
                },
                capture=raw,
            )
        ]

    @staticmethod
    def _upgrade_request(host: str) -> str:
        """RFC 6455 §4.1 client handshake request (version 13)."""
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        return (
            "GET / HTTP/1.1\r\n"
            f"Host: {sanitize_header_value(host)}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n"
            "\r\n"
        )

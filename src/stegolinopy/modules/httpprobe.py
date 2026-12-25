"""HTTP/HTTPS HEAD probe (captures raw response bytes).
Last updated: 2026-12-25 15:40

What it is for:
    Fetches the HTTP response headers of a target and reports the server
    identity (status line, Server header, etc.). Uses HEAD so no body is
    transferred; TLS is used automatically for ports 443/8443.

Flow:
    1. Target has no port -> nothing to do, return [].
    2. Connect (optionally TLS for 443/8443) and send a HEAD request.
    3. Read response lines up to the blank line separating headers from body.
    4. Emit one Finding with the status line, parsed headers, and the raw
       response bytes as the capture.
    5. Connection errors or timeouts -> emit nothing.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import asyncio
import logging

from stegolinopy.core.models import Finding, ScanContext, Target
from stegolinopy.core.module import ScanModule
from stegolinopy.core.netio import BoundedLineReader, sanitize_header_value

logger = logging.getLogger(__name__)

_MAX_HEADERS = 16


class HttpProbeModule(ScanModule):
    """Send a HEAD request and capture basic response info."""

    name = "httpprobe"

    async def run(self, target: Target, ctx: ScanContext) -> list[Finding]:
        if target.port is None:
            return []

        use_tls = target.port in (443, 8443)
        try:
            ssl_ctx = ctx.get_ssl_context() if use_tls else None
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(target.host, target.port, ssl=ssl_ctx),
                timeout=ctx.timeout,
            )
            try:
                request = f"HEAD / HTTP/1.1\r\nHost: {sanitize_header_value(target.host)}\r\n\r\n"
                writer.write(request.encode())
                await writer.drain()

                chunks: list[bytes] = []
                headers: list[str] = []
                lines = BoundedLineReader(reader, ctx.timeout)
                for _ in range(_MAX_HEADERS):
                    # Bounded read: a hostile server streaming data without
                    # newlines must not be able to exhaust memory, and the
                    # leftover bytes survive a close-after-response race.
                    line = await lines.next_line()
                    if not line:
                        break
                    chunks.append(line)
                    text = line.decode("utf-8", errors="replace").strip()
                    if text:
                        headers.append(text)
                    if text == "":
                        break

                raw = b"".join(chunks)
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    logger.debug("httpprobe writer close failed", exc_info=True)

            if raw:
                status_line = headers[0] if headers else ""
                logger.info("httpprobe: %s -> %s", target, status_line or "(no response)")
                return [
                    Finding(
                        module=self.name,
                        target=target,
                        severity="info",
                        summary=status_line,
                        data={"status_line": status_line, "headers": headers},
                        capture=raw,
                    )
                ]
        except Exception:
            logger.debug("httpprobe module failed on %s", target, exc_info=True)

        return []

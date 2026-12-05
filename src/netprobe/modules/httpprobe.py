"""HTTP/HTTPS HEAD probe (captures raw response bytes).

HTTP/HTTPS probe: fetches headers and reports server info, capturing the response.
"""

from __future__ import annotations

import asyncio

from netprobe.core.models import Finding, ScanContext, Target
from netprobe.core.module import ScanModule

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
                request = f"HEAD / HTTP/1.1\r\nHost: {target.host}\r\n\r\n"
                writer.write(request.encode())
                await writer.drain()

                chunks: list[bytes] = []
                headers: list[str] = []
                for _ in range(_MAX_HEADERS):
                    line = await asyncio.wait_for(reader.readline(), timeout=ctx.timeout)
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

            if raw:
                status_line = headers[0] if headers else ""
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
            pass

        return []
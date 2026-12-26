"""VNC server probe (TCP/5900).
Last updated: 2026-12-25 18:12

What it is for:
    Tells whether a host runs a VNC (RFB remote framebuffer) server and how
    it protects access: reads the 12-byte version greeting ("RFB 003.008"),
    echoes it back as the client version, then decodes the security-type
    list the server offers (None, VNC Auth, ARD, ...). Never authenticates,
    never requests a framebuffer update.

Flow:
    1. Target has no port -> nothing to do (VNC is TCP/5900, probe ports).
    2. Connect and read exactly 12 bytes: must start with b"RFB " or the
       peer is not an RFB server -> emit nothing.
    3. Send the same 12 bytes back (server's own version = maximum
       compatibility), then read the security-types byte count and list.
    4. Emit one Finding with the protocol version and security types.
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
from stegolinopy.i18n import tr

logger = logging.getLogger(__name__)

#: Widely-used RFB security type numbers (implementation conventions vary;
#: unknown numbers are still reported, just without a name).
_SECURITY_TYPE_NAMES: dict[int, str] = {
    1: "None (no authentication)",
    2: "VNC Authentication",
    5: "RealVNC Authentication (blind)",
    6: "RealVNC Authentication (RA2ne)",
    30: "Apple ARD (Darwin screensharing)",
}


class VncProbeModule(ScanModule):
    """Read the RFB version greeting and security types of a VNC server."""

    name = "vncprobe"

    async def run(self, target: Target, ctx: ScanContext) -> list[Finding]:
        if target.port is None:
            return []

        greeting = b""
        version = ""
        security_types: list[int] = []
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(target.host, target.port),
                timeout=ctx.timeout,
            )
            try:
                greeting = await asyncio.wait_for(reader.readexactly(12), timeout=ctx.timeout)
                if not greeting.startswith(b"RFB "):
                    return []  # not an RFB server
                version = greeting[4:12].decode("ascii", errors="replace").strip()
                # Echo the server's own version back as the client version.
                writer.write(greeting)
                await writer.drain()
                # Security types: one count byte, then that many type bytes.
                # RFB 3.8 uses count 0 to signal a failure reason instead.
                count_byte = await asyncio.wait_for(reader.readexactly(1), timeout=ctx.timeout)
                count = count_byte[0]
                if 0 < count <= 64:
                    types = await asyncio.wait_for(reader.readexactly(count), timeout=ctx.timeout)
                    security_types = list(types)
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    logger.debug("vncprobe writer close failed", exc_info=True)
        except Exception:
            logger.debug("vncprobe module failed on %s", target, exc_info=True)

        if not version:
            return []

        type_names = [_SECURITY_TYPE_NAMES.get(t, f"type {t}") for t in security_types]
        logger.info(
            "vncprobe: %s -> RFB %s, %d security type(s)", target, version, len(security_types)
        )
        return [
            Finding(
                module=self.name,
                target=target,
                severity="info",
                summary=tr(
                    "summary.vnc_version", version=version, types=len(security_types)
                ),
                data={
                    "version": version,
                    "security_types": security_types,
                    "security_type_names": type_names,
                },
                capture=greeting or None,
            )
        ]

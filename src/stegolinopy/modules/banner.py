"""Banner grabbing from open ports (captures banner bytes).
Last updated: 2026-12-25 00:53

What it is for:
    Identifies the service listening on a port by reading the first line the
    service sends unprompted (e.g. SSH sends "SSH-2.0-...", SMTP sends a
    greeting). Useful for service fingerprinting without sending any request.

Flow:
    1. Target has no port -> nothing to do, return [].
    2. Connect to the target and wait (with timeout) for the service to send
       a banner line.
    3. If a banner line arrives, emit one Finding carrying the raw banner
       bytes as the capture (analyzable in the GUI).
    4. Close the connection; no banner or an error -> emit nothing.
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
from stegolinopy.core.netio import read_line_bounded
from stegolinopy.i18n import tr

logger = logging.getLogger(__name__)


class BannerGrabModule(ScanModule):
    """Read a banner from an open port, if the service sends one."""

    name = "banner"

    async def run(self, target: Target, ctx: ScanContext) -> list[Finding]:
        if target.port is None:
            return []

        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(target.host, target.port), timeout=ctx.timeout
            )
            try:
                # Bounded read: readline() would buffer without limit if the
                # peer never sends a newline (see core/netio.py).
                banner = await read_line_bounded(reader, ctx.timeout)
                if banner:
                    text = banner.decode("utf-8", errors="replace").strip()
                    logger.info("banner: %s -> %r", target, text[:80])
                    return [
                        Finding(
                            module=self.name,
                            target=target,
                            severity="info",
                            summary=tr("summary.banner", text=text),
                            data={"banner": text},
                            capture=banner,
                        )
                    ]
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    logger.debug("banner writer close failed", exc_info=True)
        except Exception:
            logger.debug("banner module failed on %s", target, exc_info=True)

        return []

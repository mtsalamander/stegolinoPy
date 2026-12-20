"""TCP connect port scanner.
Last updated: 2026-12-20 09:45

What it is for:
    Determines whether TCP ports on a target are open (accepting connections).
    The cheapest, most reliable liveness probe: it uses a plain TCP connect,
    so it works without privileges and against any service. Supports a single
    port, an explicit list/range, or a full 1-65535 sweep (bounded by a
    concurrency limit so a full scan does not exhaust file descriptors).

Flow:
    1. Target has no port -> nothing to do, return [].
    2. For each port, open a TCP connection with a connect timeout from the
       shared ScanContext, bounded by ctx.concurrency (default 256).
    3. Connection succeeds -> emit one Finding with state "open", labelled
       with the service catalog name for that port (if known).
       Timeout/refused/unreachable -> emit nothing (port considered closed).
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
from stegolinopy.services import lookup

logger = logging.getLogger(__name__)


class PortScanModule(ScanModule):
    """Check which TCP ports are open on a target."""

    name = "portscan"

    async def run(self, target: Target, ctx: ScanContext) -> list[Finding]:
        if target.port is None:
            return []

        ctx.check()
        # Bound in-flight connections so a 65535-port sweep stays sane.
        concurrency = max(1, getattr(ctx, "concurrency", 256))
        semaphore = asyncio.Semaphore(concurrency)

        async def probe(port: int) -> Finding | None:
            async with semaphore:
                ctx.check()
                try:
                    _reader, writer = await asyncio.wait_for(
                        asyncio.open_connection(target.host, port), timeout=ctx.timeout
                    )
                except (asyncio.TimeoutError, OSError):
                    logger.debug("portscan: %s:%d not open", target.host, port)
                    return None
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    logger.debug("portscan writer close failed", exc_info=True)
                info = lookup(port)
                logger.info("portscan: %s:%d open (%s)", target.host, port, info.name)
                return Finding(
                    module=self.name,
                    target=Target(host=target.host, port=port),
                    severity="info",
                    summary=tr("summary.port_open", port=port, service=info.name),
                    data={"port": port, "state": "open", "service": info.name, "description": info.description},
                )

        results = await asyncio.gather(*(probe(port) for port in _ports(target.port)))
        return [f for f in results if f is not None]


def _ports(port: int) -> list[int]:
    """Expand a target port spec into the list of ports to probe.

    A port of 0 means "scan everything" (1-65535); otherwise the single port.
    """
    if port == 0:
        return list(range(1, 65536))
    return [port]

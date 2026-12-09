"""TCP connect port scanner.

What it is for:
    Determines whether a TCP port on a target is open (accepting connections).
    The cheapest, most reliable liveness probe: it uses a plain TCP connect,
    so it works without privileges and against any service.

Flow:
    1. Target has no port -> nothing to do, return [].
    2. Open a TCP connection to target.host:target.port with a connect timeout
       from the shared ScanContext.
    3. Connection succeeds -> emit one Finding with state "open".
       Timeout/refused/unreachable -> emit nothing (port considered closed).
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Last updated   : 2026-12-09
# Project        : netprobe
# Repository     : https://github.com/mtsalamander/stegolinoPy
# ------------------------------------------------------------------------------

from __future__ import annotations

import asyncio

from netprobe.core.models import Finding, ScanContext, Target
from netprobe.core.module import ScanModule


class PortScanModule(ScanModule):
    """Check if a TCP port is open on a target."""

    name = "portscan"

    async def run(self, target: Target, ctx: ScanContext) -> list[Finding]:
        if target.port is None:
            return []

        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(target.host, target.port), timeout=ctx.timeout
            )
            writer.close()
            return [
                Finding(
                    module=self.name,
                    target=target,
                    severity="info",
                    summary=f"port {target.port} is open",
                    data={"port": target.port, "state": "open"},
                )
            ]
        except (asyncio.TimeoutError, OSError):
            return []
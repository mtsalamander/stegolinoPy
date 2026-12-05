"""TCP connect port scanner.
"""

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
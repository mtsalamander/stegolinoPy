"""Banner grabbing from open ports (captures banner bytes).

Banner grab module: reads first line from an open port and captures it.
"""

from __future__ import annotations

import asyncio

from netprobe.core.models import Finding, ScanContext, Target
from netprobe.core.module import ScanModule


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
                banner = await asyncio.wait_for(reader.readline(), timeout=ctx.timeout)
                if banner:
                    text = banner.decode("utf-8", errors="replace").strip()
                    return [
                        Finding(
                            module=self.name,
                            target=target,
                            severity="info",
                            summary=f"banner: {text}",
                            data={"banner": text},
                            capture=banner,
                        )
                    ]
            finally:
                writer.close()
        except Exception:
            pass

        return []
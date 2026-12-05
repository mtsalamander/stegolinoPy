"""Runs modules over targets with bounded concurrency and error isolation.

Orchestrates modules over targets with bounded concurrency and error isolation.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Iterable

from netprobe.core.models import Finding, ScanContext, ScanReport, Target
from netprobe.core.module import ScanModule

logger = logging.getLogger(__name__)


class ScanRunner:
    """Runs modules against targets.

    Guarantees:
      - one module failing never aborts the scan
      - per-target timeout is enforced via asyncio.wait_for
      - bounded concurrency via semaphore
    """

    def __init__(self, modules: Iterable[ScanModule], concurrency: int = 64) -> None:
        self._modules = list(modules)
        self._concurrency = concurrency

    async def run(self, targets: Iterable[Target], ctx: ScanContext | None = None) -> ScanReport:
        targets = list(targets)
        report = ScanReport(targets=targets)
        ctx = ctx or ScanContext()
        semaphore = asyncio.Semaphore(self._concurrency)

        async def guarded(module: ScanModule, target: Target) -> list[Finding]:
            async with semaphore:
                if ctx.cancelled:
                    return []
                try:
                    return await asyncio.wait_for(
                        module.run(target, ctx), timeout=ctx.timeout
                    )
                except TimeoutError:
                    logger.debug("timeout: %s -> %s", module.name, target)
                except asyncio.CancelledError:
                    ctx.cancel()
                    return []
                except Exception:
                    logger.exception("module %s failed on %s", module.name, target)
                return []

        tasks = [
            asyncio.create_task(guarded(module, target))
            for module in self._modules
            for target in targets
        ]
        results = await asyncio.gather(*tasks, return_exceptions=True)

        for result in results:
            if isinstance(result, list):
                report.findings.extend(result)

        return report
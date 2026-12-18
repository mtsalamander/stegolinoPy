"""Runs modules over targets with bounded concurrency and error isolation.

What it is for:
    Executes every (module, target) pair concurrently while guaranteeing that
    a slow or failing probe can never hang or abort the scan.

Flow:
    1. Create one asyncio task per (module, target) pair, gated by a
       Semaphore for bounded concurrency.
    2. Each guarded() call enforces ctx.timeout via asyncio.wait_for, logs
       failures per module/target, and honors cooperative cancellation.
    3. gather() collects all results; list results are merged into the
       ScanReport, which is returned.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinoPy
# ------------------------------------------------------------------------------

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Callable, Iterable

from stegolinopy.core.models import Finding, ScanContext, ScanReport, Target
from stegolinopy.core.module import ScanModule

logger = logging.getLogger(__name__)

#: Progress callback: (completed_pairs, total_pairs, elapsed_seconds).
ProgressCallback = Callable[[int, int, float], None]


class ScanRunner:
    """Runs modules against targets.

    Guarantees:
      - one module failing never aborts the scan
      - per-target timeout is enforced via asyncio.wait_for
      - bounded concurrency via semaphore
    """

    def __init__(
        self,
        modules: Iterable[ScanModule],
        concurrency: int = 64,
        on_progress: ProgressCallback | None = None,
    ) -> None:
        self._modules = list(modules)
        self._concurrency = concurrency
        self._on_progress = on_progress
        self._completed = 0
        self._total_pairs = 0
        self._start = 0.0
        self._last_progress = 0.0

    async def run(self, targets: Iterable[Target], ctx: ScanContext | None = None) -> ScanReport:
        targets = list(targets)
        report = ScanReport(targets=targets)
        ctx = ctx or ScanContext()
        semaphore = asyncio.Semaphore(self._concurrency)
        total = len(targets) * len(self._modules)
        self._completed = 0
        self._total_pairs = total
        self._start = time.monotonic()
        logger.info(
            "scan starting: %d target(s), %d module(s), concurrency=%d, timeout=%.1fs",
            len(targets), len(self._modules), self._concurrency, ctx.timeout,
        )

        async def guarded(module: ScanModule, target: Target) -> list[Finding]:
            async with semaphore:
                if ctx.cancelled:
                    return []
                # Modules may declare a timeout floor (e.g. the CVE module,
                # whose NVD client throttles between requests); the runner
                # then never cuts it off before that floor.
                module_timeout = max(module.timeout_floor, ctx.timeout)
                try:
                    result = await asyncio.wait_for(
                        module.run(target, ctx), timeout=module_timeout
                    )
                    self._report_progress()
                    return result
                except TimeoutError:
                    logger.debug("timeout: %s -> %s", module.name, target)
                    self._report_progress()
                except asyncio.CancelledError:
                    ctx.cancel()
                    return []
                except Exception:
                    logger.exception("module %s failed on %s", module.name, target)
                    self._report_progress()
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

        logger.info("scan finished: %d finding(s)", len(report.findings))
        self._report_progress(force=True, final=True)
        return report

    def _report_progress(self, force: bool = False, final: bool = False) -> None:
        """Notify the progress callback after each completed probe.

        Throttled to ~4 updates/second unless forced (final call), so a
        65535-port sweep does not flood the callback.
        """
        if self._on_progress is None:
            return
        if not final:
            self._completed += 1
        now = time.monotonic()
        if not force and now - getattr(self, "_last_progress", 0.0) < 0.25:
            return
        self._last_progress = now
        self._on_progress(self._completed, self._total_pairs, now - self._start)

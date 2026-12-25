"""Built-in self-test: scan a local loopback server with the real module stack.
Last updated: 2026-12-25 00:53

What it is for:
    The "self-test" feature (CLI --self-test, GUI menu) points the full
    scanner at a throwaway 127.0.0.1 server so every registered module can
    be exercised end-to-end without touching the network. The CLI and the
    GUI used to carry near-identical copies of this scenario (and had
    drifted apart in the banner they emit); this module is the single
    source of truth for both.

Flow:
    run_selftest() starts an asyncio loopback server that greets with
    SELFTEST_BANNER, runs ScanRunner over it with the given modules and a
    short context timeout, and returns the findings. The server is always
    closed, even when the scan fails.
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
from stegolinopy.engine.runner import ScanRunner
from stegolinopy.engine.targets import parse_targets

logger = logging.getLogger(__name__)

#: Banner the loopback server writes on connect; the banner-grab module
#: reports it verbatim, which is how the self-test proves the whole
#: connect -> read -> finding path works.
SELFTEST_BANNER = b"STEGOLINOPY-SELFTEST 1.0\r\n"


async def run_selftest(
    modules: list[ScanModule], *, timeout: float = 2.0, concurrency: int = 8
) -> list[Finding]:
    """Scan a local loopback server with `modules`; return the findings."""
    targets: list[Target] = []

    async def handle(_reader, writer) -> None:
        writer.write(SELFTEST_BANNER)
        await writer.drain()
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            logger.debug("self-test server connection closed early", exc_info=True)

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        targets = parse_targets(["127.0.0.1"], [str(port)])
        runner = ScanRunner(modules, concurrency=concurrency)
        report = await runner.run(targets, ctx=ScanContext(timeout=timeout))
        return report.findings
    finally:
        server.close()
        await server.wait_closed()

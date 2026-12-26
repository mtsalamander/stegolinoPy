"""FTP server probe (TCP/21).
Last updated: 2026-12-25 18:12

What it is for:
    Tells whether a host runs an FTP (file transfer) server and what it is:
    reads the 220 greeting, asks for the system type (SYST — read-only,
    no login needed), then says QUIT. Never authenticates, never transfers
    files; it only proves the control channel speaks FTP and fingerprints
    the software behind it.

Flow:
    1. Target has no port -> nothing to do (FTP is TCP/21, probe ports).
    2. Connect and read the greeting: one or more "220..." lines terminated
       by a line whose fourth byte is a space (RFC 959 multi-line reply).
    3. Send "SYST" and read the reply; then "QUIT" and read the 221 reply.
    4. Emit one Finding with greeting, system type, and the raw greeting
       bytes as capture. Anything that is not a 220-greeting FTP server
       (closed port, wrong service, timeout) emits nothing.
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
from stegolinopy.core.netio import BoundedLineReader
from stegolinopy.i18n import tr

logger = logging.getLogger(__name__)


def _is_reply_end(line: bytes) -> bool:
    """True when a FTP reply line terminates a (possibly multi-line) reply.

    Same convention as SMTP (RFC 959 §Reply codes): continuation lines carry
    "-" in the fourth position, the final line carries a space.
    """
    return len(line) < 4 or line[3:4] == b" "


async def _read_reply(reader: BoundedLineReader, max_lines: int = 16) -> list[bytes]:
    """Read one complete (possibly multi-line) FTP reply, capped at max_lines."""
    lines: list[bytes] = []
    for _ in range(max_lines):
        line = await reader.next_line()
        if not line:
            break  # EOF
        lines.append(line)
        if _is_reply_end(line):
            break
    return lines


class FtpProbeModule(ScanModule):
    """Read the FTP greeting, system type, and QUIT reply of an FTP server."""

    name = "ftpprobe"

    async def run(self, target: Target, ctx: ScanContext) -> list[Finding]:
        if target.port is None:
            return []

        greeting: list[bytes] = []
        syst: list[bytes] = []
        quit_lines: list[bytes] = []
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(target.host, target.port),
                timeout=ctx.timeout,
            )
            try:
                lines = BoundedLineReader(reader, ctx.timeout)
                greeting = await _read_reply(lines)
                if greeting and greeting[0][:3] == b"220":
                    writer.write(b"SYST\r\n")
                    await writer.drain()
                    syst = await _read_reply(lines)
                    writer.write(b"QUIT\r\n")
                    await writer.drain()
                    quit_lines = await _read_reply(lines)
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    logger.debug("ftpprobe writer close failed", exc_info=True)
        except Exception:
            logger.debug("ftpprobe module failed on %s", target, exc_info=True)

        # Only report real FTP servers: a non-FTP service (or a closed
        # port) must not produce a finding with garbage in the data fields.
        if not greeting or greeting[0][:3] != b"220":
            return []

        greeting_text = b" ".join(g.strip() for g in greeting).decode("utf-8", errors="replace")
        syst_text = b" ".join(s.strip() for s in syst).decode("utf-8", errors="replace")
        logger.info("ftpprobe: %s -> %s", target, syst_text or "(no SYST reply)")
        return [
            Finding(
                module=self.name,
                target=target,
                severity="info",
                summary=tr("summary.ftpprobe", greeting=greeting_text, syst=syst_text or "?"),
                data={
                    "greeting": greeting_text,
                    "system": syst_text,
                    "quit": b" ".join(q.strip() for q in quit_lines).decode(
                        "utf-8", errors="replace"
                    ),
                },
                capture=greeting[0] if greeting else None,
            )
        ]

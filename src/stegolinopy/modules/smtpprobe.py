"""SMTP server probe (TCP/25).
Last updated: 2026-12-25 18:12

What it is for:
    Tells whether a host runs an SMTP (mail delivery) server and which
    extensions it offers: reads the 220 greeting, sends EHLO, and decodes
    the multi-line 250 response (STARTTLS, AUTH, SIZE, ...). Read-only by
    design — no MAIL FROM/RCPT TO is ever sent, so no mail can be queued.

Flow:
    1. Target has no port -> nothing to do (SMTP is TCP/25, probe ports).
    2. Connect and read the greeting: one or more "220..." lines terminated
       by a line whose fourth byte is a space (RFC 5321 multi-line reply).
    3. Send "EHLO stegolinopy" and read the reply the same way; the first
       token of every continuation line is an advertised extension.
    4. Emit one Finding with greeting, extensions, and the raw greeting
       bytes as capture. Anything that is not a 220-greeting SMTP server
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

#: The EHLO identity this probe announces (RFC 5321 requires a FQDN-ish name).
_CLIENT_NAME = "stegolinopy"


def _is_reply_end(line: bytes) -> bool:
    """True when a SMTP reply line terminates a (possibly multi-line) reply.

    RFC 5321 §4.2: continuation lines carry "-" in the fourth position, the
    final line of the reply carries a space. A line that is too short to
    parse is treated as a terminator (defensive: never loop forever).
    """
    return len(line) < 4 or line[3:4] == b" "


async def _read_reply(reader: BoundedLineReader, max_lines: int = 16) -> list[bytes]:
    """Read one complete (possibly multi-line) SMTP reply, capped at max_lines."""
    lines: list[bytes] = []
    for _ in range(max_lines):
        line = await reader.next_line()
        if not line:
            break  # EOF
        lines.append(line)
        if _is_reply_end(line):
            break
    return lines


class SmtpProbeModule(ScanModule):
    """Read the SMTP greeting and EHLO extensions of a mail server."""

    name = "smtpprobe"

    async def run(self, target: Target, ctx: ScanContext) -> list[Finding]:
        if target.port is None:
            return []

        greeting: list[bytes] = []
        extensions: list[str] = []
        ehlo_lines: list[bytes] = []
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(target.host, target.port),
                timeout=ctx.timeout,
            )
            try:
                lines = BoundedLineReader(reader, ctx.timeout)
                greeting = await _read_reply(lines)
                if greeting and greeting[0][:3] == b"220":
                    writer.write(f"EHLO {_CLIENT_NAME}\r\n".encode("ascii"))
                    await writer.drain()
                    ehlo_lines = await _read_reply(lines)
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    logger.debug("smtpprobe writer close failed", exc_info=True)
        except Exception:
            logger.debug("smtpprobe module failed on %s", target, exc_info=True)

        # Only report real SMTP servers: a non-SMTP service (or a closed
        # port) must not produce a finding with garbage in the data fields.
        if not greeting or greeting[0][:3] != b"220":
            return []

        for line in ehlo_lines:
            # Every 250- continuation line starts with its extension keyword.
            body = line[4:].strip()
            if body:
                extensions.append(body.split(b" ", 1)[0].decode("ascii", errors="replace"))

        greeting_text = b" ".join(g.strip() for g in greeting).decode("utf-8", errors="replace")
        logger.info("smtpprobe: %s -> %d extension(s)", target, len(extensions))
        return [
            Finding(
                module=self.name,
                target=target,
                severity="info",
                summary=tr("summary.smtpprobe", greeting=greeting_text, extensions=len(extensions)),
                data={
                    "greeting": greeting_text,
                    "extensions": extensions,
                    "ehlo_response": b" ".join(e.strip() for e in ehlo_lines).decode(
                        "utf-8", errors="replace"
                    ),
                },
                capture=greeting[0] if greeting else None,
            )
        ]

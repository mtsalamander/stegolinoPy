"""Redis server probe (TCP/6379).
Last updated: 2026-12-25 18:47

What it is for:
    Tells whether a host runs a Redis (in-memory data store) server and how
    healthy/configured it is: sends PING (expects +PONG), then INFO server
    and decodes the bulk reply into key:value pairs — redis_version, os,
    mode, uptime, connected clients. Read-only: no keys are ever written.

Flow:
    1. Target has no port -> nothing to do (Redis is TCP/6379, probe ports).
    2. Connect and send "PING"; the reply must be a RESP simple string
       ("+PONG") or error ("-NOAUTH ..." when requirepass is set) — that
       is what identifies the service as Redis.
    3. Send "INFO server"; read the "$<len>" bulk header, then at most
       _MAX_INFO_BYTES of payload, and parse the key:value lines.
    4. Emit one Finding with the parsed INFO fields. A closed port, a
       timeout, or a non-RESP reply emits nothing.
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

#: Upper bound on the INFO bulk payload we buffer from an untrusted peer.
#: Real "INFO server" output is a few KB; the cap bounds hostile servers.
_MAX_INFO_BYTES = 256 * 1024


def _parse_info(payload: bytes) -> dict[str, str]:
    """Decode an INFO bulk payload into its key:value pairs (first colon wins).

    Unknown or binary lines are skipped; Redis uses CRLF line endings and
    "#"-prefixed section headers, which are ignored here.
    """
    fields: dict[str, str] = {}
    for line in payload.split(b"\r\n"):
        line = line.strip()
        if not line or line.startswith(b"#") or b":" not in line:
            continue
        key, _, value = line.partition(b":")
        fields[key.decode("utf-8", errors="replace")] = value.decode(
            "utf-8", errors="replace"
        )
    return fields


class RedisProbeModule(ScanModule):
    """PING + INFO server against a Redis instance."""

    name = "redisprobe"

    async def run(self, target: Target, ctx: ScanContext) -> list[Finding]:
        if target.port is None:
            return []

        pong = b""
        info: dict[str, str] = {}
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(target.host, target.port),
                timeout=ctx.timeout,
            )
            try:
                # Redis sends nothing on connect: the client must speak first.
                writer.write(b"PING\r\n")
                await writer.drain()
                lines = BoundedLineReader(reader, ctx.timeout)
                pong = await lines.next_line()
                # RESP simple string (+) or error (-) both prove a Redis
                # server; anything else is not RESP (or not Redis).
                if pong[:1] not in (b"+", b"-"):
                    return []
                writer.write(b"INFO server\r\n")
                await writer.drain()
                bulk_header = await lines.next_line()
                if bulk_header.startswith(b"$"):
                    try:
                        length = int(bulk_header[1:].strip())
                    except ValueError:
                        length = 0
                    if length > 0:
                        want = min(length, _MAX_INFO_BYTES)
                        try:
                            # read_exactly() (not reader.readexactly()): the
                            # bulk header and payload usually arrive in one
                            # TCP segment, and the payload bytes would be
                            # stranded inside the line reader's buffer.
                            payload = await lines.read_exactly(want + 2)
                        except Exception:
                            payload = b""
                        info = _parse_info(payload[:want])
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    logger.debug("redisprobe writer close failed", exc_info=True)
        except Exception:
            logger.debug("redisprobe module failed on %s", target, exc_info=True)

        if not pong:
            return []

        version = info.get("redis_version", "?")
        mode = info.get("redis_mode", "?")
        logger.info("redisprobe: %s -> redis %s (%s)", target, version, mode)
        return [
            Finding(
                module=self.name,
                target=target,
                severity="info",
                summary=tr("summary.redis_server", version=version, mode=mode),
                data={"ping": pong.decode("utf-8", errors="replace").strip(), "info": info},
                capture=pong,
            )
        ]

"""MQTT broker probe (TCP/1883).
Last updated: 2026-12-25 18:12

What it is for:
    Tells whether a host runs an MQTT broker (IoT messaging) and how it
    treats anonymous clients: sends a clean-session CONNECT (MQTT 3.1.1,
    protocol level 4) with a recognizable client id, then decodes the
    CONNACK return code — accepted, bad credentials, not authorized, etc.
    Publishes nothing, subscribes to nothing.

Flow:
    1. Target has no port -> nothing to do (MQTT is TCP/1883, probe ports).
    2. Connect and send a CONNECT packet (fixed header 0x10, protocol name
       "MQTT", level 4, clean session, keep-alive 60 s).
    3. Read the CONNACK: fixed header byte must be 0x20; the two payload
       bytes are the session-present flag and the return code (RFC 3.1.1
       §3.2.2.3).
    4. Emit one Finding with the return code and its meaning. A closed
       port, timeout, or non-CONNACK first byte emits nothing.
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

logger = logging.getLogger(__name__)

#: The client identifier this probe announces (max 23 chars for MQTT 3.1.1).
_CLIENT_ID = b"stegolinopy"

#: MQTT 3.1.1 CONNACK return codes (RFC spec §3.2.2.3).
_RETURN_CODES: dict[int, str] = {
    0: "connection accepted",
    1: "unacceptable protocol version",
    2: "identifier rejected",
    3: "server unavailable",
    4: "bad user name or password",
    5: "not authorized",
}


def _encode_remaining_length(value: int) -> bytes:
    """MQTT variable-byte integer (spec §3.3: base-128, little-endian groups)."""
    out = bytearray()
    while True:
        byte = value % 128
        value //= 128
        if value > 0:
            byte |= 0x80
        out.append(byte)
        if value == 0:
            return bytes(out)


def build_connect() -> bytes:
    """A MQTT 3.1.1 CONNECT packet: clean session, keep-alive 60 s."""
    client_id = _CLIENT_ID
    payload = (
        b"\x00\x04MQTT"  # protocol name "MQTT"
        b"\x04"  # protocol level 4 (3.1.1)
        b"\x04"  # connect flags: clean session
        b"\x00\x3c"  # keep-alive: 60 seconds
        + len(client_id).to_bytes(2, "big")
        + client_id
    )
    return b"\x10" + _encode_remaining_length(len(payload)) + payload


class MqttProbeModule(ScanModule):
    """CONNECT against an MQTT broker and decode the CONNACK."""

    name = "mqttprobe"

    async def run(self, target: Target, ctx: ScanContext) -> list[Finding]:
        if target.port is None:
            return []

        connack = b""
        return_code: int | None = None
        session_present = False
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(target.host, target.port),
                timeout=ctx.timeout,
            )
            try:
                writer.write(build_connect())
                await writer.drain()
                first = await asyncio.wait_for(reader.readexactly(1), timeout=ctx.timeout)
                if first != b"\x20":
                    return []  # not a CONNACK: not an MQTT broker (or MQTT-over-WS in front)
                connack = first
                # Remaining length, then the 2-byte body (flag + return code).
                length_byte = await asyncio.wait_for(reader.readexactly(1), timeout=ctx.timeout)
                body_len = length_byte[0]
                if body_len >= 2:
                    body = await asyncio.wait_for(reader.readexactly(body_len), timeout=ctx.timeout)
                    connack += body
                    session_present = bool(body[0] & 0x01)
                    return_code = body[1]
                writer.write(b"\xe0\x00")  # DISCONNECT, be polite
                await writer.drain()
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    logger.debug("mqttprobe writer close failed", exc_info=True)
        except Exception:
            logger.debug("mqttprobe module failed on %s", target, exc_info=True)

        if return_code is None:
            return []

        meaning = _RETURN_CODES.get(return_code, f"unknown code {return_code}")
        logger.info("mqttprobe: %s -> return code %d (%s)", target, return_code, meaning)
        return [
            Finding(
                module=self.name,
                target=target,
                severity="info",
                summary=tr("summary.mqtt_connack", code=return_code, meaning=meaning),
                data={
                    "return_code": return_code,
                    "return_code_name": meaning,
                    "session_present": session_present,
                },
                capture=connack or None,
            )
        ]

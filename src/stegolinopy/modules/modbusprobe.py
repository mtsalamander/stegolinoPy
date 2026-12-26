"""Modbus TCP probe (TCP/502).
Last updated: 2026-12-25 18:12

What it is for:
    Tells whether a host runs a Modbus TCP server (ICS/SCADA fieldbus
    gateway): sends a Read Exception Status request (function 0x07 — the
    simplest read-only Modbus request, no addressing needed) inside an
    MBAP frame and decodes the reply: the exception-status byte, or an
    exception code when the device rejects the function. Writes nothing.

Flow:
    1. Target has no port -> nothing to do (Modbus TCP is TCP/502, probe ports).
    2. Connect and send MBAP(tid, proto=0, len=2, unit=0xFF) + function 0x07.
    3. Read the 7-byte MBAP header, validate it (protocol id 0, sane length),
       then read the PDU: function 0x07 -> status byte; 0x87 -> exception code.
    4. Emit one Finding. A closed port, timeout, or a reply that is not a
       Modbus PDU emits nothing.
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

#: Modbus TCP unit identifier for "no specific unit" (scanning convention).
_UNIT_ID = 0xFF

#: Read Exception Status function code (the simplest read-only Modbus request).
_FUNC_READ_EXCEPTION_STATUS = 0x07


def build_read_exception_status(transaction_id: int = 0x0001) -> bytes:
    """MBAP frame wrapping a Read Exception Status request (function 0x07)."""
    pdu = bytes([_FUNC_READ_EXCEPTION_STATUS])
    length = 1 + len(pdu)  # unit id + PDU
    return (
        transaction_id.to_bytes(2, "big")
        + b"\x00\x00"  # protocol identifier: 0 for Modbus
        + length.to_bytes(2, "big")
        + bytes([_UNIT_ID])
        + pdu
    )


class ModbusProbeModule(ScanModule):
    """Read Exception Status against a Modbus TCP server."""

    name = "modbusprobe"

    async def run(self, target: Target, ctx: ScanContext) -> list[Finding]:
        if target.port is None:
            return []

        response = b""
        unit_id: int | None = None
        status: int | None = None
        exception_code: int | None = None
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(target.host, target.port),
                timeout=ctx.timeout,
            )
            try:
                writer.write(build_read_exception_status())
                await writer.drain()
                header = await asyncio.wait_for(reader.readexactly(7), timeout=ctx.timeout)
                # MBAP: transaction(2) protocol(2) length(2) unit(1). Only
                # protocol id 0 and a sane length mark this as Modbus TCP.
                protocol_id = int.from_bytes(header[2:4], "big")
                length = int.from_bytes(header[4:6], "big")
                if protocol_id != 0 or length < 2 or length > 65535:
                    return []
                unit_id = header[6]
                pdu = await asyncio.wait_for(
                    reader.readexactly(length - 1), timeout=ctx.timeout
                )
                response = header + pdu
                if pdu and pdu[0] == _FUNC_READ_EXCEPTION_STATUS and len(pdu) >= 2:
                    status = pdu[1]
                elif pdu and pdu[0] == (_FUNC_READ_EXCEPTION_STATUS | 0x80) and len(pdu) >= 2:
                    exception_code = pdu[1]
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    logger.debug("modbusprobe writer close failed", exc_info=True)
        except Exception:
            logger.debug("modbusprobe module failed on %s", target, exc_info=True)

        if unit_id is None or (status is None and exception_code is None):
            return []

        if status is not None:
            summary = tr("summary.modbus_status", unit=unit_id, status=status)
            logger.info("modbusprobe: %s -> exception status 0x%02x", target, status)
        else:
            summary = tr("summary.modbus_exception", unit=unit_id, code=exception_code)
            logger.info("modbusprobe: %s -> exception code 0x%02x", target, exception_code or 0)

        data: dict[str, object] = {"unit_id": unit_id}
        if status is not None:
            data["exception_status"] = status
        if exception_code is not None:
            data["exception_code"] = exception_code
        return [
            Finding(
                module=self.name,
                target=target,
                severity="info",
                summary=summary,
                data=data,
                capture=response or None,
            )
        ]

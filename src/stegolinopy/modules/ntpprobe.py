"""NTP mode-3 client probe (UDP/123).
Last updated: 2026-12-25 13:19

What it is for:
    Tells whether a host runs an NTP server and how trustworthy its time
    is: sends a mode-3 (client) NTPv4 request and decodes the server's
    response header — stratum, poll interval, precision, reference clock
    and timestamps — with analysis.protocols.parse_ntp.

Flow:
    1. Target has a port -> nothing to do (NTP is UDP/123, probe hosts).
    2. Send a 48-byte client request (LI=0, VN=4, mode=3, transmit=now).
    3. If a >=48-byte reply arrives, parse it into a Layer tree and emit
       one Finding per reply; silence (filtered/closed) emits nothing.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import asyncio
import logging
import time

from stegolinopy.analysis.protocols import parse_ntp
from stegolinopy.core.models import Finding, ScanContext, Target
from stegolinopy.core.module import ScanModule
from stegolinopy.core.netio import PROBE_TIMEOUT_FACTOR, udp_exchange
from stegolinopy.i18n import tr

logger = logging.getLogger(__name__)

#: Seconds between the NTP epoch (1900-01-01) and the Unix epoch (1970-01-01).
_NTP_EPOCH_OFFSET = 2_208_988_800


def _build_client_request() -> bytes:
    """A 48-byte NTPv4 client request: LI=0, VN=4, mode=3, transmit=now."""
    packet = bytearray(48)
    packet[0] = (4 << 3) | 3  # leap indicator 0, version 4, mode 3 (client)
    now = time.time()
    # RFC 5905 fixed-point transmit timestamp: whole seconds since the NTP
    # epoch in the high 32 bits, fraction of a second (2^-32 units) below.
    fraction = int((now - int(now)) * 2**32) & 0xFFFFFFFF
    xmit = ((int(now) + _NTP_EPOCH_OFFSET) << 32) | fraction
    packet[40:48] = xmit.to_bytes(8, "big")
    return bytes(packet)


class NtpProbeModule(ScanModule):
    """Query an NTP server and report its synchronization state."""

    name = "ntpprobe"
    port: int = 123  # UDP NTP port (override for testing / non-standard servers)

    async def run(self, target: Target, ctx: ScanContext) -> list[Finding]:
        if target.port is not None:
            return []  # NTP probes hosts on UDP/123, not arbitrary TCP ports

        # Probe waits stay inside the runner's budget (see PROBE_TIMEOUT_FACTOR).
        timeout = max(ctx.timeout * PROBE_TIMEOUT_FACTOR, 0.05)
        findings: list[Finding] = []
        replies = await asyncio.to_thread(
            udp_exchange, _build_client_request(), (target.host, self.port), timeout
        )
        for reply in replies:
            layers = parse_ntp(reply)
            if not layers:
                logger.debug("ntpprobe: %s replied with a non-NTP packet", target)
                continue
            fields = {field.name: field.value for field in layers[0].fields}
            logger.info("ntpprobe: %s -> stratum %s", target, fields.get("Stratum", "?"))
            findings.append(
                Finding(
                    module=self.name,
                    target=target,
                    severity="info",
                    summary=tr(
                        "summary.ntp_server",
                        stratum=fields.get("Stratum", "?"),
                        mode=fields.get("Mode", "?"),
                        ref=fields.get("Reference Identifier", "?"),
                    ),
                    data={"fields": fields},
                    capture=reply,
                )
            )
        return findings

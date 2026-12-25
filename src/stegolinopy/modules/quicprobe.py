"""QUIC long-header probe (UDP/443).
Last updated: 2026-12-25 12:43

What it is for:
    Tells whether a host speaks QUIC (HTTP/3): sends a syntactically
    plausible long-header Initial packet (version 1, random connection IDs)
    to UDP/443 and decodes any reply with
    analysis.protocols.parse_quic_initial. Real QUIC servers usually drop
    a header-only probe that never completes a handshake, so silence is
    normal and never an error.

Flow:
    1. Target has a port -> nothing to do (QUIC probes hosts on UDP/443).
    2. Send the long-header Initial probe; parse every reply whose first
       byte carries the header-form and fixed bits.
    3. Emit one Finding per parseable reply; silence emits nothing.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import asyncio
import logging
import os

from stegolinopy.analysis.protocols import parse_quic_initial
from stegolinopy.core.models import Finding, ScanContext, Target
from stegolinopy.core.module import ScanModule
from stegolinopy.core.netio import PROBE_TIMEOUT_FACTOR, udp_exchange
from stegolinopy.i18n import tr

logger = logging.getLogger(__name__)

#: RFC 9000 version number for QUIC v1.
_QUIC_V1 = 0x00000001


def _build_probe_packet() -> bytes:
    """Long-header Initial (version 1) with random connection IDs.

    Only the header is well-formed (the payload would need real handshake
    keys); that is deliberate — the probe asks "does something QUIC-shaped
    answer here?" without pretending to be a valid client.
    """
    dcid = os.urandom(8)
    scid = os.urandom(8)
    return (
        bytes([0xC0])  # header form 1, fixed bit set, long type 0 (Initial)
        + _QUIC_V1.to_bytes(4, "big")
        + bytes([len(dcid)]) + dcid
        + bytes([len(scid)]) + scid
    )


class QuicProbeModule(ScanModule):
    """Probe UDP/443 for a QUIC server and decode its long header."""

    name = "quicprobe"
    port: int = 443  # UDP QUIC port (override for testing / non-standard servers)

    async def run(self, target: Target, ctx: ScanContext) -> list[Finding]:
        if target.port is not None:
            return []  # QUIC probes hosts on UDP/443, not arbitrary TCP ports

        # Probe waits stay inside the runner's budget (see PROBE_TIMEOUT_FACTOR).
        timeout = max(ctx.timeout * PROBE_TIMEOUT_FACTOR, 0.05)
        findings: list[Finding] = []
        replies = await asyncio.to_thread(
            udp_exchange, _build_probe_packet(), (target.host, self.port), timeout
        )
        for reply in replies:
            layers = parse_quic_initial(reply)
            if not layers:
                logger.debug("quicprobe: %s replied with a non-QUIC packet", target)
                continue
            fields = {field.name: field.value for field in layers[0].fields}
            logger.info("quicprobe: %s -> %s", target, fields.get("Long Packet Type", "?"))
            findings.append(
                Finding(
                    module=self.name,
                    target=target,
                    severity="info",
                    summary=tr(
                        "summary.quic_response",
                        ptype=fields.get("Long Packet Type", "?"),
                        version=fields.get("Version", "?"),
                    ),
                    data={"fields": fields},
                    capture=reply,
                )
            )
        return findings

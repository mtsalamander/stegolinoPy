"""DNS query probe (UDP/53).
Last updated: 2026-12-25 12:43

What it is for:
    Tells whether a host acts as a DNS resolver and what it answers:
    sends a standard A-record query for a probe name and decodes the
    reply (header flags, question section, resource records) with
    analysis.dns.parse_dns. Useful for spotting open resolvers, DNS
    filtering, and misconfigured servers.

Flow:
    1. Target has a port -> nothing to do (DNS probes hosts on UDP/53).
    2. Send a standard query (recursion desired, QTYPE=A) for query_name.
    3. Parse every reply into a Layer tree and emit one Finding per reply;
       silence (filtered/closed) emits nothing.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import asyncio
import logging
import struct

from stegolinopy.analysis.dns import parse_dns
from stegolinopy.core.models import Finding, ScanContext, Target
from stegolinopy.core.module import ScanModule
from stegolinopy.core.netio import PROBE_TIMEOUT_FACTOR, udp_exchange
from stegolinopy.i18n import tr

logger = logging.getLogger(__name__)


def _build_query(name: str, tx_id: int) -> bytes:
    """A standard DNS query: one A-record question, recursion desired."""
    header = struct.pack("!HHHHHH", tx_id, 0x0100, 1, 0, 0, 0)
    labels = name.strip(".").split(".") if name.strip(".") else []
    qname = b"".join(
        bytes([len(label)]) + label.encode("ascii", errors="replace") for label in labels
    ) + b"\x00"
    return header + qname + struct.pack("!HH", 1, 1)  # QTYPE=A, QCLASS=IN


class DnsProbeModule(ScanModule):
    """Query a host's DNS service and report what answers."""

    name = "dnsprobe"
    port: int = 53  # UDP DNS port (override for testing / non-standard servers)
    query_name: str = "example.com"  # probe name (override for custom probes)

    async def run(self, target: Target, ctx: ScanContext) -> list[Finding]:
        if target.port is not None:
            return []  # DNS probes hosts on UDP/53, not arbitrary TCP ports

        # Probe waits stay inside the runner's budget (see PROBE_TIMEOUT_FACTOR).
        timeout = max(ctx.timeout * PROBE_TIMEOUT_FACTOR, 0.05)
        findings: list[Finding] = []
        replies = await asyncio.to_thread(
            udp_exchange, _build_query(self.query_name, 0x1337), (target.host, self.port), timeout
        )
        for reply in replies:
            root = parse_dns(reply)
            fields = {field.name: field.value for field in root.fields}
            rcode = fields.get("Response Code", "?")
            logger.info("dnsprobe: %s -> %s for %s", target, rcode, self.query_name)
            findings.append(
                Finding(
                    module=self.name,
                    target=target,
                    severity="info",
                    summary=tr("summary.dnsprobe_answer", rcode=rcode, query=self.query_name),
                    data={
                        "query_name": self.query_name,
                        "fields": fields,
                        "record_count": len(root.children),
                    },
                    capture=reply,
                )
            )
        return findings

"""SNMP v2c hardware discovery scan module.
Last updated: 2026-12-20 09:45

What it is for:
    Identifies the network hardware behind an IP (router, switch, AP,
    printer, NAS) by querying the standard MIB-2 system group over SNMP
    v2c. Uses the BER/SNMP client in analysis/snmp.py.

Flow:
    1. Target has a port -> nothing to do (SNMP is UDP/161, probe hosts).
    2. Query sysDescr, sysName, sysObjectID, sysUpTime, sysServices.
    3. If the agent answers, classify the device from sysObjectID/sysDescr
       and emit Findings; if SNMP is closed/unanswered, emit nothing.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import asyncio
import logging

from stegolinopy.analysis.snmp import (
    OID_SYS_DESCR,
    OID_SYS_NAME,
    OID_SYS_OBJECTID,
    OID_SYS_SERVICES,
    OID_SYS_UPTIME,
    SnmpClient,
    SnmpError,
)
from stegolinopy.core.models import Finding, ScanContext, Target
from stegolinopy.core.module import ScanModule
from stegolinopy.i18n import tr

logger = logging.getLogger(__name__)

# Substring -> human device class, checked against sysDescr (lowercased).
_DEVICE_CLASS_HINTS: list[tuple[str, str]] = [
    ("cisco", "Cisco router/switch"),
    ("juniper", "Juniper router/switch"),
    ("mikrotik", "Mikrotik router"),
    ("ubiquiti", "Ubiquiti AP/switch"),
    ("aruba", "Aruba AP/switch"),
    ("ruckus", "Ruckus AP/switch"),
    ("tp-link", "TP-Link router/switch"),
    ("netgear", "NetGear router/switch"),
    ("asus", "ASUS router"),
    ("zyxel", "Zyxel router/switch"),
    ("huawei", "Huawei router/switch"),
    ("hpe", "HPE/Aruba infrastructure"),
    ("procurve", "HPE ProCurve switch"),
    ("printer", "printer"),
    ("nas", "NAS / storage"),
    ("linux", "Linux host"),
    ("windows", "Windows host"),
    ("freebsd", "BSD host"),
    ("embedded", "embedded device"),
]


def classify_device(sys_descr: str, sys_objectid: str = "") -> str:
    """Best-effort human device class from the SNMP system description."""
    text = sys_descr.lower()
    for needle, label in _DEVICE_CLASS_HINTS:
        if needle in text:
            return label
    if sys_objectid:
        return f"unknown device (sysObjectID {sys_objectid})"
    return "unknown device"


class SnmpProbeModule(ScanModule):
    """Query MIB-2 system objects to identify the hardware behind a host."""

    name = "snmp"
    port: int = 161  # UDP SNMP port (override for testing / non-standard agents)

    async def run(self, target: Target, ctx: ScanContext) -> list[Finding]:
        if target.port is not None:
            return []  # SNMP probes hosts on UDP/161, not arbitrary TCP ports

        findings: list[Finding] = []
        client = SnmpClient(target.host, port=self.port, community="public", timeout=ctx.timeout)

        def _probe() -> list[Finding]:
            local: list[Finding] = []
            try:
                values = client.get_many([OID_SYS_DESCR, OID_SYS_NAME, OID_SYS_OBJECTID,
                                          OID_SYS_UPTIME, OID_SYS_SERVICES])
            except (SnmpError, OSError) as exc:
                logger.debug("snmp: query failed on %s: %s", target, exc)
                return local
            if not values:
                logger.debug("snmp: no response from %s", target)
                return local

            sys_descr = ""
            sys_name = ""
            sys_objectid = ""
            sys_uptime = None
            sys_services = None
            for oid, value in values.items():
                if oid == OID_SYS_DESCR and isinstance(value, (bytes, str)):
                    sys_descr = value.decode(errors="replace") if isinstance(value, bytes) else str(value)
                elif oid == OID_SYS_NAME and isinstance(value, (bytes, str)):
                    sys_name = value.decode(errors="replace") if isinstance(value, bytes) else str(value)
                elif oid == OID_SYS_OBJECTID:
                    sys_objectid = str(value)
                elif oid == OID_SYS_UPTIME:
                    sys_uptime = int(value) if isinstance(value, int) else None
                elif oid == OID_SYS_SERVICES:
                    sys_services = int(value) if isinstance(value, int) else None

            device = classify_device(sys_descr, sys_objectid)
            logger.info("snmp: %s -> device=%s name=%s", target, device, sys_name or "?")
            summary_parts = [tr("summary.snmp_device", device=device)]
            if sys_name:
                summary_parts.append(tr("summary.snmp_name", name=sys_name))
            if sys_uptime is not None:
                summary_parts.append(tr("summary.snmp_uptime", uptime=sys_uptime / 100))
            if sys_services is not None:
                summary_parts.append(tr("summary.snmp_services", services=sys_services))

            local.append(
                Finding(
                    module=self.name,
                    target=target,
                    severity="info",
                    summary="; ".join(summary_parts),
                    data={
                        "sys_descr": sys_descr,
                        "sys_name": sys_name,
                        "sys_objectid": sys_objectid,
                        "sys_uptime_ticks": sys_uptime,
                        "sys_services": sys_services,
                        "device_class": device,
                    },
                )
            )
            return local

        try:
            findings = await asyncio.to_thread(_probe)
        except Exception:
            logger.debug("snmp module failed on %s", target, exc_info=True)

        return findings

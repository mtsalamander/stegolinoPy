"""Built-in scan modules and the default registry.
Last updated: 2026-12-24 12:00

What it is for:
    The module home: one file per scan type (portscan, banner, httpprobe,
    tlsprobe, icmp, snmp, arpscan, cve, rdns, osfingerprint, discovery),
    all sharing the ScanModule contract from core.module. Adding a new scan
    type means adding a file here and registering it in default_registry()
    — the engine and GUI pick it up automatically.

Flow:
    default_registry() builds a ModuleRegistry pre-loaded with all built-in
    modules; callers (CLI, GUI, engine) obtain it and run scans through
    ScanRunner, which fans targets out to the modules concurrently.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from stegolinopy.core.module import ModuleRegistry

from .arpscan import ArpScanModule
from .banner import BannerGrabModule
from .cve import CveScanModule
from .discovery import DiscoveryModule
from .httpprobe import HttpProbeModule
from .icmp import IcmpPingModule
from .osfingerprint import OsFingerprintModule
from .portscan import PortScanModule
from .rdns import RdnsModule
from .snmp import SnmpProbeModule
from .tlsprobe import TlsProbeModule


def default_registry() -> ModuleRegistry:
    """Create the registry with all built-in modules."""
    registry = ModuleRegistry()
    registry.register(PortScanModule())
    registry.register(BannerGrabModule())
    registry.register(HttpProbeModule())
    registry.register(IcmpPingModule())
    registry.register(TlsProbeModule())
    registry.register(SnmpProbeModule())
    registry.register(ArpScanModule())
    registry.register(CveScanModule())
    registry.register(RdnsModule())
    registry.register(OsFingerprintModule())
    registry.register(DiscoveryModule())
    return registry

"""Built-in scan modules and the default registry.

What it is for:
    The module home: one file per scan type (portscan, banner, httpprobe,
    tlsprobe, icmp), all sharing the ScanModule contract from core.module.
    Adding a new scan type means adding a file here and registering it in
    default_registry() — the engine and GUI pick it up automatically.

Flow:
    default_registry() builds a ModuleRegistry pre-loaded with all built-in
    modules; callers (CLI, GUI, engine) obtain it and run scans through
    ScanRunner, which fans targets out to the modules concurrently.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Last updated   : 2026-12-09
# Project        : netprobe
# Repository     : https://github.com/mtsalamander/stegolinoPy
# ------------------------------------------------------------------------------

from .portscan import PortScanModule
from .banner import BannerGrabModule
from .httpprobe import HttpProbeModule
from .icmp import IcmpPingModule
from .tlsprobe import TlsProbeModule
from netprobe.core.module import ModuleRegistry


def default_registry() -> ModuleRegistry:
    """Create the registry with all built-in modules."""
    registry = ModuleRegistry()
    registry.register(PortScanModule())
    registry.register(BannerGrabModule())
    registry.register(HttpProbeModule())
    registry.register(IcmpPingModule())
    registry.register(TlsProbeModule())
    return registry
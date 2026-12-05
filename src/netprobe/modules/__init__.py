"""Built-in scan modules and the default registry.
"""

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
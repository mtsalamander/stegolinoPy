"""Built-in scan modules and the default registry.
Last updated: 2026-12-27 23:26

What it is for:
    The module home: one file per scan type (portscan, banner, httpprobe,
    tlsprobe, icmp, snmp, arpscan, cve, rdns, osfingerprint, discovery,
    sshprobe, ntpprobe, quicprobe, wsprobe, dnsprobe, smtpprobe, ftpprobe,
    redisprobe, mqttprobe, modbusprobe, vncprobe, ldapprobe, wol), all sharing
    the ScanModule contract from core.module. Adding a new scan type means
    adding a file here and registering it in default_registry() — the engine
    and GUI pick it up automatically.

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
from .dnsprobe import DnsProbeModule
from .ftpprobe import FtpProbeModule
from .httpprobe import HttpProbeModule
from .icmp import IcmpPingModule
from .ldapprobe import LdapProbeModule
from .modbusprobe import ModbusProbeModule
from .mqttprobe import MqttProbeModule
from .ntpprobe import NtpProbeModule
from .osfingerprint import OsFingerprintModule
from .portscan import PortScanModule
from .quicprobe import QuicProbeModule
from .rdns import RdnsModule
from .redisprobe import RedisProbeModule
from .smtpprobe import SmtpProbeModule
from .snmp import SnmpProbeModule
from .sshprobe import SshProbeModule
from .tlsprobe import TlsProbeModule
from .vncprobe import VncProbeModule
from .wol import WolModule
from .wsprobe import WsProbeModule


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
    registry.register(SshProbeModule())
    registry.register(NtpProbeModule())
    registry.register(QuicProbeModule())
    registry.register(WsProbeModule())
    registry.register(DnsProbeModule())
    registry.register(SmtpProbeModule())
    registry.register(FtpProbeModule())
    registry.register(RedisProbeModule())
    registry.register(MqttProbeModule())
    registry.register(ModbusProbeModule())
    registry.register(VncProbeModule())
    registry.register(LdapProbeModule())
    registry.register(WolModule())
    return registry

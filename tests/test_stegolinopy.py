"""Tests for core, engine, modules, reporters.
Last updated: 2026-12-29 17:41

What it is for:
    The main test suite: models (Target/Finding/ScanReport/ScanContext),
    target parsing, the runner's concurrency/error isolation, every scan
    module against real loopback servers, and the text/JSON reporters.

Flow:
    Network-touching tests use real local servers (conftest.py fixtures);
    the ICMP test skips when raw sockets need privileges. Certificate
    severity policy is tested offline with synthetic CertFacts records.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

import asyncio
import datetime
import socket
import ssl
import struct
import time
from dataclasses import FrozenInstanceError

import pytest

from stegolinopy.analysis.certs import CertFacts
from stegolinopy.core.models import Finding, ScanContext, ScanReport, Target
from stegolinopy.core.module import ModuleRegistry, ScanModule
from stegolinopy.engine.runner import ScanRunner
from stegolinopy.engine.targets import parse_targets
from stegolinopy.modules.banner import BannerGrabModule
from stegolinopy.modules.httpprobe import (
    HttpProbeModule,
    _csp_has_frame_ancestors,
    _header_map,
    _hsts_max_age,
    _security_issues,
)
from stegolinopy.modules.icmp import IcmpPingModule, _checksum, _raw_reply_matches
from stegolinopy.modules.portscan import PortScanModule
from stegolinopy.modules.tlsprobe import TlsProbeModule, _certificate_issues
from stegolinopy.output.reporters import format_json, format_text

from .conftest import LOOPBACK


class TestTarget:
    """Test Target dataclass."""

    def test_target_with_port(self):
        t = Target(host="example.com", port=80)
        assert t.host == "example.com"
        assert t.port == 80
        assert str(t) == "example.com:80"

    def test_target_without_port(self):
        t = Target(host="example.com")
        assert t.host == "example.com"
        assert t.port is None
        assert str(t) == "example.com"

    def test_target_immutable(self):
        t = Target(host="example.com", port=80)
        with pytest.raises(FrozenInstanceError):
            t.host = "other"


class TestFinding:
    """Test Finding dataclass."""

    def test_finding_basic(self):
        target = Target(host="example.com", port=80)
        f = Finding(module="test", target=target, severity="info", summary="test finding")
        assert f.module == "test"
        assert f.target.host == "example.com"
        assert f.severity == "info"
        assert f.summary == "test finding"
        assert f.data == {}

    def test_finding_with_data(self):
        target = Target(host="example.com")
        f = Finding(
            module="test",
            target=target,
            severity="high",
            summary="test",
            data={"key": "value", "num": 42},
        )
        assert f.data["key"] == "value"
        assert f.data["num"] == 42

    def test_finding_immutable(self):
        target = Target(host="example.com")
        f = Finding(module="test", target=target, severity="info", summary="test")
        with pytest.raises(FrozenInstanceError):
            f.module = "other"


class TestScanContext:
    """Test ScanContext."""

    def test_default_values(self):
        ctx = ScanContext()
        assert ctx.timeout == 2.0
        assert not ctx.cancelled

    def test_custom_timeout(self):
        ctx = ScanContext(timeout=10.0)
        assert ctx.timeout == 10.0

    def test_cancellation(self):
        ctx = ScanContext()
        assert not ctx.cancelled
        ctx.cancel()
        assert ctx.cancelled

    def test_check_raises_when_cancelled(self):
        ctx = ScanContext()
        ctx.check()  # Should not raise
        ctx.cancel()
        with pytest.raises(asyncio.CancelledError):
            ctx.check()


class TestScanReport:
    """Test ScanReport."""

    def test_empty_report(self):
        report = ScanReport()
        assert report.targets == []
        assert report.findings == []
        assert report.count("anything") == 0

    def test_add_finding(self):
        report = ScanReport()
        target = Target(host="example.com", port=80)
        f = Finding(module="test", target=target, severity="info", summary="test")
        report.add(f)
        assert len(report.findings) == 1
        assert report.count("test") == 1

    def test_count_by_module(self):
        report = ScanReport()
        target = Target(host="example.com")
        report.add(Finding(module="a", target=target, severity="info", summary="1"))
        report.add(Finding(module="a", target=target, severity="info", summary="2"))
        report.add(Finding(module="b", target=target, severity="info", summary="3"))
        assert report.count("a") == 2
        assert report.count("b") == 1
        assert report.count("c") == 0

    def test_to_json(self):
        report = ScanReport()
        target = Target(host="example.com", port=443)
        report.add(
            Finding(
                module="test",
                target=target,
                severity="info",
                summary="test",
                data={"extra": 1},
            )
        )
        json_str = report.to_json()
        assert '"host": "example.com"' in json_str
        assert '"port": 443' in json_str
        assert '"module": "test"' in json_str

    def test_to_json_with_capture(self):
        """Export must not crash when findings carry raw capture bytes."""
        report = ScanReport()
        target = Target(host="example.com", port=443)
        report.add(
            Finding(
                module="test",
                target=target,
                severity="info",
                summary="test",
                data={},
                capture=b"\x16\x03\x03\x00\x01\x00",
            )
        )
        json_str = report.to_json()
        assert "160303000100" in json_str

    def test_to_json_with_frames(self):
        """Export must serialize per-segment frame records."""
        report = ScanReport()
        target = Target(host="example.com", port=443)
        report.add(
            Finding(
                module="test",
                target=target,
                severity="info",
                summary="test",
                frames=[("c2s", 512), ("s2c", 1024)],
            )
        )
        json_str = report.to_json()
        assert '"direction": "c2s"' in json_str
        assert '"size": 512' in json_str
        assert '"direction": "s2c"' in json_str


class TestModuleRegistry:
    """Test ModuleRegistry."""

    def test_register_and_get(self):
        registry = ModuleRegistry()

        class Dummy(ScanModule):
            name = "dummy"

            async def run(self, target: Target, ctx: ScanContext) -> list[Finding]:
                return []

        registry.register(Dummy())
        assert "dummy" in registry.names()
        assert isinstance(registry.get("dummy"), Dummy)

    def test_duplicate_raises(self):
        registry = ModuleRegistry()

        class A(ScanModule):
            name = "dup"

            async def run(self, target: Target, ctx: ScanContext) -> list[Finding]:
                return []

        class B(ScanModule):
            name = "dup"

            async def run(self, target: Target, ctx: ScanContext) -> list[Finding]:
                return []

        registry.register(A())
        with pytest.raises(ValueError, match="duplicate module name"):
            registry.register(B())

    def test_empty_name_raises(self):
        registry = ModuleRegistry()

        class Empty(ScanModule):
            name = ""

            async def run(self, target: Target, ctx: ScanContext) -> list[Finding]:
                return []

        with pytest.raises(ValueError, match="module.name must be set"):
            registry.register(Empty())

    def test_get_unknown_raises(self):
        registry = ModuleRegistry()
        with pytest.raises(KeyError, match="unknown module"):
            registry.get("nonexistent")

    def test_names_sorted(self):
        registry = ModuleRegistry()

        class B(ScanModule):
            name = "b"

            async def run(self, target: Target, ctx: ScanContext) -> list[Finding]:
                return []

        class A(ScanModule):
            name = "a"

            async def run(self, target: Target, ctx: ScanContext) -> list[Finding]:
                return []

        registry.register(B())
        registry.register(A())
        assert registry.names() == ["a", "b"]

    def test_all_returns_in_order(self):
        registry = ModuleRegistry()

        class A(ScanModule):
            name = "a"

            async def run(self, target: Target, ctx: ScanContext) -> list[Finding]:
                return []

        class B(ScanModule):
            name = "b"

            async def run(self, target: Target, ctx: ScanContext) -> list[Finding]:
                return []

        registry.register(B())
        registry.register(A())
        modules = registry.all()
        assert len(modules) == 2
        assert [m.name for m in modules] == ["a", "b"]


class TestTargetParsing:
    """Test range-spec parsing: one spec per scan (start-end, CIDR, or IP)."""

    def test_single_ip_no_ports(self):
        targets = parse_targets("192.168.1.7", None)
        assert len(targets) == 1
        assert targets[0].host == "192.168.1.7"
        assert targets[0].port is None

    def test_single_ip_with_ports(self):
        targets = parse_targets("192.168.1.7", ["80", "443"])
        assert len(targets) == 2
        ports = {t.port for t in targets}
        assert ports == {80, 443}

    def test_start_end_range(self):
        targets = parse_targets("192.168.1.1-192.168.1.3", ["80"])
        assert len(targets) == 3
        hosts = {t.host for t in targets}
        assert hosts == {"192.168.1.1", "192.168.1.2", "192.168.1.3"}

    def test_reversed_range_self_corrects(self):
        targets = parse_targets("192.168.1.3-192.168.1.1", ["80"])
        hosts = {t.host for t in targets}
        assert hosts == {"192.168.1.1", "192.168.1.2", "192.168.1.3"}

    def test_hostname_rejected(self):
        with pytest.raises(ValueError, match="Invalid range"):
            parse_targets("example.com")

    def test_empty_spec_rejected(self):
        with pytest.raises(ValueError, match="Invalid range"):
            parse_targets("")

    def test_port_range(self):
        targets = parse_targets("127.0.0.1", ["8000-8002"])
        assert len(targets) == 3
        ports = [t.port for t in targets]
        assert ports == [8000, 8001, 8002]

    def test_port_range_with_comma(self):
        targets = parse_targets("127.0.0.1", ["80,443"])
        assert len(targets) == 2
        ports = {t.port for t in targets}
        assert ports == {80, 443}

    def test_mixed_ports(self):
        targets = parse_targets("127.0.0.1", ["80", "8000-8002"])
        assert len(targets) == 4
        ports = {t.port for t in targets}
        assert ports == {80, 8000, 8001, 8002}

    def test_cidr_small_network(self):
        # A CIDR expands to its FULL address space (network + broadcast included).
        targets = parse_targets("192.168.1.0/30", ["80"])
        assert len(targets) == 4
        hosts = {t.host for t in targets}
        assert hosts == {"192.168.1.0", "192.168.1.1", "192.168.1.2", "192.168.1.3"}

    def test_cidr_single_host(self):
        targets = parse_targets("192.168.1.1/32", ["80"])
        assert len(targets) == 1
        assert targets[0].host == "192.168.1.1"

    def test_cidr_slash31_expands_both_ends(self):
        targets = parse_targets("10.0.0.0/31", ["80"])
        assert len(targets) == 2
        assert {t.host for t in targets} == {"10.0.0.0", "10.0.0.1"}

    def test_empty_ports(self):
        targets = parse_targets("192.168.1.7", [])
        assert len(targets) == 1
        assert targets[0].port is None

    def test_invalid_port_range(self):
        with pytest.raises(ValueError, match="invalid port range"):
            parse_targets("127.0.0.1", ["80-40"])

    def test_invalid_port_number(self):
        with pytest.raises(ValueError, match="invalid port"):
            parse_targets("127.0.0.1", ["99999"])

    def test_oversized_range_rejected(self):
        # The address cap applies to both spec shapes (CIDR and start-end).
        with pytest.raises(ValueError, match="too large"):
            parse_targets("10.0.0.0/8", None)
        with pytest.raises(ValueError, match="too large"):
            parse_targets("10.0.0.1-10.255.255.254", None)

    def test_range_at_the_cap_allowed(self):
        targets = parse_targets("10.0.0.0/16", None)  # exactly 65,536 addresses
        assert len(targets) == 65536


class TestIcmpChecksum:
    """Test ICMP checksum calculation."""

    def test_checksum_basic(self):
        data = b"\x08\x00\x00\x00\x00\x00\x00\x00"
        result = _checksum(data)
        assert isinstance(result, int)
        assert 0 <= result <= 0xFFFF

    def test_checksum_odd_length(self):
        data = b"\x01\x02\x03"
        result = _checksum(data)
        assert isinstance(result, int)


class TestIcmpRawReplyMatching:
    """Raw-socket receive validation (modules/icmp._raw_reply_matches).

    A SOCK_RAW/IPPROTO_ICMP socket delivers the FULL IP packet (IPv4 header
    + ICMP), so the ICMP type sits at data[ihl], not data[0]. These tests
    build synthetic raw packets and verify the ident / source-address /
    type checks that keep unrelated host traffic from counting as our reply.
    """

    @staticmethod
    def _raw_echo_reply(ident: int, src_ip: str = "127.0.0.1", icmp_type: int = 0,
                        ihl_words: int = 5) -> bytes:
        ip_header = bytearray(ihl_words * 4)
        ip_header[0] = 0x40 | ihl_words  # IPv4, IHL in 32-bit words
        ip_header[9] = socket.IPPROTO_ICMP
        ip_header[12:16] = socket.inet_aton(src_ip)
        icmp_header = struct.pack("!BBHHH", icmp_type, 0, 0, ident, 1)
        return bytes(ip_header) + icmp_header + bytes(8)

    def test_matching_reply_accepted(self):
        assert _raw_reply_matches(self._raw_echo_reply(0x1234), 0x1234, "127.0.0.1") is True

    def test_wrong_ident_rejected(self):
        assert _raw_reply_matches(self._raw_echo_reply(0x9999), 0x1234, "127.0.0.1") is False

    def test_wrong_source_address_rejected(self):
        packet = self._raw_echo_reply(0x1234, src_ip="10.0.0.1")
        assert _raw_reply_matches(packet, 0x1234, "127.0.0.1") is False

    def test_source_check_optional_when_unresolvable(self):
        packet = self._raw_echo_reply(0x1234, src_ip="10.0.0.1")
        assert _raw_reply_matches(packet, 0x1234, None) is True

    def test_non_echo_reply_type_rejected(self):
        # type 8 = echo request: must never count as our echo reply.
        packet = self._raw_echo_reply(0x1234, icmp_type=8)
        assert _raw_reply_matches(packet, 0x1234, "127.0.0.1") is False

    def test_short_packet_rejected(self):
        assert _raw_reply_matches(b"\x45" + bytes(10), 0x1234, None) is False

    def test_ihl_beyond_packet_rejected(self):
        # IHL claims 15 words (60-byte header) but the packet is shorter.
        packet = bytearray(self._raw_echo_reply(0x1234))
        packet[0] = 0x4F
        assert _raw_reply_matches(bytes(packet), 0x1234, None) is False

    def test_ip_options_ihl_offset_honored(self):
        # IHL=6 words (24-byte header with options): the ICMP type must be
        # read at offset 24, not at the fixed 20.
        packet = self._raw_echo_reply(0x1234, ihl_words=6)
        assert _raw_reply_matches(packet, 0x1234, "127.0.0.1") is True


class TestScanRunner:
    """Test ScanRunner orchestration."""

    @pytest.mark.asyncio
    async def test_run_no_modules(self):
        runner = ScanRunner([])
        targets = [Target(host="example.com", port=80)]
        report = await runner.run(targets)
        assert len(report.targets) == 1
        assert len(report.findings) == 0

    @pytest.mark.asyncio
    async def test_run_progress_callback(self):
        class Dummy(ScanModule):
            name = "dummy"

            async def run(self, target: Target, ctx: ScanContext) -> list[Finding]:
                return [Finding(module=self.name, target=target, severity="info", summary="test")]

        updates: list[tuple[int, int, float]] = []
        runner = ScanRunner([Dummy()], on_progress=lambda d, t, e: updates.append((d, t, e)))
        targets = [Target(host=f"h{i}.com", port=80) for i in range(5)]
        report = await runner.run(targets)
        assert len(report.findings) == 5
        # Final update reports completion of every (module, target) pair.
        assert updates[-1][0] == 5
        assert updates[-1][1] == 5
        assert updates[-1][2] >= 0.0

    @pytest.mark.asyncio
    async def test_run_single_module(self):
        class Dummy(ScanModule):
            name = "dummy"

            async def run(self, target: Target, ctx: ScanContext) -> list[Finding]:
                return [Finding(module=self.name, target=target, severity="info", summary="test")]

        runner = ScanRunner([Dummy()])
        targets = [Target(host="example.com", port=80)]
        report = await runner.run(targets)
        assert len(report.findings) == 1
        assert report.findings[0].module == "dummy"

    @pytest.mark.asyncio
    async def test_run_multiple_modules(self):
        class A(ScanModule):
            name = "a"

            async def run(self, target: Target, ctx: ScanContext) -> list[Finding]:
                return [Finding(module=self.name, target=target, severity="info", summary="a")]

        class B(ScanModule):
            name = "b"

            async def run(self, target: Target, ctx: ScanContext) -> list[Finding]:
                return [Finding(module=self.name, target=target, severity="info", summary="b")]

        runner = ScanRunner([A(), B()])
        targets = [Target(host="example.com")]
        report = await runner.run(targets)
        assert len(report.findings) == 2

    @pytest.mark.asyncio
    async def test_run_multiple_targets(self):
        class Dummy(ScanModule):
            name = "dummy"

            async def run(self, target: Target, ctx: ScanContext) -> list[Finding]:
                return [Finding(module=self.name, target=target, severity="info", summary="test")]

        runner = ScanRunner([Dummy()])
        targets = [Target(host=f"h{i}.com", port=80) for i in range(5)]
        report = await runner.run(targets)
        assert len(report.findings) == 5

    @pytest.mark.asyncio
    async def test_exception_isolation(self):
        class Good(ScanModule):
            name = "good"

            async def run(self, target: Target, ctx: ScanContext) -> list[Finding]:
                return [Finding(module=self.name, target=target, severity="info", summary="ok")]

        class Bad(ScanModule):
            name = "bad"

            async def run(self, target: Target, ctx: ScanContext) -> list[Finding]:
                raise RuntimeError("boom")

        runner = ScanRunner([Good(), Bad()])
        targets = [Target(host="example.com")]
        report = await runner.run(targets)
        assert len(report.findings) == 1
        assert report.findings[0].module == "good"

    @pytest.mark.asyncio
    async def test_timeout_handling(self):
        class Slow(ScanModule):
            name = "slow"

            async def run(self, target: Target, ctx: ScanContext) -> list[Finding]:
                await asyncio.sleep(10)
                return []

        runner = ScanRunner([Slow()])
        targets = [Target(host="example.com")]
        report = await runner.run(targets, ctx=ScanContext(timeout=0.1))
        assert len(report.findings) == 0

    @pytest.mark.asyncio
    async def test_timeout_floor_raises_effective_budget(self):
        """A module timeout_floor must override a smaller ctx.timeout.

        The module sleeps past ctx.timeout but within its floor; without
        the floor mechanism (runner.py: max(module.timeout_floor,
        ctx.timeout)) the runner would cut the module off and drop it.
        """
        class Floored(ScanModule):
            name = "floored"
            timeout_floor = 0.3

            async def run(self, target: Target, ctx: ScanContext) -> list[Finding]:
                await asyncio.sleep(0.15)
                return [Finding(module=self.name, target=target, severity="info", summary="made it")]

        runner = ScanRunner([Floored()])
        targets = [Target(host="example.com")]
        report = await runner.run(targets, ctx=ScanContext(timeout=0.01))
        assert len(report.findings) == 1
        assert report.findings[0].module == "floored"

    @pytest.mark.asyncio
    async def test_timeout_floor_zero_uses_ctx_timeout(self):
        """timeout_floor=0 (the default) means 'use ctx.timeout', not 'no limit'."""
        class NoFloor(ScanModule):
            name = "nofloor"
            timeout_floor = 0.0

            async def run(self, target: Target, ctx: ScanContext) -> list[Finding]:
                await asyncio.sleep(10)
                return []

        runner = ScanRunner([NoFloor()])
        targets = [Target(host="example.com")]
        report = await runner.run(targets, ctx=ScanContext(timeout=0.1))
        assert len(report.findings) == 0

    @pytest.mark.asyncio
    async def test_concurrency_limit(self):
        """The semaphore must cap concurrent module runs -- and really run them."""
        in_flight = 0
        max_in_flight = 0

        class Counter(ScanModule):
            name = "counter"

            async def run(self, target: Target, ctx: ScanContext) -> list[Finding]:
                nonlocal in_flight, max_in_flight
                in_flight += 1
                max_in_flight = max(max_in_flight, in_flight)
                await asyncio.sleep(0.01)
                in_flight -= 1
                return [Finding(module=self.name, target=target, severity="info", summary="c")]

        runner = ScanRunner([Counter()], concurrency=2)
        targets = [Target(host=f"h{i}", port=80) for i in range(10)]
        report = await runner.run(targets)
        assert len(report.findings) == 10
        # == 2, not just <= 2: a serialised runner would also pass the upper
        # bound, so the equality is what proves parallelism actually happened.
        assert max_in_flight == 2


class TestScanCancellation:
    """Cancellation must actually stop a running scan promptly."""

    @pytest.mark.asyncio
    async def test_cancel_stops_run_promptly(self):
        """Cancel mid-scan: runner must stop quickly, not wait for all probes."""

        class LongScan(ScanModule):
            name = "longscan"
            timeout_floor = 0.0

            async def run(self, target: Target, ctx: ScanContext) -> list[Finding]:
                for _ in range(1000):
                    await asyncio.sleep(0.01)
                    ctx.check()
                return []

        ctx = ScanContext(timeout=5.0)
        runner = ScanRunner([LongScan()])
        targets = [Target(host="example.com", port=80)]

        async def cancel_soon() -> None:
            await asyncio.sleep(0.2)
            ctx.cancel()

        cancel_task = asyncio.create_task(cancel_soon())
        start = time.monotonic()
        report = await runner.run(targets, ctx=ctx)
        await cancel_task
        elapsed = time.monotonic() - start
        assert len(report.findings) == 0
        # Without the cancel watcher the scan would run to timeout=5.0s.
        assert elapsed < 2.0, f"scan stopped too late: {elapsed:.2f}s"

    @pytest.mark.asyncio
    async def test_pre_cancelled_ctx_runs_nothing(self):
        class Never(ScanModule):
            name = "never"

            async def run(self, target: Target, ctx: ScanContext) -> list[Finding]:
                await asyncio.sleep(5)
                return []

        ctx = ScanContext(timeout=5.0)
        ctx.cancel()
        runner = ScanRunner([Never()])
        report = await runner.run([Target(host="example.com", port=80)], ctx=ctx)
        assert len(report.findings) == 0


class TestCertPolicy:
    """The tlsprobe severity policy: synthetic CertFacts in, issue codes out.

    Offline matrix — no sockets, no crypto: time is pinned via the `now`
    argument so expiry behaviour is deterministic.
    """

    NOW = datetime.datetime(2026, 12, 25, 12, 0, 0, tzinfo=datetime.timezone.utc)

    @staticmethod
    def _facts(**overrides: object) -> CertFacts:
        """A healthy v3 cert (valid 90 days, RSA 2048, sha256, SAN match)."""
        base: dict[str, object] = {
            "version": 3,
            "serial": 1,
            "signature_algorithm": "sha256WithRSAEncryption",
            "issuer": [("commonName", "Issuer CA")],
            "subject": [("commonName", "example.com")],
            "not_before": TestCertPolicy.NOW - datetime.timedelta(days=1),
            "not_after": TestCertPolicy.NOW + datetime.timedelta(days=90),
            "spki_algorithm": "rsaEncryption",
            "key_bits": 2048,
            "san_dns": ["example.com"],
            "san_ips": [],
        }
        base.update(overrides)
        return CertFacts(**base)

    def test_clean_certificate_has_no_issues(self):
        assert _certificate_issues(self._facts(), "example.com", self.NOW) == []

    def test_expired(self):
        facts = self._facts(not_after=self.NOW - datetime.timedelta(days=1))
        assert "expired" in _certificate_issues(facts, "example.com", self.NOW)

    def test_not_yet_valid(self):
        facts = self._facts(not_before=self.NOW + datetime.timedelta(days=1))
        assert "not_yet_valid" in _certificate_issues(facts, "example.com", self.NOW)

    def test_expiring_soon_within_window(self):
        facts = self._facts(not_after=self.NOW + datetime.timedelta(days=30))
        assert "expiring_soon" in _certificate_issues(facts, "example.com", self.NOW)

    def test_expiring_soon_outside_window(self):
        facts = self._facts(not_after=self.NOW + datetime.timedelta(days=31))
        assert "expiring_soon" not in _certificate_issues(facts, "example.com", self.NOW)

    def test_self_signed(self):
        facts = self._facts(issuer=[("commonName", "example.com")])
        assert "self_signed" in _certificate_issues(facts, "example.com", self.NOW)

    def test_weak_signature_algorithms(self):
        for alg in ("sha1WithRSAEncryption", "md5WithRSAEncryption"):
            facts = self._facts(signature_algorithm=alg)
            assert "weak_signature" in _certificate_issues(facts, "example.com", self.NOW)

    def test_weak_rsa_key_only_below_threshold(self):
        assert "weak_key" in _certificate_issues(self._facts(key_bits=1024), "example.com", self.NOW)
        assert "weak_key" not in _certificate_issues(self._facts(key_bits=2048), "example.com", self.NOW)

    def test_ec_keys_are_not_judged_by_bit_count(self):
        # A P-256 compressed point is 33 bytes, yet offers ~128-bit security:
        # EC keys must never be flagged weak by raw bit count alone.
        facts = self._facts(spki_algorithm="id-ecPublicKey", key_bits=264)
        assert "weak_key" not in _certificate_issues(facts, "example.com", self.NOW)

    def test_dns_hostname_matching(self):
        assert "hostname_mismatch" not in _certificate_issues(self._facts(), "example.com", self.NOW)
        assert "hostname_mismatch" in _certificate_issues(self._facts(san_dns=["other.com"]), "example.com", self.NOW)
        # Case-insensitive.
        assert "hostname_mismatch" not in _certificate_issues(self._facts(), "EXAMPLE.com", self.NOW)

    def test_wildcard_san_covers_exactly_one_label(self):
        facts = self._facts(san_dns=["*.example.com"])
        assert "hostname_mismatch" not in _certificate_issues(facts, "www.example.com", self.NOW)
        assert "hostname_mismatch" in _certificate_issues(facts, "a.www.example.com", self.NOW)

    def test_cn_fallback_only_without_san(self):
        # No SAN at all -> the subject CN is the legacy fallback.
        facts = self._facts(san_dns=[])
        assert "hostname_mismatch" not in _certificate_issues(facts, "example.com", self.NOW)
        # SAN present but not matching -> CN is ignored (RFC 6125).
        facts = self._facts(san_dns=["other.com"])
        assert "hostname_mismatch" in _certificate_issues(facts, "example.com", self.NOW)

    def test_ip_hostname_matching(self):
        # An IP target only matches SAN iPAddress entries, never CN/SAN DNS.
        assert "hostname_mismatch" in _certificate_issues(self._facts(), "127.0.0.1", self.NOW)
        facts = self._facts(san_ips=["127.0.0.1"])
        assert "hostname_mismatch" not in _certificate_issues(facts, "127.0.0.1", self.NOW)
        # IPv6 forms compare by value, not by text.
        facts = self._facts(san_ips=["0:0:0:0:0:0:0:1"])
        assert "hostname_mismatch" not in _certificate_issues(facts, "::1", self.NOW)

    def test_issue_order_follows_severity(self):
        facts = self._facts(
            not_after=self.NOW - datetime.timedelta(days=1),
            issuer=[("commonName", "example.com")],
            signature_algorithm="sha1WithRSAEncryption",
            key_bits=512,
        )
        issues = _certificate_issues(facts, "unknown.example", self.NOW)
        assert issues == ["expired", "hostname_mismatch", "self_signed", "weak_signature", "weak_key"]


class TestHttpHeaderPolicy:
    """The httpprobe security-header policy: header maps in, issue codes out.

    Offline matrix — no sockets. Covers the HSTS-over-TLS-only rule, weak
    max-age, CSP frame-ancestors suppressing the XFO finding, and the
    case-insensitive header lookup.
    """

    @staticmethod
    def _map(**headers: str) -> dict[str, str]:
        return _header_map([f"{name}: {value}" for name, value in headers.items()])

    def test_header_map_lowercases_and_skips_status_line(self):
        m = _header_map(["HTTP/1.1 200 OK", "Content-Type: text/html", "content-type: text/plain"])
        assert m == {"content-type": "text/html"}  # first value wins

    def test_hsts_max_age_parsing(self):
        assert _hsts_max_age("max-age=31536000; includeSubDomains") == 31536000
        assert _hsts_max_age("MAX-AGE=600") == 600
        assert _hsts_max_age("includeSubDomains") is None
        assert _hsts_max_age("max-age=abc") is None
        assert _hsts_max_age("") is None

    def test_plain_http_never_flags_hsts(self):
        # A browser ignores HSTS over plain HTTP (RFC 6797 §8.1): no noise.
        issues = _security_issues(self._map(**{"Server": "x"}), use_tls=False)
        assert "hsts_missing" not in issues
        assert "hsts_weak" not in issues

    def test_tls_without_hsts_flags_hsts_missing(self):
        issues = _security_issues(self._map(), use_tls=True)
        assert "hsts_missing" in issues
        assert "hsts_weak" not in issues

    def test_tls_with_short_max_age_flags_hsts_weak_only(self):
        issues = _security_issues(self._map(**{"Strict-Transport-Security": "max-age=600"}), use_tls=True)
        assert "hsts_weak" in issues
        assert "hsts_missing" not in issues

    def test_tls_with_strong_hsts_flags_no_hsts_issues(self):
        issues = _security_issues(
            self._map(**{"Strict-Transport-Security": "max-age=31536000; includeSubDomains"}),
            use_tls=True,
        )
        assert "hsts_missing" not in issues
        assert "hsts_weak" not in issues

    def test_unparseable_hsts_counts_as_missing(self):
        issues = _security_issues(self._map(**{"Strict-Transport-Security": "max-age=oops"}), use_tls=True)
        assert "hsts_missing" in issues

    def test_missing_hardening_headers(self):
        issues = _security_issues(self._map(), use_tls=False)
        assert issues == ["csp_missing", "xcto_missing", "xfo_missing", "referrer_missing"]

    def test_xcto_requires_nosniff_value(self):
        issues = _security_issues(self._map(**{"X-Content-Type-Options": "something-else"}), use_tls=False)
        assert "xcto_missing" in issues
        issues = _security_issues(self._map(**{"X-Content-Type-Options": "nosniff"}), use_tls=False)
        assert "xcto_missing" not in issues

    def test_csp_frame_ancestors_suppresses_xfo_finding(self):
        assert _csp_has_frame_ancestors("default-src 'self'; frame-ancestors 'none'")
        assert not _csp_has_frame_ancestors("default-src 'self'; script-src 'none'")
        # Case-insensitive directive name.
        assert _csp_has_frame_ancestors("FRAME-ANCESTORS 'none'")
        issues = _security_issues(
            self._map(**{"Content-Security-Policy": "frame-ancestors 'none'"}), use_tls=False
        )
        assert "xfo_missing" not in issues
        assert "csp_missing" not in issues

    def test_hardening_headers_present_suppress_findings(self):
        issues = _security_issues(
            self._map(
                **{
                    "Content-Security-Policy": "default-src 'self'",
                    "X-Content-Type-Options": "nosniff",
                    "X-Frame-Options": "DENY",
                    "Referrer-Policy": "no-referrer",
                }
            ),
            use_tls=False,
        )
        assert issues == []

    def test_issue_order_follows_severity(self):
        issues = _security_issues(self._map(**{"Strict-Transport-Security": "max-age=600"}), use_tls=True)
        assert issues == ["csp_missing", "hsts_weak", "xcto_missing", "xfo_missing", "referrer_missing"]


async def _run_tls(
    module: TlsProbeModule,
    target: Target,
    timeout: float,
    ssl_context: ssl.SSLContext | None = None,
) -> list[Finding]:
    """Run a TLS probe that must yield findings, retrying once under load.

    The tight per-test timeouts keep the suite fast, but a busy CI runner can
    starve the handshake past the deadline; the module then returns no
    findings at all (it swallows every exception by contract). One retry with
    a generous budget keeps the TLS assertions deterministic (observed on the
    macOS runners: py3.10 in run 51996095011, py3.14 in 52010298776).
    """
    findings = await module.run(target, ScanContext(timeout=timeout, ssl_context=ssl_context))
    if not findings:
        findings = await module.run(target, ScanContext(timeout=10.0, ssl_context=ssl_context))
    return findings


class TestModules:
    """Test built-in modules against real local servers (no mocks)."""

    @pytest.mark.asyncio
    async def test_portscan_no_port(self):
        module = PortScanModule()
        target = Target(host=LOOPBACK)
        ctx = ScanContext()
        findings = await module.run(target, ctx)
        assert findings == []

    @pytest.mark.asyncio
    async def test_portscan_open_port(self, banner_server):
        module = PortScanModule()
        target = Target(host=LOOPBACK, port=banner_server)
        ctx = ScanContext(timeout=1.0)
        findings = await module.run(target, ctx)
        assert len(findings) == 1
        assert findings[0].data["state"] == "open"
        assert findings[0].data["port"] == banner_server

    @pytest.mark.asyncio
    async def test_portscan_closed_port(self, closed_port):
        module = PortScanModule()
        target = Target(host=LOOPBACK, port=closed_port)
        ctx = ScanContext(timeout=1.0)
        findings = await module.run(target, ctx)
        assert findings == []

    @pytest.mark.asyncio
    async def test_portscan_timeout_on_filtered_port(self, closed_port):
        """A short timeout against a closed port still yields no findings."""
        module = PortScanModule()
        target = Target(host=LOOPBACK, port=closed_port)
        ctx = ScanContext(timeout=0.001)
        findings = await module.run(target, ctx)
        assert findings == []

    @pytest.mark.asyncio
    async def test_portscan_service_label(self, banner_server):
        """Open-port findings carry the service-catalog name when known."""
        module = PortScanModule()
        target = Target(host=LOOPBACK, port=banner_server)
        ctx = ScanContext(timeout=1.0)
        findings = await module.run(target, ctx)
        assert len(findings) == 1
        assert findings[0].data["service"] is not None

    @pytest.mark.asyncio
    async def test_portscan_full_range_expansion(self, banner_server):
        """A port of 0 expands to the full 1-65535 range (bounded concurrency)."""
        module = PortScanModule()
        target = Target(host=LOOPBACK, port=0)
        ctx = ScanContext(timeout=0.01, concurrency=512)
        # A full sweep is timing-dependent; just assert it runs and returns a list.
        findings = await asyncio.wait_for(module.run(target, ctx), timeout=30)
        assert isinstance(findings, list)

    @pytest.mark.asyncio
    async def test_banner_no_port(self):
        module = BannerGrabModule()
        target = Target(host=LOOPBACK)
        ctx = ScanContext()
        findings = await module.run(target, ctx)
        assert findings == []

    @pytest.mark.asyncio
    async def test_banner_grab_from_real_server(self, banner_server):
        module = BannerGrabModule()
        target = Target(host=LOOPBACK, port=banner_server)
        ctx = ScanContext(timeout=1.0)
        findings = await module.run(target, ctx)
        assert len(findings) == 1
        assert findings[0].data["banner"] == "TESTBANNER 1.0"

    @pytest.mark.asyncio
    async def test_banner_closed_port(self, closed_port):
        module = BannerGrabModule()
        target = Target(host=LOOPBACK, port=closed_port)
        ctx = ScanContext(timeout=1.0)
        findings = await module.run(target, ctx)
        assert findings == []

    @pytest.mark.asyncio
    async def test_httpprobe_no_port(self):
        module = HttpProbeModule()
        target = Target(host=LOOPBACK)
        ctx = ScanContext()
        findings = await module.run(target, ctx)
        assert findings == []

    @pytest.mark.asyncio
    async def test_httpprobe_real_server(self, http_server):
        module = HttpProbeModule()
        target = Target(host=LOOPBACK, port=http_server)
        ctx = ScanContext(timeout=1.0)
        findings = await module.run(target, ctx)
        # Main info finding + one finding per security-header issue. The test
        # server sends no CSP / X-Content-Type-Options / X-Frame-Options /
        # Referrer-Policy, and HSTS is not rated over plain HTTP.
        assert len(findings) == 5
        main = [f for f in findings if f.severity == "info"]
        assert len(main) == 1
        assert main[0].data["status_line"] == "HTTP/1.1 200 OK"
        assert "Server: stegolinopy-test" in main[0].data["headers"]
        issues = {f.data.get("issue") for f in findings if f.data.get("issue")}
        assert issues == {"csp_missing", "xcto_missing", "xfo_missing", "referrer_missing"}

    @pytest.mark.asyncio
    async def test_httpprobe_closed_port(self, closed_port):
        module = HttpProbeModule()
        target = Target(host=LOOPBACK, port=closed_port)
        ctx = ScanContext(timeout=1.0)
        findings = await module.run(target, ctx)
        assert findings == []

    @pytest.mark.asyncio
    async def test_tlsprobe_no_port(self):
        module = TlsProbeModule()
        target = Target(host=LOOPBACK)
        ctx = ScanContext()
        findings = await module.run(target, ctx)
        assert findings == []

    @pytest.mark.asyncio
    async def test_tlsprobe_real_server(self, tls_server, tls_cert):
        cert, _ = tls_cert
        module = TlsProbeModule()
        target = Target(host=LOOPBACK, port=tls_server)

        trust = ssl.create_default_context(cafile=cert)
        trust.check_hostname = False
        findings = await _run_tls(module, target, 2.0, ssl_context=trust)
        main = [f for f in findings if f.severity == "info"]
        assert len(main) == 1
        assert main[0].data["subject"]["commonName"] == "localhost"
        # Trusted connection: verification succeeded, no verify error.
        assert main[0].data["trusted"] is True
        assert main[0].data["verify_error"] is None

    @pytest.mark.asyncio
    async def test_tlsprobe_capture_is_real_wire_bytes(self, tls_server, tls_cert):
        """The capture should be the genuine TLS handshake, not a stub."""
        cert, _ = tls_cert
        module = TlsProbeModule()
        target = Target(host=LOOPBACK, port=tls_server)

        trust = ssl.create_default_context(cafile=cert)
        trust.check_hostname = False
        findings = await _run_tls(module, target, 2.0, ssl_context=trust)
        main = [f for f in findings if f.severity == "info"]
        assert len(main) == 1
        capture = main[0].capture
        assert capture is not None
        assert len(capture) > 5
        # First byte is a TLS content type; record header should parse.
        assert capture[0] in (0x14, 0x15, 0x16, 0x17)
        assert capture[1] == 0x03
        # Frames should record both directions of the real handshake.
        frames = main[0].frames
        dirs = {d for d, _ in frames}
        assert "c2s" in dirs and "s2c" in dirs

    @pytest.mark.asyncio
    async def test_tlsprobe_default_context_reports_cert_issues(self, tls_server):
        """The default verifying context rejects the self-signed cert; the
        probe must retry unverified and report the certificate issues."""
        module = TlsProbeModule()
        target = Target(host=LOOPBACK, port=tls_server)
        findings = await _run_tls(module, target, 1.0)
        issues = {f.data.get("issue") for f in findings}
        # The fixture cert is self-signed (issuer == subject) with CN=localhost
        # and no SAN; the target is 127.0.0.1 -> both issues must fire.
        assert "self_signed" in issues
        assert "hostname_mismatch" in issues
        # The fixture cert is valid for 1 day -> expiring soon.
        assert "expiring_soon" in issues

        by_issue = {f.data.get("issue"): f for f in findings if f.data.get("issue")}
        assert by_issue["hostname_mismatch"].severity == "high"
        assert by_issue["self_signed"].severity == "medium"
        assert by_issue["expiring_soon"].severity == "low"

        main = [f for f in findings if f.severity == "info"]
        assert len(main) == 1
        assert main[0].data["trusted"] is False
        assert main[0].data["verify_error"]

    @pytest.mark.asyncio
    async def test_tlsprobe_dns_target_matches_cn_fallback(self, tls_server):
        """A DNS target whose name equals the cert CN must not report a
        hostname mismatch (the fixture cert has CN=localhost and no SAN)."""
        module = TlsProbeModule()
        target = Target(host="localhost", port=tls_server)
        findings = await _run_tls(module, target, 2.0)

        issues = {f.data.get("issue") for f in findings}
        assert "hostname_mismatch" not in issues
        assert "self_signed" in issues

    @pytest.mark.asyncio
    async def test_tlsprobe_plain_server_fails(self, banner_server):
        """TLS probe against a non-TLS server yields no findings."""
        module = TlsProbeModule()
        target = Target(host=LOOPBACK, port=banner_server)
        trust = ssl.create_default_context()
        trust.check_hostname = False
        ctx = ScanContext(timeout=1.0, ssl_context=trust)
        findings = await module.run(target, ctx)
        assert findings == []

    @pytest.mark.asyncio
    async def test_icmp_ping_loopback(self):
        """Real ICMP echo to loopback, asserted strictly.

        Raw-socket privileges are probed up front with the very socket call
        the module makes, so a skip can only ever mean "no privileges" --
        never a broken module silently returning nothing.
        """
        try:
            probe = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
            probe.close()
        except OSError:
            pytest.skip("raw ICMP socket requires privileges (run as root)")
        module = IcmpPingModule()
        target = Target(host=LOOPBACK)
        ctx = ScanContext(timeout=2.0)
        findings = await module.run(target, ctx)
        assert len(findings) == 1
        assert findings[0].data["addr"] == LOOPBACK
        assert findings[0].data["rtt_ms"] >= 0

    @pytest.mark.asyncio
    async def test_icmp_with_port_target_returns_nothing(self):
        module = IcmpPingModule()
        target = Target(host=LOOPBACK, port=80)
        ctx = ScanContext(timeout=1.0)
        findings = await module.run(target, ctx)
        assert findings == []


class TestReporters:
    """Test output formatters."""

    def test_format_text(self):
        report = ScanReport()
        target = Target(host="example.com", port=80)
        report.add(Finding(module="test", target=target, severity="info", summary="finding"))
        output = format_text(report)
        assert "Scanned 0 targets, 1 findings" in output
        assert "finding" in output

    def test_format_json(self):
        report = ScanReport()
        target = Target(host="example.com", port=443)
        report.add(
            Finding(
                module="test",
                target=target,
                severity="high",
                summary="test",
                data={"key": "value"},
            )
        )
        output = format_json(report)
        assert '"host": "example.com"' in output
        assert '"severity": "high"' in output


@pytest.mark.asyncio
async def test_dummy_module_execution():
    """Integration test: dummy module through full pipeline."""

    class Dummy(ScanModule):
        name = "dummy"

        async def run(self, target: Target, ctx: ScanContext) -> list[Finding]:
            return [
                Finding(
                    module=self.name,
                    target=target,
                    severity="info",
                    summary=f"Scanned {target}",
                )
            ]

    module = Dummy()
    target = Target(host="example.com", port=80)
    ctx = ScanContext(timeout=1.0)

    findings = await module.run(target, ctx)
    assert len(findings) == 1
    assert findings[0].module == "dummy"
    assert findings[0].target == target


if __name__ == "__main__":
    pytest.main([__file__, "-v"])

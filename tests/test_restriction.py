"""Tests for the scan-target restriction policy (engine/restriction.py).
Last updated: 2026-12-28 22:10

What it is for:
    Verifies that RestrictionPolicy allows/denies the right IP ranges:
    private vs public mode, explicit allow/deny CIDR overrides (deny wins),
    parse_cidr_list(), and end-to-end enforcement via parse_targets().

Flow:
    Tests construct RestrictionPolicy instances directly and assert on
    check() behaviour; parse_targets() is exercised with policy= to verify
    the guard fires for disallowed hosts and CIDR expansion.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

import pytest

from stegolinopy.engine.restriction import (
    PRIVATE_RANGES,
    RestrictionPolicy,
    ScanPolicyError,
    default_policy,
    is_private,
    parse_cidr_list,
)
from stegolinopy.engine.targets import parse_targets


class TestPrivateMode:
    def test_private_ranges_allowed(self):
        policy = RestrictionPolicy(mode="private")
        for host in ("127.0.0.1", "10.1.2.3", "192.168.1.1", "172.16.0.5", "169.254.1.1"):
            policy.check(host)  # must not raise

    def test_public_blocked(self):
        policy = RestrictionPolicy(mode="private")
        with pytest.raises(ScanPolicyError):
            policy.check("8.8.8.8")
        with pytest.raises(ScanPolicyError):
            policy.check("1.1.1.1")

    def test_default_policy_is_private(self):
        policy = default_policy()
        assert policy.mode == "private"
        policy.check("192.168.0.1")
        with pytest.raises(ScanPolicyError):
            policy.check("93.184.216.34")

    def test_ipv6_private_allowed_public_blocked(self):
        policy = RestrictionPolicy(mode="private")
        policy.check("::1")
        policy.check("fe80::1")
        policy.check("fc00::1")
        with pytest.raises(ScanPolicyError):
            policy.check("2001:4860:4860::8888")

    def test_hostname_passes(self):
        policy = RestrictionPolicy(mode="private")
        policy.check("example.com")  # not an IP literal; DNS decides later


class TestPublicMode:
    def test_public_allowed_private_blocked(self):
        policy = RestrictionPolicy(mode="public")
        policy.check("8.8.8.8")
        with pytest.raises(ScanPolicyError):
            policy.check("10.0.0.1")

    def test_invalid_mode_rejected(self):
        with pytest.raises(ValueError):
            RestrictionPolicy(mode="nonsense")


class TestAllowDeny:
    def test_deny_wins_over_allow(self):
        policy = RestrictionPolicy(mode="any", allow=["10.0.0.0/8"], deny=["10.1.0.0/16"])
        policy.check("192.168.1.1")  # allowed by "any"
        with pytest.raises(ScanPolicyError):
            policy.check("10.1.2.3")  # denied explicitly

    def test_allow_overrides_private_mode(self):
        policy = RestrictionPolicy(mode="private", allow=["8.8.8.8/32"])
        policy.check("8.8.8.8")  # explicit allow beats private mode

    def test_deny_overrides_any_mode(self):
        policy = RestrictionPolicy(mode="any", deny=["8.8.8.8/32"])
        with pytest.raises(ScanPolicyError):
            policy.check("8.8.8.8")


class TestHelpers:
    def test_parse_cidr_list(self):
        nets = parse_cidr_list("10.0.0.0/8, 192.168.0.0/16;172.16.0.0/12")
        assert len(nets) == 3
        assert str(nets[0]) == "10.0.0.0/8"

    def test_parse_cidr_list_empty(self):
        assert parse_cidr_list("") == []

    def test_is_private(self):
        import ipaddress

        assert is_private(ipaddress.ip_address("127.0.0.1"))
        assert is_private(ipaddress.ip_address("192.168.1.1"))
        assert not is_private(ipaddress.ip_address("8.8.8.8"))

    def test_private_ranges_tuple(self):
        assert len(PRIVATE_RANGES) >= 10

    def test_describe(self):
        policy = RestrictionPolicy(mode="private", deny=["8.8.8.8/32"])
        text = policy.describe()
        assert "mode=private" in text
        assert "deny" in text


class TestParseTargetsEnforcement:
    def test_public_blocked_in_private_mode(self):
        with pytest.raises(ScanPolicyError):
            parse_targets("8.8.8.8")

    def test_private_allowed(self):
        targets = parse_targets("127.0.0.1", ["80"])
        assert len(targets) == 1

    def test_cidr_expansion_blocked(self):
        # 10.0.0.0/8 is private -> allowed in private mode
        targets = parse_targets("10.0.0.0/30", ["80"], policy=RestrictionPolicy(mode="private"))
        assert len(targets) >= 2
        # 8.8.8.0/24 is public -> blocked in private mode
        with pytest.raises(ScanPolicyError):
            parse_targets("8.8.8.0/30", policy=RestrictionPolicy(mode="private"))

    def test_public_cidr_blocked(self):
        with pytest.raises(ScanPolicyError):
            parse_targets("8.8.8.0/30")

    def test_start_end_range_spanning_public_blocked(self):
        # A start-end range whose CIDR cover reaches public space is blocked too.
        with pytest.raises(ScanPolicyError):
            parse_targets("10.0.0.1-8.8.8.8")

    def test_policy_kwarg_used(self):
        policy = RestrictionPolicy(mode="public")
        with pytest.raises(ScanPolicyError):
            parse_targets("127.0.0.1", policy=policy)
        targets = parse_targets("8.8.8.8", ["53"], policy=policy)
        assert len(targets) == 1

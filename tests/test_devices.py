"""Device-discovery tests: the pure helpers, the live sweep, the job manager.
Last updated: 2026-12-30 15:49

What it is for:
    Coverage for the Tk-free discovery layer extracted out of the GUI. The
    CIDR helpers (membership, expansion, cap semantics), the passive ARP pass
    with an injected reader, the real TCP-connect sweep against the conftest
    loopback servers (open port, every port closed, a blocked public host, a
    cancelled context, the module port tuple resolved at call time), the
    bounded reverse-DNS pass, and the web-side DeviceJob/DeviceManager —
    upsert merging, numeric device ordering, the drop-on-full subscriber
    queue, superseding a running job, retention pruning, and the published
    event order. The two gui_devices tests pin the extraction contract: a
    knob patched on the GUI module is the knob the call actually uses.

Flow:
    No fastapi needed — stegolinopy.devices and stegolinopy.web.devices are
    both stdlib-only, so this module runs in every CI job without an extra
    env var. The sweep and manager tests use the real conftest servers and
    real sockets; the only collaborators replaced are the blocking
    OS-boundary globals (read_arp_cache_with_interface, resolve_ptr) and the
    port tuple, monkeypatched so the tests stay deterministic on a machine
    that happens to have port 22 open. The gui_devices tests skip when
    tkinter is unavailable. No mocks anywhere.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import asyncio
import time

import pytest

from stegolinopy import devices
from stegolinopy.core.models import ScanContext
from stegolinopy.devices import (
    Device,
    _ip_sort_key,
    _ip_version,
    arp_devices,
    expand_networks,
    ip_in_networks,
    resolve_device_hostnames,
    sweep_network,
)
from stegolinopy.engine import RestrictionPolicy
from stegolinopy.web.devices import DeviceJob, DeviceManager, device_dict
from stegolinopy.web.jobs import SUBSCRIBER_QUEUE

#: Discovery always probes private ranges (the web Devices view ships without
#: policy controls), so every sweep here runs under this fixed policy.
PRIVATE_POLICY = RestrictionPolicy(mode="private")


async def _wait_finished(job: DeviceJob, timeout: float = 20.0) -> None:
    """Poll a job to completion through its public is_active flag."""
    deadline = time.monotonic() + timeout
    while job.is_active:
        if time.monotonic() > deadline:
            raise AssertionError(f"job {job.id} stuck in {job.status!r}")
        await asyncio.sleep(0.005)


def _quiet_discovery(monkeypatch: pytest.MonkeyPatch, port: int) -> None:
    """Pin the discovery knobs so no test touches the host's real network.

    The ARP reader shells out to `arp -a` and resolve_ptr consults the system
    resolver, both host-dependent; the default port tuple would probe
    22/80/443/445/3389 on whichever machine runs the tests.
    """
    monkeypatch.setattr(devices, "read_arp_cache_with_interface", lambda: [])
    monkeypatch.setattr(devices, "resolve_ptr", lambda ip, timeout: "")
    monkeypatch.setattr(devices, "_SWEEP_PORTS", (port,))


def test_ip_in_networks_matches_members_of_the_same_family() -> None:
    nets = ["10.0.0.0/24", "192.168.1.0/24"]
    assert ip_in_networks("10.0.0.5", nets)
    assert ip_in_networks("192.168.1.7", nets)
    assert not ip_in_networks("10.0.1.5", nets)
    assert ip_in_networks("10.0.0.1", ["10.0.0.0/31"])


def test_ip_in_networks_rejects_unparseable_ips_and_other_families() -> None:
    assert not ip_in_networks("not-an-ip", ["10.0.0.0/24"])
    assert not ip_in_networks("", ["10.0.0.0/24"])
    assert not ip_in_networks("127.0.0.1", ["::1/128"])
    assert not ip_in_networks("::1", ["127.0.0.0/24"])
    assert not ip_in_networks("10.0.0.5", [])


def test_expand_networks_keeps_both_ends_and_the_single_address() -> None:
    assert expand_networks(["10.0.0.0/30"]) == [
        "10.0.0.0",
        "10.0.0.1",
        "10.0.0.2",
        "10.0.0.3",
    ]
    assert expand_networks(["10.0.0.0/31"]) == ["10.0.0.0", "10.0.0.1"]
    assert expand_networks(["10.0.0.7/32"]) == ["10.0.0.7"]
    assert expand_networks(["2001:db8::/126"]) == [
        "2001:db8::",
        "2001:db8::1",
        "2001:db8::2",
        "2001:db8::3",
    ]


def test_expand_networks_cap_truncates_in_network_order() -> None:
    assert expand_networks(["10.0.0.0/24"], cap=3) == ["10.0.0.0", "10.0.0.1", "10.0.0.2"]
    assert len(expand_networks(["10.0.0.0/16"], cap=64)) == 64


def test_expand_networks_zero_or_negative_cap_yields_nothing() -> None:
    assert expand_networks(["10.0.0.0/24"], cap=0) == []
    assert expand_networks(["10.0.0.0/24"], cap=-1) == []


def test_expand_networks_cap_is_cumulative_across_blocks() -> None:
    hosts = expand_networks(["10.0.0.0/30", "10.1.0.0/30"], cap=5)
    assert hosts == ["10.0.0.0", "10.0.0.1", "10.0.0.2", "10.0.0.3", "10.1.0.0"]
    assert expand_networks(["10.0.0.0/30", "10.1.0.0/30"], cap=4) == [
        "10.0.0.0",
        "10.0.0.1",
        "10.0.0.2",
        "10.0.0.3",
    ]


def test_arp_devices_filters_to_the_networks_and_fills_the_vendor() -> None:
    cache = [
        ("10.0.0.5", "3c:22:fb:00:11:22", "en0"),
        ("10.9.8.7", "00:1a:1b:22:33:44", "en0"),
        ("bogus", "3c:22:fb:00:11:22", "en0"),
    ]
    found = arp_devices(["10.0.0.0/24", "10.9.8.0/24"], reader=lambda: cache)
    assert [d.ip for d in found] == ["10.0.0.5", "10.9.8.7"]
    assert found[0].vendor == "Apple", "the OUI table fills the vendor"
    assert found[1].vendor == "Cisco"
    device = found[0]
    assert device.mac == "3c:22:fb:00:11:22"
    assert device.interface == "en0"
    assert device.ports == set()
    assert device.live is False
    assert device.hostname == ""
    assert device.latency_ms is None


def test_arp_devices_reads_the_module_global_when_no_reader_is_given(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        devices,
        "read_arp_cache_with_interface",
        lambda: [("10.0.0.5", "3c:22:fb:00:11:22", "lo0")],
    )
    found = arp_devices(["10.0.0.0/24"])
    assert [d.ip for d in found] == ["10.0.0.5"]
    assert found[0].interface == "lo0"


def test_ip_helpers_sort_numerically_and_label_the_family() -> None:
    ips = ["10.0.0.10", "10.0.0.2", "2001:db8::1", "::1", "bogus"]
    assert sorted(ips, key=_ip_sort_key) == [
        "bogus",
        "::1",
        "10.0.0.2",
        "10.0.0.10",
        "2001:db8::1",
    ]
    assert _ip_version("10.0.0.2") == "v4"
    assert _ip_version("::1") == "v6"
    assert _ip_version("bogus") == ""


async def test_sweep_network_reports_the_open_port_and_a_latency(
    sync_banner_server: int,
) -> None:
    seen: list[Device] = []
    live, blocked = await sweep_network(
        ["127.0.0.1"],
        timeout=1.0,
        concurrency=4,
        policy=PRIVATE_POLICY,
        on_device=seen.append,
        ctx=ScanContext(timeout=1.0),
        ports=(sync_banner_server,),
    )
    assert (live, blocked) == (1, 0)
    assert [d.ip for d in seen] == ["127.0.0.1"]
    assert seen[0].ports == {sync_banner_server}
    assert seen[0].live is True
    assert seen[0].latency_ms is not None


async def test_sweep_network_reports_nothing_when_every_port_is_closed(
    closed_port: int,
) -> None:
    seen: list[Device] = []
    live, blocked = await sweep_network(
        ["127.0.0.1"],
        timeout=1.0,
        concurrency=4,
        policy=PRIVATE_POLICY,
        on_device=seen.append,
        ctx=ScanContext(timeout=1.0),
        ports=(closed_port,),
    )
    assert (live, blocked) == (0, 0)
    assert seen == []


async def test_sweep_network_blocks_public_hosts_without_dialling_them(
    sync_banner_server: int,
) -> None:
    seen: list[Device] = []
    live, blocked = await sweep_network(
        ["127.0.0.1", "8.8.8.8"],
        timeout=1.0,
        concurrency=4,
        policy=PRIVATE_POLICY,
        on_device=seen.append,
        ctx=ScanContext(timeout=1.0),
        ports=(sync_banner_server,),
    )
    assert (live, blocked) == (1, 1)
    assert [d.ip for d in seen] == ["127.0.0.1"], "a blocked host never reaches a device"


async def test_sweep_network_probes_every_port_in_the_explicit_list(
    closed_port: int, sync_banner_server: int
) -> None:
    seen: list[Device] = []
    live, blocked = await sweep_network(
        ["127.0.0.1"],
        timeout=1.0,
        concurrency=4,
        policy=PRIVATE_POLICY,
        on_device=seen.append,
        ctx=ScanContext(timeout=1.0),
        ports=(closed_port, sync_banner_server),
    )
    assert (live, blocked) == (1, 0)
    assert seen[0].ports == {sync_banner_server}


async def test_sweep_network_resolves_the_module_port_tuple_at_call_time(
    sync_banner_server: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(devices, "_SWEEP_PORTS", (sync_banner_server,))
    seen: list[Device] = []
    await sweep_network(
        ["127.0.0.1"],
        timeout=1.0,
        concurrency=4,
        policy=PRIVATE_POLICY,
        on_device=seen.append,
        ctx=ScanContext(timeout=1.0),
    )
    assert seen[0].ports == {sync_banner_server}, "no ports= means the module tuple"


async def test_sweep_network_probes_nothing_once_the_context_is_cancelled(
    closed_port: int,
) -> None:
    ctx = ScanContext(timeout=1.0)
    ctx.cancel()
    seen: list[Device] = []
    live, blocked = await sweep_network(
        ["127.0.0.1"],
        timeout=1.0,
        concurrency=4,
        policy=PRIVATE_POLICY,
        on_device=seen.append,
        ctx=ctx,
        ports=(closed_port,),
    )
    assert (live, blocked) == (0, 0)
    assert seen == []


async def test_resolve_device_hostnames_keeps_only_the_names_it_got() -> None:
    names = await resolve_device_hostnames(
        ["10.0.0.1", "10.0.0.2"],
        timeout=1.0,
        ctx=ScanContext(timeout=1.0),
        resolver=lambda ip, timeout: "box.local" if ip == "10.0.0.1" else "",
    )
    assert names == {"10.0.0.1": "box.local"}


async def test_resolve_device_hostnames_truncates_to_max_hosts_in_ip_order() -> None:
    looked_up: list[str] = []

    def resolver(ip: str, timeout: float) -> str:
        looked_up.append(ip)
        return ""

    await resolve_device_hostnames(
        ["10.0.0.9", "10.0.0.10", "10.0.0.2", "10.0.0.1"],
        timeout=1.0,
        ctx=ScanContext(timeout=1.0),
        max_hosts=3,
        resolver=resolver,
    )
    assert len(looked_up) == 3
    # The lookup order itself is not asserted: asyncio.to_thread workers may
    # be scheduled in any order, only the truncated set is deterministic.
    assert sorted(looked_up) == ["10.0.0.1", "10.0.0.2", "10.0.0.9"]


async def test_resolve_device_hostnames_probes_nothing_once_cancelled() -> None:
    looked_up: list[str] = []

    def resolver(ip: str, timeout: float) -> str:
        looked_up.append(ip)
        return "box.local"

    ctx = ScanContext(timeout=1.0)
    ctx.cancel()
    names = await resolve_device_hostnames(
        ["10.0.0.1"], timeout=1.0, ctx=ctx, resolver=resolver
    )
    assert names == {}
    assert looked_up == []


async def test_resolve_device_hostnames_defaults_to_the_rdns_resolver(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(devices, "resolve_ptr", lambda ip, timeout: "router.local")
    names = await resolve_device_hostnames(
        ["127.0.0.1"], timeout=1.0, ctx=ScanContext(timeout=1.0)
    )
    assert names == {"127.0.0.1": "router.local"}


def test_device_dict_lists_the_ports_sorted() -> None:
    device = Device(
        ip="10.0.0.5",
        mac="3c:22:fb:00:11:22",
        vendor="Apple",
        ports={443, 22},
        live=True,
        hostname="box.local",
        latency_ms=1.5,
        interface="en0",
    )
    assert device_dict(device) == {
        "ip": "10.0.0.5",
        "mac": "3c:22:fb:00:11:22",
        "vendor": "Apple",
        "ports": [22, 443],
        "live": True,
        "hostname": "box.local",
        "latency_ms": 1.5,
        "interface": "en0",
    }


def test_device_job_upsert_merges_passive_and_live_facts() -> None:
    job = DeviceJob(["10.0.0.0/24"], 0.5, 4)
    job.upsert(
        Device(ip="10.0.0.5", mac="3c:22:fb:00:11:22", vendor="Apple", interface="en0")
    )
    job.upsert(Device(ip="10.0.0.5", ports={22}, live=True, latency_ms=3.0))
    job.upsert(Device(ip="10.0.0.5"))
    device = job.devices["10.0.0.5"]
    assert device.mac == "3c:22:fb:00:11:22", "the ARP fact survives live confirmation"
    assert device.vendor == "Apple"
    assert device.interface == "en0"
    assert device.ports == {22}
    assert device.live is True
    assert device.latency_ms == 3.0, "an empty latency never overwrites a real one"
    assert device.hostname == ""
    assert job.to_dict()["n_devices"] == 1


def test_device_dicts_come_back_sorted_by_ip_numerically() -> None:
    job = DeviceJob(["10.0.0.0/24"], 0.5, 4)
    for ip in ("10.0.0.10", "10.0.0.2", "10.0.0.1"):
        job.upsert(Device(ip=ip))
    assert [d["ip"] for d in job.device_dicts()] == [
        "10.0.0.1",
        "10.0.0.2",
        "10.0.0.10",
    ]


async def test_publish_drops_events_for_a_full_subscriber_queue() -> None:
    job = DeviceJob(["127.0.0.0/30"], 0.5, 4)
    queue = job.subscribe()
    for _ in range(SUBSCRIBER_QUEUE + 5):
        job._publish({"type": "device", "device": {"ip": "10.0.0.1"}})
    assert queue.qsize() == SUBSCRIBER_QUEUE, "a slow client loses events, not the producer"
    assert job.seq == SUBSCRIBER_QUEUE + 5, "the seq keeps counting what was dropped"
    job.unsubscribe(queue)
    job.unsubscribe(queue)
    assert job._subscribers == []


async def test_manager_supersedes_a_running_job(
    monkeypatch: pytest.MonkeyPatch, closed_port: int
) -> None:
    _quiet_discovery(monkeypatch, closed_port)
    manager = DeviceManager()
    first = manager.start(["127.0.0.0/30"], 0.5, 4)
    second = manager.start(["127.0.0.0/30"], 0.5, 4)
    assert first.is_active and second.is_active
    assert first.ctx.cancelled, "the previous discovery is cancelled cooperatively"
    assert not second.ctx.cancelled
    await _wait_finished(first)
    await _wait_finished(second)
    assert first.status == "cancelled"
    assert second.status == "done"
    assert manager.list_jobs()[0].id == second.id


async def test_manager_prunes_finished_jobs_beyond_the_retention(
    monkeypatch: pytest.MonkeyPatch, closed_port: int
) -> None:
    _quiet_discovery(monkeypatch, closed_port)
    manager = DeviceManager(retention=2)
    first = manager.start(["127.0.0.0/30"], 0.5, 4)
    await _wait_finished(first)
    second = manager.start(["127.0.0.0/30"], 0.5, 4)
    await _wait_finished(second)
    assert manager.get(first.id) is not None, "two finished jobs fit the retention"
    third = manager.start(["127.0.0.0/30"], 0.5, 4)
    await _wait_finished(third)
    assert manager.get(first.id) is None, "the oldest finished job is dropped"
    assert [job.id for job in manager.list_jobs()] == [third.id, second.id]


async def test_device_job_publishes_a_device_event_then_done(
    monkeypatch: pytest.MonkeyPatch, closed_port: int
) -> None:
    monkeypatch.setattr(
        devices,
        "read_arp_cache_with_interface",
        lambda: [("127.0.0.1", "3c:22:fb:00:11:22", "lo0")],
    )
    monkeypatch.setattr(devices, "resolve_ptr", lambda ip, timeout: "")
    monkeypatch.setattr(devices, "_SWEEP_PORTS", (closed_port,))
    manager = DeviceManager()
    job = manager.start(["127.0.0.0/30"], 0.5, 4)
    # Subscribed before the first await, so the task cannot have published yet.
    queue = job.subscribe()
    await _wait_finished(job)
    events = [queue.get_nowait() for _ in range(queue.qsize())]
    assert [event["type"] for event in events] == ["device", "done"]
    assert [event["seq"] for event in events] == [1, 2]
    assert events[0]["device"]["ip"] == "127.0.0.1"
    assert events[1]["status"] == "done"
    assert events[1]["n_devices"] == 1
    assert job.status == "done"


def test_publish_device_streams_the_merged_record_not_the_raw_one() -> None:
    """What goes out on the wire is what the book holds for that IP."""
    job = DeviceJob(["10.0.0.0/24"], 0.5, 4)
    queue = job.subscribe()
    job.publish_device(
        Device(ip="10.0.0.5", mac="3c:22:fb:00:11:22", vendor="Apple", interface="en0")
    )
    job.publish_device(Device(ip="10.0.0.5", ports={22}, live=True, latency_ms=3.0))
    events = [queue.get_nowait() for _ in range(queue.qsize())]
    assert [event["type"] for event in events] == ["device", "device"]
    assert [event["seq"] for event in events] == [1, 2]
    streamed = events[1]["device"]
    assert streamed["mac"] == "3c:22:fb:00:11:22", "the ARP fact survives the live record"
    assert streamed["vendor"] == "Apple"
    assert streamed["interface"] == "en0"
    assert streamed["ports"] == [22]
    assert streamed["live"] is True
    assert streamed["latency_ms"] == 3.0


def test_gui_devices_sync_wrappers_read_their_knobs_at_call_time(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    gui_devices = pytest.importorskip("stegolinopy.gui_devices")
    monkeypatch.setattr(gui_devices, "_SWEEP_MAX_HOSTS", 3)
    monkeypatch.setattr(
        gui_devices,
        "read_arp_cache_with_interface",
        lambda: [("10.0.0.5", "3c:22:fb:00:11:22", "en0")],
    )
    assert len(gui_devices.expand_networks(["10.0.0.0/24"])) == 3
    assert len(gui_devices.expand_networks(["10.0.0.0/24"], cap=5)) == 5
    found = gui_devices.arp_devices(["10.0.0.0/24"])
    assert [d.ip for d in found] == ["10.0.0.5"]
    assert found[0].interface == "en0"


async def test_gui_devices_async_wrappers_read_their_knobs_at_call_time(
    sync_banner_server: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    gui_devices = pytest.importorskip("stegolinopy.gui_devices")
    monkeypatch.setattr(gui_devices, "_SWEEP_PORTS", (sync_banner_server,))
    monkeypatch.setattr(gui_devices, "_PTR_MAX_HOSTS", 1)
    monkeypatch.setattr(gui_devices, "resolve_ptr", lambda ip, timeout: "box.local")
    seen: list[Device] = []
    live, blocked = await gui_devices.sweep_network(
        ["127.0.0.1"],
        timeout=1.0,
        concurrency=4,
        policy=PRIVATE_POLICY,
        on_device=seen.append,
        ctx=ScanContext(timeout=1.0),
    )
    assert (live, blocked) == (1, 0)
    assert seen[0].ports == {sync_banner_server}, "the patched port tuple is what got probed"
    names = await gui_devices.resolve_device_hostnames(
        ["127.0.0.1", "127.0.0.2"], timeout=1.0, ctx=ScanContext(timeout=1.0)
    )
    assert names == {"127.0.0.1": "box.local"}, "_PTR_MAX_HOSTS bounds the PTR pass"

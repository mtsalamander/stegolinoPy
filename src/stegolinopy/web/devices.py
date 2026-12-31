"""Device-discovery jobs: the hybrid ARP + TCP-sweep lifecycle behind /api/devices.
Last updated: 2026-12-31 19:18

What it is for:
    Runs the GUI's Devices-tab discovery as a background asyncio task with the
    same three phases — passive ARP-cache fill, bounded TCP-connect sweep,
    bounded reverse-DNS naming — and publishes every discovered device on a
    live feed the SPA renders. This is the server-side twin of
    gui.py's _device_worker: same call order, same merge semantics, same
    cooperative cancellation; only the transport differs (an event feed
    instead of a Tk queue).

Flow:
    DeviceManager.start(networks, timeout, concurrency) supersedes any running
    job — the GUI's generation counter becomes a cooperative ctx.cancel(), so
    the old job winds down to "cancelled" instead of racing the new one.
    DeviceManager.delete() forgets a job and cancels a running one, so a
    forgotten discovery never keeps sweeping detached.
    DeviceJob.upsert() merges a discovered device into the book exactly the
    way DeviceGraphPane.upsert() does: ARP facts survive a live confirmation,
    ports union, and the first non-empty hostname/latency/interface wins (the
    PTR pass publishes a hostname-only Device and must not erase what the ARP
    cache or the sweep already learned). Events are stamped with a monotonic
    seq and fanned out to bounded subscriber queues, dropping on full.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import asyncio
import contextlib
import logging
import time
import uuid
from typing import Any

from stegolinopy.core.models import ScanContext
from stegolinopy.devices import (
    Device,
    _ip_sort_key,
    arp_devices,
    expand_networks,
    resolve_device_hostnames,
    sweep_network,
)
from stegolinopy.engine import RestrictionPolicy
from stegolinopy.web.jobs import SUBSCRIBER_QUEUE

logger = logging.getLogger(__name__)

#: The sweep's restriction policy. Discovery always probes private ranges:
#: the web Devices view ships without the scan tab's policy controls, so this
#: is fixed server-side rather than accepted from the client.
DISCOVERY_POLICY = RestrictionPolicy(mode="private")


def device_dict(device: Device) -> dict[str, Any]:
    """The wire view of one device (ports as a sorted list, not a set)."""
    return {
        "ip": device.ip,
        "mac": device.mac,
        "vendor": device.vendor,
        "ports": sorted(device.ports),
        "live": device.live,
        "hostname": device.hostname,
        "latency_ms": device.latency_ms,
        "interface": device.interface,
    }


class DeviceJob:
    """One discovery run: its state, device book, and event feed."""

    def __init__(self, networks: list[str], timeout: float, concurrency: int) -> None:
        self.id = uuid.uuid4().hex
        self.networks = networks
        self.timeout = timeout
        self.concurrency = concurrency
        self.status = "running"
        self.ctx = ScanContext(timeout=timeout)
        self.devices: dict[str, Device] = {}
        self.live = 0
        self.blocked = 0
        self.error: str | None = None
        self.started_at = time.time()
        self.finished_at: float | None = None
        self.seq = 0
        self._subscribers: list[asyncio.Queue[dict[str, Any]]] = []
        self._task: asyncio.Task[None] | None = None

    @property
    def is_active(self) -> bool:
        """True while the job still runs (discovery has no cancel state)."""
        return self.status == "running"

    def upsert(self, device: Device) -> None:
        """Merge one discovered device into the book.

        Mirrors DeviceGraphPane.upsert(): a known IP keeps the facts it
        already has and only gains what the new record adds, so an ARP-cache
        entry is never downgraded by the sweep's thinner live-only record and
        the PTR pass never overwrites a hostname with an empty string.
        """
        entry = self.devices.get(device.ip)
        if entry is None:
            self.devices[device.ip] = Device(
                ip=device.ip,
                mac=device.mac,
                vendor=device.vendor,
                ports=set(device.ports),
                live=device.live,
                hostname=device.hostname,
                latency_ms=device.latency_ms,
                interface=device.interface,
            )
        else:
            entry.mac = entry.mac or device.mac
            entry.vendor = entry.vendor or device.vendor
            entry.ports |= device.ports
            entry.live = entry.live or device.live
            entry.hostname = entry.hostname or device.hostname
            if entry.latency_ms is None:
                entry.latency_ms = device.latency_ms
            entry.interface = entry.interface or device.interface

    def publish_device(self, device: Device) -> None:
        """Fold a discovered device into the book, then publish the merged entry.

        Every discovery path goes through here so a subscriber always sees the
        record the book holds: the sweep's thinner live-only record must not
        replace an ARP entry's mac or vendor, and the PTR pass must not lose
        the ports the sweep found.
        """
        self.upsert(device)
        self._publish({"type": "device", "device": device_dict(self.devices[device.ip])})

    def subscribe(self) -> asyncio.Queue[dict[str, Any]]:
        """A fresh bounded queue that receives this job's events from now on."""
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=SUBSCRIBER_QUEUE)
        self._subscribers.append(queue)
        return queue

    def unsubscribe(self, queue: asyncio.Queue[dict[str, Any]]) -> None:
        with contextlib.suppress(ValueError):
            self._subscribers.remove(queue)

    def _publish(self, event: dict[str, Any]) -> None:
        """Stamp one event with its monotonic seq and fan it out, dropping on full."""
        self.seq += 1
        event["seq"] = self.seq
        for queue in self._subscribers:
            try:
                queue.put_nowait(event)
            except asyncio.QueueFull:
                logger.debug("device job %s: subscriber queue full, event dropped", self.id)

    def device_dicts(self) -> list[dict[str, Any]]:
        """The device book in network order — the SPA's table/graph source."""
        return [
            device_dict(d)
            for d in sorted(self.devices.values(), key=lambda d: _ip_sort_key(d.ip))
        ]

    def to_dict(self) -> dict[str, Any]:
        """The REST view of this job — what the list and detail endpoints return."""
        return {
            "id": self.id,
            "status": self.status,
            "networks": list(self.networks),
            "timeout": self.timeout,
            "concurrency": self.concurrency,
            "n_devices": len(self.devices),
            "live": self.live,
            "blocked": self.blocked,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "error": self.error,
        }


class DeviceManager:
    """Starts discovery jobs, tracks them, and prunes finished ones."""

    def __init__(self, *, retention: int = 8) -> None:
        self._retention = retention
        self._jobs: dict[str, DeviceJob] = {}

    def get(self, job_id: str) -> DeviceJob | None:
        return self._jobs.get(job_id)

    def list_jobs(self) -> list[DeviceJob]:
        """Jobs newest-first — the order the job list endpoint returns."""
        return list(reversed(list(self._jobs.values())))

    def start(self, networks: list[str], timeout: float, concurrency: int) -> DeviceJob:
        """Create and launch a job, superseding any running one.

        Only one discovery may be in flight at a time: the GUI keeps a single
        Devices pane and discards the previous worker's results, so the old
        job is cancelled cooperatively here (it winds down to "cancelled" on
        its own) rather than left to race the new one for the device book.
        """
        for job in self._jobs.values():
            if job.is_active:
                job.ctx.cancel()
        job = DeviceJob(networks, timeout, concurrency)
        self._jobs[job.id] = job
        job._task = asyncio.create_task(self._run(job))
        return job

    def delete(self, job: DeviceJob) -> None:
        """Forget a job; a running one is cancelled, not left to sweep detached."""
        if job.is_active:
            job.ctx.cancel()
        self._jobs.pop(job.id, None)

    async def shutdown(self) -> None:
        """Hard-stop every active job — called from the app's lifespan exit."""
        tasks: list[asyncio.Task[None]] = []
        for job in self._jobs.values():
            if not job.is_active:
                continue
            job.ctx.cancel()
            if job._task is not None and not job._task.done():
                tasks.append(job._task)
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

    async def _run(self, job: DeviceJob) -> None:
        """The three-phase discovery lifecycle, published as it goes."""
        hosts: list[str] = []
        try:
            for device in await asyncio.to_thread(arp_devices, job.networks):
                if job.ctx.cancelled:
                    break
                job.publish_device(device)
            hosts = expand_networks(job.networks)
            live, blocked = await sweep_network(
                hosts,
                timeout=job.timeout,
                concurrency=job.concurrency,
                policy=DISCOVERY_POLICY,
                on_device=job.publish_device,
                ctx=job.ctx,
            )
            job.live = live
            job.blocked = blocked
            if not job.ctx.cancelled and job.devices:
                names = await resolve_device_hostnames(
                    list(job.devices), timeout=job.timeout, ctx=job.ctx
                )
                for ip, hostname in names.items():
                    if job.ctx.cancelled:
                        break
                    job.publish_device(Device(ip=ip, hostname=hostname))
        except asyncio.CancelledError:
            # The task itself was cancelled (app shutdown), not a cooperative
            # ctx.cancel(): the job dies with the app.
            job.status = "cancelled"
            job.finished_at = time.time()
            raise
        except Exception as exc:
            # The client gets the machine key, never the exception text;
            # the full error is logged server-side.
            logger.error("device job %s failed: %s", job.id, exc, exc_info=True)
            job.status = "error"
            job.error = "web_devices_failed"
            job.finished_at = time.time()
            job._publish({"type": "error", "message": "web_devices_failed"})
            self._prune()
            return
        logger.info(
            "device discovery finished: %d live, %d blocked, %d address(es) swept",
            job.live, job.blocked, len(hosts),
        )
        job.status = "cancelled" if job.ctx.cancelled else "done"
        job.finished_at = time.time()
        job._publish(
            {
                "type": "done",
                "status": job.status,
                "live": job.live,
                "blocked": job.blocked,
                "n_devices": len(job.devices),
            }
        )
        self._prune()

    def _prune(self) -> None:
        """Keep the newest `retention` finished jobs; forget older ones."""
        finished = [job for job in self._jobs.values() if not job.is_active]
        excess = len(finished) - self._retention
        if excess > 0:
            for job in finished[:excess]:
                del self._jobs[job.id]

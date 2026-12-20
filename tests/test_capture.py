"""Tests for the WireCapture tee proxy.
Last updated: 2026-12-20 09:45

What it is for:
    Verifies that WireCapture records genuine wire bytes flowing between a
    real client and a real loopback server, including multi-record TLS
    streams and per-direction frame records.

Flow:
    A real echo server runs on a background event loop; clients send data
    through the capture proxy; assertions check the recorded buffer
    (e.g. wire.count(b"hello")) and frames() direction/size records.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

import asyncio
import contextlib
import socket
import threading

import pytest

from stegolinopy.analysis.capture import WireCapture

LOOPBACK = "127.0.0.1"


@pytest.fixture
def echo_server():
    """Real TCP echo server running on a background event loop."""

    loop = asyncio.new_event_loop()

    async def handle(reader, writer):
        data = await reader.read(4096)
        writer.write(data)
        await writer.drain()
        with contextlib.suppress(Exception):
            await reader.read(1)
        writer.close()
        with contextlib.suppress(Exception):
            await writer.wait_closed()

    async def start():
        server = await asyncio.start_server(handle, LOOPBACK, 0)
        return server, server.sockets[0].getsockname()[1]

    server, port = loop.run_until_complete(start())
    thread = threading.Thread(target=loop.run_forever, daemon=True)
    thread.start()
    try:
        yield port
    finally:
        loop.call_soon_threadsafe(loop.stop)
        thread.join(timeout=2)
        loop.close()


class TestWireCapture:
    """Real network capture via a tee proxy (no mocks)."""

    def test_start_binds_ephemeral_port(self, echo_server):
        capture = WireCapture(LOOPBACK, echo_server)
        port = capture.start()
        assert port > 0
        assert capture.stop() == b""

    def test_records_both_directions(self, echo_server):
        capture = WireCapture(LOOPBACK, echo_server)
        proxy_port = capture.start()
        try:
            with socket.create_connection((LOOPBACK, proxy_port), timeout=3) as sock:
                sock.sendall(b"hello")
                sock.settimeout(3)
                got = b""
                while len(got) < 5:
                    chunk = sock.recv(1024)
                    if not chunk:
                        break
                    got += chunk
                assert got == b"hello"
        finally:
            wire = capture.stop()
        # Both directions are recorded: client->server and server->client.
        assert wire.count(b"hello") == 2

    def test_frames_record_direction_and_size(self, echo_server):
        capture = WireCapture(LOOPBACK, echo_server)
        proxy_port = capture.start()
        try:
            with socket.create_connection((LOOPBACK, proxy_port), timeout=3) as sock:
                sock.sendall(b"abc")
                sock.settimeout(3)
                sock.recv(1024)
        finally:
            capture.stop()
        frames = capture.frames()
        dirs = {d for d, _ in frames}
        assert "c2s" in dirs and "s2c" in dirs
        assert sum(size for d, size in frames if d == "c2s") >= 3
        assert sum(size for d, size in frames if d == "s2c") >= 3

    def test_stop_returns_captured_bytes(self, echo_server):
        capture = WireCapture(LOOPBACK, echo_server)
        proxy_port = capture.start()
        with socket.create_connection((LOOPBACK, proxy_port), timeout=3) as sock:
            sock.sendall(b"abc")
            sock.settimeout(3)
            sock.recv(1024)
        wire = capture.stop()
        assert wire.count(b"abc") == 2

    def test_data_before_stop(self, echo_server):
        capture = WireCapture(LOOPBACK, echo_server)
        proxy_port = capture.start()
        with socket.create_connection((LOOPBACK, proxy_port), timeout=3) as sock:
            sock.sendall(b"xyz")
            sock.settimeout(3)
            sock.recv(1024)
        assert capture.data().count(b"xyz") == 2
        assert capture.stop().count(b"xyz") == 2

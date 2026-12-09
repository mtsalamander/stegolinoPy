"""Shared pytest fixtures: real local servers (no mocks).

What it is for:
    Test infrastructure that spins up real loopback servers so tests
    exercise genuine network behavior (no mocks).

Flow:
    banner_server: TCP server sending a banner on connect.
    http_server: HTTP/1.1 server answering HEAD requests.
    closed_port: a port that is definitely closed (bind, read, release).
    tls_cert / tls_server: self-signed cert via system openssl; real TLS
    server. All fixtures yield the port and clean up afterwards.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Last updated   : 2026-12-09
# Project        : netprobe
# Repository     : https://github.com/mtsalamander/stegolinoPy
# ------------------------------------------------------------------------------

import asyncio
import shutil
import subprocess
from pathlib import Path

import pytest
import pytest_asyncio

LOOPBACK = "127.0.0.1"


@pytest_asyncio.fixture
async def banner_server():
    """Real TCP server that sends a banner on connect."""

    async def handle(reader, writer):
        writer.write(b"TESTBANNER 1.0\r\n")
        await writer.drain()
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass

    server = await asyncio.start_server(handle, LOOPBACK, 0)
    port = server.sockets[0].getsockname()[1]
    yield port
    server.close()
    await server.wait_closed()


@pytest_asyncio.fixture
async def http_server():
    """Real HTTP/1.1 server that answers HEAD requests."""

    async def handle(reader, writer):
        while True:
            line = await reader.readline()
            if line in (b"\r\n", b"\n", b""):
                break
        writer.write(
            b"HTTP/1.1 200 OK\r\n"
            b"Server: netprobe-test\r\n"
            b"Content-Length: 0\r\n"
            b"\r\n"
        )
        await writer.drain()
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass

    server = await asyncio.start_server(handle, LOOPBACK, 0)
    port = server.sockets[0].getsockname()[1]
    yield port
    server.close()
    await server.wait_closed()


@pytest.fixture
def closed_port():
    """A real port that is definitely closed: bind, read the port, release it."""
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((LOOPBACK, 0))
        return s.getsockname()[1]


@pytest.fixture(scope="session")
def tls_cert(tmp_path_factory):
    """Generate a self-signed cert with the system openssl (no Python deps)."""
    if shutil.which("openssl") is None:
        pytest.skip("openssl not available")
    out = tmp_path_factory.mktemp("tls")
    cert = out / "cert.pem"
    key = out / "key.pem"
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048",
            "-keyout", str(key), "-out", str(cert),
            "-days", "1", "-nodes", "-subj", "/CN=localhost",
        ],
        check=True,
        capture_output=True,
    )
    return str(cert), str(key)


@pytest_asyncio.fixture
async def tls_server(tls_cert):
    """Real TLS server with a self-signed certificate."""
    import ssl

    cert, key = tls_cert
    ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ssl_ctx.load_cert_chain(cert, key)

    async def handle(reader, writer):
        writer.write(b"TLS-OK\r\n")
        await writer.drain()
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass

    server = await asyncio.start_server(handle, LOOPBACK, 0, ssl=ssl_ctx)
    port = server.sockets[0].getsockname()[1]
    yield port
    server.close()
    await server.wait_closed()
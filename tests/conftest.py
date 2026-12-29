"""Shared pytest fixtures: real local servers (no mocks).
Last updated: 2026-12-29 17:41

What it is for:
    Test infrastructure that spins up real loopback servers so tests
    exercise genuine network behavior (no mocks).

Flow:
    banner_server: TCP server sending a banner on connect.
    http_server: HTTP/1.1 server answering HEAD requests.
    closed_port: a definitely-closed port (bound, never listening, held
    open until the test ends so nothing can claim it in between).
    tls_cert / tls_server: self-signed cert via system openssl; real TLS
    server. All fixtures yield the port and clean up afterwards.
    _history_db (autouse): points STEGOLINOPYPY_HISTORY_DB at a per-test
    tmp database so no test ever writes to the real ~/.stegolinopy.
    _profiles_file (autouse): points STEGOLINOPYPY_PROFILES at a per-test
    tmp JSON file so template save/delete tests never touch the real one.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

import asyncio
import contextlib
import shutil
import subprocess

import pytest
import pytest_asyncio

LOOPBACK = "127.0.0.1"


@pytest.fixture(autouse=True)
def _history_db(tmp_path, monkeypatch):
    """Keep every test's scan history in a per-test tmp database.

    history.default_db_path() reads STEGOLINOPYPY_HISTORY_DB at call time;
    without this fixture, CLI tests (and GUI tests that record scans) would
    write to the real ~/.stegolinopy/history.db of whoever runs the suite.
    """
    monkeypatch.setenv("STEGOLINOPYPY_HISTORY_DB", str(tmp_path / "history.db"))


@pytest.fixture(autouse=True)
def _profiles_file(tmp_path, monkeypatch):
    """Keep every test's timing templates in a per-test tmp JSON file.

    profiles.default_profiles_path() reads STEGOLINOPYPY_PROFILES at call
    time; without this fixture, tests that save or delete templates would
    write to the real ~/.stegolinopy/profiles.json of whoever runs the suite.
    """
    monkeypatch.setenv("STEGOLINOPYPY_PROFILES", str(tmp_path / "profiles.json"))


@pytest_asyncio.fixture
async def banner_server():
    """Real TCP server that sends a banner on connect."""

    async def handle(reader, writer):
        writer.write(b"TESTBANNER 1.0\r\n")
        await writer.drain()
        writer.close()
        with contextlib.suppress(Exception):
            await writer.wait_closed()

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
            b"Server: stegolinopy-test\r\n"
            b"Content-Length: 0\r\n"
            b"\r\n"
        )
        await writer.drain()
        writer.close()
        with contextlib.suppress(Exception):
            await writer.wait_closed()

    server = await asyncio.start_server(handle, LOOPBACK, 0)
    port = server.sockets[0].getsockname()[1]
    yield port
    server.close()
    await server.wait_closed()


@pytest.fixture
def closed_port():
    """A real port that is definitely closed, held open for the test's duration.

    The socket is bound but never listens, and it stays open until the test
    ends: releasing it before the test runs would reopen a window in which
    another process could claim the same port number and answer connections.
    A bound, non-listening TCP socket answers every SYN with an RST -- the
    exact behaviour of a closed port -- so probe modules see the connection
    refused and stay silent.
    """
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((LOOPBACK, 0))
        yield s.getsockname()[1]


@pytest.fixture
def sync_banner_server():
    """Real TCP banner server on a background thread, for SYNC tests.

    The async banner_server fixture lives on pytest-asyncio's event loop,
    which only runs while an async test/fixture is being driven — during a
    *sync* test body that loop is idle, so its handler never sends the
    banner. This thread-backed variant serves it regardless of the caller.
    """
    import socket
    import threading

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind((LOOPBACK, 0))
    srv.listen(16)
    srv.settimeout(0.25)
    port = srv.getsockname()[1]
    stop = threading.Event()

    def serve() -> None:
        while not stop.is_set():
            try:
                conn, _addr = srv.accept()
            except TimeoutError:  # socket.timeout is an alias since 3.10
                continue
            except OSError:
                return
            with contextlib.suppress(OSError):
                conn.sendall(b"TESTBANNER 1.0\r\n")
                conn.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    yield port
    stop.set()
    thread.join(timeout=2.0)
    srv.close()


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
        with contextlib.suppress(Exception):
            await writer.wait_closed()

    server = await asyncio.start_server(handle, LOOPBACK, 0, ssl=ssl_ctx)
    port = server.sockets[0].getsockname()[1]
    yield port
    server.close()
    await server.wait_closed()

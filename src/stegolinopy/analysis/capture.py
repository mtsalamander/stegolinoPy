"""Raw wire capture via a local tee proxy.
Last updated: 2026-12-20 09:45

What it is for:
    Records the genuine bytes exchanged between a client and a real server
    without raw-socket privileges: a loopback TCP proxy that forwards every
    byte to the target while copying both directions into a buffer.

Flow:
    1. start(): bind 127.0.0.1:0, accept connections in a background thread.
    2. On connect: open the upstream connection to the real target; spawn one
       _pump thread per direction (nonblocking sockets + select with 0.1s
       timeout) that copies bytes through and appends them to the shared
       buffer (capped at 1 MiB, lock-protected).
    3. data(): snapshot of everything captured so far.
    4. stop(): close the listener, join the accept thread, return the buffer.

Used by tlsprobe so its Finding carries the real TLS handshake bytes.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import contextlib
import select
import socket
import threading

_MAX_CAPTURE = 1 << 20  # 1 MiB cap


class WireCapture:
    """A local TCP proxy that records all bytes flowing through it.

    Records both a flat byte buffer (data()) and per-segment frame records
    (frames()) with direction and size, so consumers can distinguish which
    bytes were client->server vs server->client and how they were segmented.

    Thread lifetime:
        start() spawns one accept thread (daemon) that, per accepted client,
        spawns two _pump threads (also daemon) using nonblocking sockets +
        select(0.1s) so the shared _eof Event can stop them promptly.
        stop() closes the listener and joins the accept thread only; the
        pump threads finish on their own within ~0.1s of _eof being set,
        and daemon-ness guarantees they never block interpreter shutdown.
    """

    def __init__(self, host: str, port: int) -> None:
        self._target = (host, port)
        self._buffer = bytearray()
        self._frames: list[tuple[str, int]] = []
        self._lock = threading.Lock()
        self._eof = threading.Event()
        self._server: socket.socket | None = None
        self._running = False
        self._thread: threading.Thread | None = None

    @property
    def port(self) -> int | None:
        return self._server.getsockname()[1] if self._server else None

    def start(self) -> int:
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("127.0.0.1", 0))
        server.listen(8)
        server.settimeout(0.2)
        self._server = server
        self._running = True
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()
        return server.getsockname()[1]

    def _accept_loop(self) -> None:
        while self._running:
            server = self._server
            if server is None:
                return
            try:
                conn, _ = server.accept()
            except OSError:
                continue
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket) -> None:
        try:
            upstream = socket.create_connection(self._target, timeout=10)
        except OSError:
            conn.close()
            return
        upstream.setblocking(False)
        conn.setblocking(False)
        self._eof.clear()
        threads = [
            threading.Thread(target=self._pump, args=(conn, upstream, "c2s"), daemon=True),
            threading.Thread(target=self._pump, args=(upstream, conn, "s2c"), daemon=True),
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        with contextlib.suppress(OSError):
            conn.close()
        with contextlib.suppress(OSError):
            upstream.close()

    def _pump(self, src: socket.socket, dst: socket.socket, direction: str) -> None:
        try:
            while not self._eof.is_set():
                try:
                    ready, _, _ = select.select([src], [], [], 0.1)
                    if not ready:
                        continue
                    chunk = src.recv(65536)
                except OSError:
                    break
                if not chunk:
                    break
                with self._lock:
                    if len(self._buffer) < _MAX_CAPTURE:
                        self._buffer.extend(chunk)
                    self._frames.append((direction, len(chunk)))
                try:
                    dst.sendall(chunk)
                except OSError:
                    break
        finally:
            self._eof.set()
            with contextlib.suppress(OSError):
                dst.shutdown(socket.SHUT_WR)

    def data(self) -> bytes:
        with self._lock:
            return bytes(self._buffer)

    def frames(self) -> list[tuple[str, int]]:
        """Per-received-chunk records: (direction, size), in arrival order."""
        with self._lock:
            return list(self._frames)

    def stop(self) -> bytes:
        self._running = False
        if self._server:
            with contextlib.suppress(OSError):
                self._server.close()
        if self._thread:
            self._thread.join(timeout=1.0)
        return self.data()

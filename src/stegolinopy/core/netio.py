"""Shared I/O hardening helpers.
Last updated: 2026-12-29 18:55

What it is for:
    Cross-module primitives for talking to untrusted peers safely:
    read_line_bounded() caps StreamReader buffering (a hostile server can
    stream gigabytes without a newline, and a timeout limits time, not
    volume), BoundedLineReader is the stateful counterpart for modules
    that read several lines from one connection,
    sanitize_header_value() keeps user-controlled strings from injecting
    CR/LF into the HTTP requests we send, and udp_exchange() performs the
    one-shot UDP probe that the host-probe modules share. MAX_USER_FILE_BYTES
    extends the same hardening to whole-file reads of user-supplied files
    (report/pcap import, CLI pcap analysis) so a giant file cannot exhaust
    memory before any parser runs.

Flow:
    read_line_bounded() pulls bounded chunks from the reader and stops at
    the first newline (returned readline-style, newline included) or at
    max_bytes. Bytes beyond that newline inside a chunk are pushed back
    into the stream -- but only while the stream is open: once the peer's
    EOF has been processed, feed_data() refuses the pushback and those
    bytes are lost. Modules that read several lines from one connection
    (httpprobe, wsprobe, cve) therefore use BoundedLineReader, which
    keeps the leftover bytes in caller-owned memory and is immune to that
    race. sanitize_header_value() is applied at every header-interpolation
    site. udp_exchange() sends one datagram and collects the first reply;
    it is blocking, so modules run it via asyncio.to_thread().
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import asyncio
import contextlib
import socket

#: Probe-wait scaling for single-shot UDP probes: waiting slightly less than
#: the runner's per-pair timeout lets the module process a late reply before
#: asyncio.wait_for cuts the task off; 20% headroom absorbs the scheduling
#: overhead. Single source for every probe module.
PROBE_TIMEOUT_FACTOR = 0.8

#: Default hard cap for a single line read from an untrusted peer. Real
#: banners and HTTP header lines are far smaller; 64 KiB is generous.
DEFAULT_MAX_LINE_BYTES = 64 * 1024

#: Hard cap for whole-file reads of user-supplied files (JSON/pcap import,
#: CLI pcap analysis): bounds memory for a giant accidental or hostile file
#: before any parser runs. Generous relative to real exports -- scan reports
#: are KB-scale and pcap-derived captures stay in the tens of MiB.
MAX_USER_FILE_BYTES = 64 * 1024 * 1024

#: Chunk size used while accumulating towards the cap.
_CHUNK = 4096


async def read_line_bounded(
    reader: asyncio.StreamReader,
    timeout: float,
    max_bytes: int = DEFAULT_MAX_LINE_BYTES,
) -> bytes:
    """Read one '\\n'-terminated line with a hard byte cap.

    Mirrors StreamReader.readline() semantics for well-behaved peers (the
    returned bytes include the terminating newline; b"" signals EOF) but
    never buffers more than max_bytes, so a server streaming data without
    newlines cannot exhaust memory. Raises asyncio.TimeoutError (via
    wait_for) when no data arrives within `timeout`; callers decide
    whether that is fatal.

    Stateless by design: the pushback below only works while the stream is
    open. A peer that closes right after its response can have its EOF
    processed before the first read (Python <= 3.11 delivers the final
    data chunk and the FIN in one event-loop callback), and feed_data()
    then refuses -- silently dropping every line after the first. Use
    BoundedLineReader for sequential multi-line reads on one connection.
    """
    chunks: list[bytes] = []
    total = 0
    while total < max_bytes:
        chunk = await asyncio.wait_for(reader.read(min(_CHUNK, max_bytes - total)), timeout=timeout)
        if not chunk:
            break  # EOF
        nl = chunk.find(b"\n")
        if nl >= 0:
            chunks.append(chunk[: nl + 1])
            remainder = chunk[nl + 1 :]
            if remainder:
                with contextlib.suppress(AssertionError):
                    # StreamReader.feed_data() refuses once feed_eof() has
                    # been called -- a peer may close the connection while
                    # we read. The connection is then done, so dropping the
                    # remainder is fine; crashing the read is not.
                    reader.feed_data(remainder)  # keep for the next read
            break
        chunks.append(chunk)
        total += len(chunk)
    return b"".join(chunks)


class BoundedLineReader:
    """Sequential, byte-capped line reads over one connection.

    Why this exists: read_line_bounded() is stateless, so it can only keep
    bytes that arrive past the first newline by pushing them back into the
    StreamReader -- and feed_data() refuses once the peer's EOF has been
    processed. On Python <= 3.11 the final data chunk and the FIN typically
    arrive in a single event-loop callback, so a server that closes right
    after its response leaves the reader at EOF before the first read, and
    the stateless helper silently drops everything after the first line.
    This class keeps the leftover bytes itself, so line splitting is exact
    no matter how the peer chunks its response or when it closes.

    next_line() follows read_line_bounded()'s contract: a returned line
    includes its terminating b"\\n"; b"" means the stream is exhausted; a
    silent peer raises asyncio.TimeoutError after `timeout`; a line longer
    than max_bytes is handed back capped (the rest stays buffered for the
    next call). read_exactly() draws fixed-size payloads (RESP bulk
    strings and friends) from the same buffer, so bytes the peer coalesced
    into one segment with a previous line are not stranded there.
    """

    def __init__(
        self,
        reader: asyncio.StreamReader,
        timeout: float,
        max_bytes: int = DEFAULT_MAX_LINE_BYTES,
    ) -> None:
        self._reader = reader
        self._timeout = timeout
        self._max_bytes = max_bytes
        self._buf = bytearray()

    async def next_line(self) -> bytes:
        """Return the next line (newline included), or b"" at end of stream."""
        while True:
            nl = self._buf.find(b"\n")
            if nl >= 0:
                end = nl + 1
                line = bytes(self._buf[:end])
                del self._buf[:end]
                return line
            room = self._max_bytes - len(self._buf)
            if room <= 0:
                # Cap reached without a newline: same degradation as
                # read_line_bounded() -- hand back the capped chunk.
                line = bytes(self._buf)
                self._buf.clear()
                return line
            chunk = await asyncio.wait_for(
                self._reader.read(min(_CHUNK, room)), timeout=self._timeout
            )
            if not chunk:
                # EOF: surface any leftover partial line once, then b"".
                line = bytes(self._buf)
                self._buf.clear()
                return line
            self._buf.extend(chunk)

    async def read_exactly(self, n: int) -> bytes:
        """Read exactly n bytes, or fewer only when the peer closes (EOF).

        Serves the same purpose as StreamReader.readexactly() but draws from
        this reader's own buffer, so a peer that coalesces a header and its
        payload into one TCP segment does not strand the payload inside the
        line reader. Raises asyncio.TimeoutError when no data arrives within
        `timeout` (per chunk, same semantics as next_line()).
        """
        while len(self._buf) < n:
            chunk = await asyncio.wait_for(
                self._reader.read(min(_CHUNK, n - len(self._buf))),
                timeout=self._timeout,
            )
            if not chunk:
                break  # EOF: hand back what arrived
            self._buf.extend(chunk)
        out = bytes(self._buf[:n])
        del self._buf[: len(out)]
        return out


def sanitize_header_value(value: str) -> str:
    """Strip control characters (CR/LF/NUL/…) from a header field value.

    Scan targets come from user input; a host containing CR or LF bytes
    would split/inject header lines in the request we send (HTTP request
    smuggling, RFC 9110 §5.5 forbids CR/LF in field values). Keeping only
    printable characters (plus space) guarantees one interpolated value
    stays exactly one header line.
    """
    return "".join(ch for ch in value if ch >= " " and ch != "\x7f")


def udp_exchange(payload: bytes, addr: tuple[str, int], timeout: float) -> list[bytes]:
    """Send one UDP probe and return its first reply ([] when silent).

    Blocking helper for worker threads (see asyncio.to_thread). Returns as
    soon as a reply arrives — the full timeout is only spent on silent
    probes, so responsive services keep the module well inside the runner's
    budget (see PROBE_TIMEOUT_FACTOR).
    """
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        try:
            sock.sendto(payload, addr)
        except OSError:
            return []
        try:
            return [sock.recvfrom(65535)[0]]
        except (TimeoutError, OSError):
            return []

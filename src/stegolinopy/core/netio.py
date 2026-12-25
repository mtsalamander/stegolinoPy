"""Shared network-IO hardening helpers.
Last updated: 2026-12-25 12:43

What it is for:
    Cross-module primitives for talking to untrusted peers safely:
    read_line_bounded() caps StreamReader buffering (a hostile server can
    stream gigabytes without a newline, and a timeout limits time, not
    volume), sanitize_header_value() keeps user-controlled strings from
    injecting CR/LF into the HTTP requests we send, and udp_exchange()
    performs the one-shot UDP probe that the host-probe modules share.

Flow:
    read_line_bounded() pulls bounded chunks from the reader and stops at
    the first newline (returned readline-style, newline included) or at
    max_bytes. Bytes beyond that newline inside a chunk are pushed back
    into the stream, so subsequent reads see them.
    sanitize_header_value() is applied at every header-interpolation site.
    udp_exchange() sends one datagram and collects the first reply; it is
    blocking, so modules run it via asyncio.to_thread().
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
#: asyncio.wait_for cuts the task off (same convention as the discovery
#: module's private copy; kept here so new probe modules share one value).
PROBE_TIMEOUT_FACTOR = 0.8

#: Default hard cap for a single line read from an untrusted peer. Real
#: banners and HTTP header lines are far smaller; 64 KiB is generous.
DEFAULT_MAX_LINE_BYTES = 64 * 1024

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

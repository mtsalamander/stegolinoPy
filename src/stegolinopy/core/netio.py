"""Shared network-IO hardening helpers.
Last updated: 2026-12-25 00:53

What it is for:
    Cross-module primitives for talking to untrusted peers safely:
    read_line_bounded() caps StreamReader buffering (a hostile server can
    stream gigabytes without a newline, and a timeout limits time, not
    volume), and sanitize_header_value() keeps user-controlled strings
    from injecting CR/LF into the HTTP requests we send.

Flow:
    read_line_bounded() pulls bounded chunks from the reader and stops at
    the first newline (returned readline-style, newline included) or at
    max_bytes. Bytes beyond that newline inside a chunk are pushed back
    into the stream, so subsequent reads see them.
    sanitize_header_value() is applied at every header-interpolation site.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import asyncio
import contextlib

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

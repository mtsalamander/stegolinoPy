"""Tests for core/netio.py: bounded line reads and header sanitization.
Last updated: 2026-12-25 18:47

What it is for:
    Verifies the shared hardening primitives every network-facing module
    relies on: read_line_bounded() (hard byte cap against a peer streaming
    data without newlines), BoundedLineReader (the stateful per-connection
    line reader whose leftover bytes survive a close-after-response race,
    plus read_exactly() for fixed-size payloads that arrive coalesced with
    a preceding line) and sanitize_header_value() (CR/LF and
    control-character stripping so user-controlled target strings cannot
    inject header lines).

Flow:
    read_line_bounded() and BoundedLineReader are driven through a real
    asyncio.StreamReader fed with hand-crafted byte streams (no sockets
    needed); sanitize_header_value() is a pure function tested directly.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import asyncio

import pytest

from stegolinopy.core.netio import (
    DEFAULT_MAX_LINE_BYTES,
    BoundedLineReader,
    read_line_bounded,
    sanitize_header_value,
)


def _reader(*chunks: bytes, eof: bool = False) -> asyncio.StreamReader:
    reader = asyncio.StreamReader()
    for chunk in chunks:
        reader.feed_data(chunk)
    if eof:
        reader.feed_eof()
    return reader


class TestReadLineBounded:
    async def test_returns_line_including_newline(self):
        reader = _reader(b"hello\r\nworld\n", eof=True)
        assert await read_line_bounded(reader, timeout=1.0) == b"hello\r\n"

    async def test_pushback_keeps_remaining_bytes_for_next_read(self):
        # No EOF fed: the stream stays open, so the pushed-back remainder
        # is visible to the next read.
        reader = _reader(b"first line\nsecond line\n")
        assert await read_line_bounded(reader, timeout=1.0) == b"first line\n"
        assert await read_line_bounded(reader, timeout=1.0) == b"second line\n"

    async def test_peer_close_race_does_not_crash(self):
        # A peer that closes (feed_eof) while we read makes StreamReader
        # refuse the pushback; the stateless helper must degrade gracefully
        # instead of raising AssertionError. Sequential multi-line reads on
        # one connection must use BoundedLineReader instead (see
        # TestBoundedLineReader.test_close_race_keeps_every_line).
        reader = _reader(b"only line\ntrailing", eof=True)
        assert await read_line_bounded(reader, timeout=1.0) == b"only line\n"
        assert await read_line_bounded(reader, timeout=1.0) == b""

    async def test_eof_returns_empty(self):
        reader = _reader(eof=True)
        assert await read_line_bounded(reader, timeout=1.0) == b""

    async def test_caps_data_without_newline(self):
        # A hostile peer streaming gigabytes without a newline must not be
        # able to exhaust memory: the read stops at max_bytes.
        reader = _reader(b"A" * (200 * 1024), eof=True)
        data = await read_line_bounded(reader, timeout=1.0, max_bytes=1024)
        assert len(data) == 1024

    async def test_default_cap_is_64kib(self):
        assert DEFAULT_MAX_LINE_BYTES == 64 * 1024

    async def test_timeout_when_silent_peer(self):
        reader = asyncio.StreamReader()  # nothing fed, no EOF
        with pytest.raises(asyncio.TimeoutError):
            await read_line_bounded(reader, timeout=0.05)


class TestBoundedLineReader:
    async def test_returns_lines_in_order(self):
        reader = _reader(b"first\r\nsecond\nthird\r\n", eof=True)
        lines = BoundedLineReader(reader, timeout=1.0)
        assert await lines.next_line() == b"first\r\n"
        assert await lines.next_line() == b"second\n"
        assert await lines.next_line() == b"third\r\n"
        assert await lines.next_line() == b""

    async def test_close_race_keeps_every_line(self):
        # Regression for the CI failure on Python 3.10/3.11: the final data
        # chunk and the FIN arrive in one event-loop callback there, so the
        # reader is already at EOF when the first read runs. The stateless
        # read_line_bounded() loses everything after the first line (its
        # pushback is refused once feed_eof() has been called); the
        # stateful reader keeps the leftover bytes and must not.
        reader = _reader(
            b"HTTP/1.1 200 OK\r\nServer: stegolinopy-test\r\nContent-Length: 0\r\n\r\n",
            eof=True,
        )
        lines = BoundedLineReader(reader, timeout=1.0)
        got = [await lines.next_line() for _ in range(6)]
        assert got[:4] == [
            b"HTTP/1.1 200 OK\r\n",
            b"Server: stegolinopy-test\r\n",
            b"Content-Length: 0\r\n",
            b"\r\n",
        ]
        assert got[4:] == [b"", b""]

    async def test_partial_line_at_eof_is_surfaced_once(self):
        reader = _reader(b"only line\ntrailing", eof=True)
        lines = BoundedLineReader(reader, timeout=1.0)
        assert await lines.next_line() == b"only line\n"
        assert await lines.next_line() == b"trailing"
        assert await lines.next_line() == b""

    async def test_caps_data_without_newline(self):
        # Same cap contract as read_line_bounded: a hostile peer streaming
        # data without a newline gets handed back at most max_bytes.
        reader = _reader(b"A" * (200 * 1024), eof=True)
        lines = BoundedLineReader(reader, timeout=1.0, max_bytes=1024)
        assert len(await lines.next_line()) == 1024

    async def test_timeout_when_silent_peer(self):
        reader = asyncio.StreamReader()  # nothing fed, no EOF
        lines = BoundedLineReader(reader, timeout=0.05)
        with pytest.raises(asyncio.TimeoutError):
            await lines.next_line()

    async def test_read_exactly_drains_coalesced_payload(self):
        # Regression for the redisprobe bug: a peer sends the RESP bulk
        # header and its payload in one TCP segment; with a raw
        # reader.readexactly() the payload sits stranded in the line
        # reader's buffer and the read hangs. read_exactly() must draw
        # from the same buffer as next_line().
        reader = _reader(b"$9\r\nredis_ver\r\n", eof=True)
        lines = BoundedLineReader(reader, timeout=1.0)
        assert await lines.next_line() == b"$9\r\n"
        assert await lines.read_exactly(9 + 2) == b"redis_ver\r\n"
        assert await lines.next_line() == b""

    async def test_read_exactly_across_chunks_keeps_position(self):
        reader = _reader(b"abc", b"defgh", b"ijk", eof=True)  # 11 bytes
        lines = BoundedLineReader(reader, timeout=1.0)
        assert await lines.read_exactly(9) == b"abcdefghi"
        assert await lines.read_exactly(2) == b"jk"
        assert await lines.read_exactly(1) == b""  # exhausted

    async def test_read_exactly_returns_partial_at_eof(self):
        reader = _reader(b"abc", eof=True)
        lines = BoundedLineReader(reader, timeout=1.0)
        assert await lines.read_exactly(10) == b"abc"
        assert await lines.read_exactly(4) == b""

    async def test_read_exactly_timeout_when_silent_peer(self):
        reader = asyncio.StreamReader()  # nothing fed, no EOF
        lines = BoundedLineReader(reader, timeout=0.05)
        with pytest.raises(asyncio.TimeoutError):
            await lines.read_exactly(4)


class TestSanitizeHeaderValue:
    def test_strips_crlf_injection(self):
        assert sanitize_header_value("evil\r\nX-Injected: 1") == "evilX-Injected: 1"

    def test_strips_lone_cr_and_lf(self):
        assert sanitize_header_value("host\rname\nvalue") == "hostnamevalue"

    def test_strips_control_characters_and_del(self):
        raw = "a\x00b\x01c\x1fd\x7fe"
        assert sanitize_header_value(raw) == "abcde"

    def test_keeps_printable_ascii_and_spaces(self):
        assert sanitize_header_value("example.com: 80 path") == "example.com: 80 path"

    def test_empty_and_clean_input(self):
        assert sanitize_header_value("") == ""
        assert sanitize_header_value("plain") == "plain"

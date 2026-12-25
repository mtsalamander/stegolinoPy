"""Tests for core/netio.py: bounded line reads and header sanitization.
Last updated: 2026-12-25 00:53

What it is for:
    Verifies the two shared hardening primitives every network-facing
    module relies on: read_line_bounded() (hard byte cap against a peer
    streaming data without newlines, plus pushback of bytes after the
    first newline) and sanitize_header_value() (CR/LF and control-character
    stripping so user-controlled target strings cannot inject header lines).

Flow:
    read_line_bounded() is driven through a real asyncio.StreamReader fed
    with hand-crafted byte streams (no sockets needed); sanitize_header_value()
    is a pure function tested directly.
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
        # refuse the pushback; the helper must degrade gracefully instead
        # of raising AssertionError.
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

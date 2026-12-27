"""SSH server probe: identification banner + KEXINIT algorithm analysis.
Last updated: 2026-12-27 20:32

What it is for:
    Tells whether an SSH server is listening on a port and which algorithms
    it offers: sends the probe's client identification string, captures the
    server's SSH banner, and decodes the server's first binary transport
    packet (the KEXINIT, SSH_MSG_KEXINIT) with
    analysis.protocols.parse_ssh_kexinit.

Flow:
    1. Target has no port -> nothing to do, return [].
    2. Connect, send the client identity "SSH-2.0-...", read the server's
       identification banner (bounded read).
    3. Try to read the server's first transport-packet frame (4-byte length
       + frame); if its payload starts with message number 20, parse the
       KEXINIT algorithm lists.
    4. Emit one Finding with the banner + parsed KEXINIT fields (the capture
       keeps the full wire exchange: banner line + the raw KEXINIT binary
       packet frame); connection errors, non-SSH services, and timeouts emit
       nothing.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import asyncio
import logging
import struct

from stegolinopy.analysis.protocols import parse_ssh_kexinit
from stegolinopy.core.models import Finding, ScanContext, Target
from stegolinopy.core.module import ScanModule
from stegolinopy.core.netio import read_line_bounded
from stegolinopy.i18n import tr

logger = logging.getLogger(__name__)

#: Largest transport-packet frame we buffer from an untrusted peer. Real
#: KEXINIT packets are far below this; the cap bounds hostile servers.
_MAX_FRAME_BYTES = 64 * 1024

#: The identification string this probe sends (RFC 4253 §4.2 software version).
_CLIENT_IDENTITY = b"SSH-2.0-stegolinopy_probe\r\n"


class SshProbeModule(ScanModule):
    """Send an SSH client identity, then read the server banner + KEXINIT."""

    name = "sshprobe"

    async def run(self, target: Target, ctx: ScanContext) -> list[Finding]:
        if target.port is None:
            return []

        banner = ""
        banner_line = b""
        kexinit: dict[str, str] = {}
        kexinit_wire = b""
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(target.host, target.port),
                timeout=ctx.timeout,
            )
            try:
                writer.write(_CLIENT_IDENTITY)
                await writer.drain()
                banner_line = await read_line_bounded(reader, ctx.timeout)
                banner = banner_line.decode("utf-8", errors="replace").strip()
                kexinit, kexinit_wire = await self._read_kexinit(reader, ctx.timeout)
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    logger.debug("sshprobe writer close failed", exc_info=True)
        except Exception:
            logger.debug("sshprobe module failed on %s", target, exc_info=True)

        # Only report real SSH servers: a non-SSH service (or a closed port)
        # must not produce a finding with garbage in the banner field.
        if not banner.startswith("SSH-") and not kexinit:
            return []

        summary_parts: list[str] = []
        if banner:
            summary_parts.append(tr("summary.sshprobe_banner", banner=banner))
        if kexinit:
            kex = kexinit.get("Key Exchange Algorithms", "")
            summary_parts.append(
                tr("summary.sshprobe_kex", kex=kex.split(",")[0] if kex else "?")
            )
        logger.info("sshprobe: %s -> %s", target, "; ".join(summary_parts) or "(kexinit only)")

        data: dict[str, object] = {"server_banner": banner}
        if kexinit:
            data["kexinit"] = kexinit
        # Capture keeps the full wire exchange: the banner line plus the raw
        # KEXINIT binary-packet frame (length header + payload), so the
        # hexdump view shows real SSH transport bytes, not just the banner.
        capture = (banner_line + kexinit_wire) or None
        return [
            Finding(
                module=self.name,
                target=target,
                severity="info",
                summary="; ".join(summary_parts),
                data=data,
                capture=capture,
            )
        ]

    async def _read_kexinit(
        self, reader: asyncio.StreamReader, timeout: float
    ) -> tuple[dict[str, str], bytes]:
        """Read the server's first transport packet and decode a KEXINIT payload.

        Returns the parsed algorithm fields plus the raw wire bytes (the 4-byte
        length header and the framed packet, exactly as the peer sent them) so
        the caller can keep them as capture data. The first packet after the
        version exchange is the server's KEXINIT (message number 20), sent
        unencrypted — that is the whole point of the message. Anything else
        (short read, timeout, wrong message number) yields ({}, b"") — the
        probe never fails hard on a weird peer.
        """
        try:
            header = await asyncio.wait_for(reader.readexactly(4), timeout)
            length = struct.unpack(">I", header)[0]
            if length == 0 or length > _MAX_FRAME_BYTES:
                return {}, b""
            frame = await asyncio.wait_for(reader.readexactly(length), timeout)
        except Exception:
            logger.debug("sshprobe: no KEXINIT frame from peer", exc_info=True)
            return {}, b""
        padding_length = frame[0]
        if padding_length >= length:
            return {}, b""
        payload = frame[1 : length - padding_length]
        layers = parse_ssh_kexinit(payload)
        if not layers:
            return {}, b""
        return {field.name: field.value for field in layers[0].fields}, header + frame

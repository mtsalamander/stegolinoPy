"""TLS certificate inspection with real wire capture.
Last updated: 2026-12-25 00:53

What it is for:
    Connects to a TLS service, completes the handshake, and reports the
    server certificate (subject, issuer, expiry) plus the negotiated
    protocol version and cipher suite.

Flow:
    1. Target has no port -> nothing to do, return [].
    2. Start a local tee proxy (analysis.capture.WireCapture) that forwards
       every byte to the real target while recording both directions.
    3. Connect through the proxy with TLS (trusting the configured CA or a
       custom ScanContext.ssl_context) and complete the handshake.
    4. Extract the peer certificate, version, and cipher; read the captured
       wire bytes (the genuine handshake) and emit one Finding with them as
       the capture.
    5. Any handshake failure (e.g. untrusted self-signed cert) -> emit nothing.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import asyncio
import logging

from stegolinopy.analysis.capture import WireCapture
from stegolinopy.core.models import Finding, ScanContext, Target
from stegolinopy.core.module import ScanModule
from stegolinopy.i18n import tr

logger = logging.getLogger(__name__)


class TlsProbeModule(ScanModule):
    """Fetch and inspect the TLS certificate of a target."""

    name = "tlsprobe"

    async def run(self, target: Target, ctx: ScanContext) -> list[Finding]:
        if target.port is None:
            return []

        capture = WireCapture(target.host, target.port)
        try:
            proxy_port = capture.start()
        except OSError:
            logger.debug("tlsprobe: could not start capture proxy for %s", target)
            return []

        try:
            ssl_ctx = ctx.get_ssl_context()
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection("127.0.0.1", proxy_port, ssl=ssl_ctx),
                timeout=ctx.timeout,
            )
            try:
                ssl_obj = writer.get_extra_info("ssl_object")
                if not ssl_obj:
                    return []

                cert = ssl_obj.getpeercert()
                if not cert:
                    logger.debug("tlsprobe: no peer certificate for %s", target)
                    return []

                subject = dict(x[0] for x in cert.get("subject", ()))
                issuer = dict(x[0] for x in cert.get("issuer", ()))
                not_after = cert.get("notAfter", "")
                version = ssl_obj.version()
                cipher = ssl_obj.cipher()
                logger.info(
                    "tlsprobe: %s -> subject=%s issuer=%s version=%s cipher=%s",
                    target, subject.get("commonName", "?"), issuer.get("commonName", "?"), version,
                    cipher[0] if cipher else "?",
                )

                # Best effort: give the capture pump threads a moment to flush
                # before snapshotting. Under heavy load the capture may still
                # be incomplete — the finding remains valid without it.
                await asyncio.sleep(0.05)
                wire = capture.data()
                frames = capture.frames()

                return [
                    Finding(
                        module=self.name,
                        target=target,
                        severity="info",
                        summary=tr(
                            "summary.tls_cert",
                            subject=subject.get("commonName", "unknown"),
                            issuer=issuer.get("commonName", "unknown"),
                        ),
                        data={
                            "subject": subject,
                            "issuer": issuer,
                            "not_after": not_after,
                            "version": version,
                            "cipher": cipher,
                        },
                        capture=wire or None,
                        frames=frames,
                    )
                ]
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    logger.debug("tlsprobe writer close failed", exc_info=True)
        except Exception:
            logger.debug("tlsprobe module failed on %s", target, exc_info=True)
        finally:
            capture.stop()

        return []

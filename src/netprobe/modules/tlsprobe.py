"""TLS certificate inspection with real wire capture.

TLS/SSL certificate inspection with real wire capture.

The probe connects through a local tee proxy (analysis.capture.WireCapture),
so the finding carries the genuine TLS handshake bytes from the wire.
"""

from __future__ import annotations

import asyncio

from netprobe.analysis.capture import WireCapture
from netprobe.core.models import Finding, ScanContext, Target
from netprobe.core.module import ScanModule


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
                    return []

                subject = dict(x[0] for x in cert.get("subject", ()))
                issuer = dict(x[0] for x in cert.get("issuer", ()))
                not_after = cert.get("notAfter", "")
                version = ssl_obj.version()
                cipher = ssl_obj.cipher()

                await asyncio.sleep(0.05)
                wire = capture.data()

                return [
                    Finding(
                        module=self.name,
                        target=target,
                        severity="info",
                        summary=(
                            f"TLS cert for {subject.get('commonName', 'unknown')} "
                            f"issued by {issuer.get('commonName', 'unknown')}"
                        ),
                        data={
                            "subject": subject,
                            "issuer": issuer,
                            "not_after": not_after,
                            "version": version,
                            "cipher": cipher,
                        },
                        capture=wire or None,
                    )
                ]
            finally:
                writer.close()
        except Exception:
            pass
        finally:
            capture.stop()

        return []
"""CVE lookup for services behind open ports (NVD API).
Last updated: 2026-12-29 18:26

What it is for:
    For every scanned (host, port), identifies the software behind the port
    (service catalog name + banner-derived product/version), then queries the
    NVD CVE API and reports matching vulnerabilities as Findings. Only
    private/reserved addresses are scanned by default (RestrictionPolicy).

Flow:
    1. Target has no port (or port 0 = full sweep) -> nothing to do, return [].
    2. Probe the port for a banner (HTTP ports get a HEAD request so the
       Server header reveals product+version).
    3. Derive the CPE product from the banner text first, falling back to the
       service catalog name; extract the version from the banner/Server header.
    4. Query the NVD API (via analysis/nvd.py, throttled to the free-API rate
       limit) and emit one Finding per CVE (severity mapped from the CVSS
       score), plus one info Finding summarising the query.
    5. Unknown product -> one info Finding (lookup hint); API failure -> one
       info Finding with the error.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import asyncio
import logging

from stegolinopy.analysis.nvd import (
    CveLookupError,
    NvdClient,
    cpe_match_string,
    product_from_service,
    product_from_text,
    severity_to_finding_severity,
    version_from_banner,
)
from stegolinopy.core.models import Finding, ScanContext, Target
from stegolinopy.core.module import ScanModule
from stegolinopy.core.netio import BoundedLineReader, sanitize_header_value
from stegolinopy.i18n import tr
from stegolinopy.services import lookup

logger = logging.getLogger(__name__)

# Ports where a HEAD request is sent to read the Server header (the HTTP
# convention). Any other port is probed with a plain banner read.
_HTTP_PORTS = (80, 443, 8080, 8443)


def _looks_like_http(line: str) -> bool:
    """True when a banner line is an HTTP status line ("HTTP/1.1 ...").

    Used to recognise HTTP services on non-standard ports (which a fixed
    port list cannot know about); _probe() then follows up with a HEAD
    request so the Server header (product+version) reaches the CVE lookup.
    """
    return line.strip().upper().startswith("HTTP/")


# Maximum header lines read from an HTTP response.
_MAX_HEADERS = 16

# The NVD free API throttles to ~5 requests per 30 s (the sliding-window
# limiter in analysis/nvd.py), so a sweep over many ports spends most of its
# time waiting for rate-limit slots. ctx.timeout alone could therefore be too
# small to ever complete a lookup; the CVE module declares this value as its
# timeout_floor so the runner always grants at least this much per target.
_NVD_LOOKUP_TIMEOUT = 15.0


def _shorten(text: str, limit: int = 160) -> str:
    """Truncate a CVE description for the one-line summary."""
    text = text.strip()
    if len(text) <= limit:
        return text
    return text[: limit - 1] + "…"


class CveScanModule(ScanModule):
    """Look up CVEs for the software behind each scanned port."""

    name = "cve"

    # The NVD free API throttles to ~5 requests per 30 s (see
    # analysis/nvd.py); a sweep over many ports is rate-limit-bound, so the
    # module declares a floor the runner honours (engine/runner.py).
    timeout_floor = _NVD_LOOKUP_TIMEOUT

    def __init__(self, client: NvdClient | None = None) -> None:
        self._client_cache = client

    def _client(self) -> NvdClient:
        """Lazily build (and reuse) the NVD client so throttling is shared."""
        if self._client_cache is None:
            self._client_cache = NvdClient()
        return self._client_cache

    async def run(self, target: Target, ctx: ScanContext) -> list[Finding]:
        # Port 0 means "scan every port" (portscan semantics): a CVE lookup
        # needs one concrete port to identify the service behind it.
        if target.port is None or target.port == 0:
            return []

        ctx.check()
        service = lookup(target.port)
        findings: list[Finding] = []

        banner = await self._probe(target, ctx)
        product = product_from_text(banner) or product_from_service(service.name)
        if product is None:
            findings.append(
                Finding(
                    module=self.name,
                    target=target,
                    severity="info",
                    summary=tr("summary.cve_no_product", service=service.name),
                    key="no-product",
                    data={"port": target.port, "service": service.name},
                )
            )
            return findings

        vendor, product_name = product
        version = self._version_from(banner, target.port)

        try:
            hits = await asyncio.wait_for(
                asyncio.to_thread(self._client().search, vendor, product_name, version),
                timeout=max(ctx.timeout, _NVD_LOOKUP_TIMEOUT),
            )
            logger.info(
                "cve: NVD lookup for %s %s %s returned %d hit(s)",
                vendor, product_name, version or "*", len(hits),
            )
        except (CveLookupError, asyncio.TimeoutError) as exc:
            # TimeoutError is caught as well: when the rate-limited API is
            # slower than the module budget, report it like any other lookup
            # failure instead of letting the runner drop every finding. (The
            # orphaned to_thread worker cannot be cancelled — stdlib threads
            # run to completion — but NvdClient's own timeouts bound it.)
            reason = str(exc) or "timeout"
            logger.warning("cve: NVD lookup failed for %s: %s", target, reason)
            findings.append(
                Finding(
                    module=self.name,
                    target=target,
                    severity="info",
                    summary=tr("summary.cve_lookup_failed", error=reason),
                    key="lookup-failed",
                    data={
                        "port": target.port,
                        "service": service.name,
                        "product": product_name,
                        "version": version,
                    },
                )
            )
            return findings

        findings.append(
            Finding(
                module=self.name,
                target=target,
                severity="info",
                summary=tr(
                    "summary.cve_query",
                    product=product_name,
                    version=version or "*",
                    count=len(hits),
                ),
                key="query",
                data={
                    "port": target.port,
                    "service": service.name,
                    "product": product_name,
                    "version": version,
                    "cpe": cpe_match_string(vendor, product_name, version),
                    "total": len(hits),
                },
            )
        )

        for hit in hits:
            logger.info(
                "cve: %s [%s, CVSS %s] on %s",
                hit.id, hit.severity or "?", _format_score(hit.base_score), target,
            )
            findings.append(
                Finding(
                    module=self.name,
                    target=target,
                    severity=severity_to_finding_severity(hit.severity, hit.base_score),
                    summary=tr(
                        "summary.cve",
                        id=hit.id,
                        severity=hit.severity or tr("cve.severity_unknown"),
                        score=_format_score(hit.base_score),
                        description=_shorten(hit.description),
                    ),
                    key=f"cve:{hit.id}",
                    data={
                        "cve": hit.to_dict(),
                        "service": service.name,
                        "product": product_name,
                        "version": version,
                    },
                )
            )

        return findings

    async def _probe(self, target: Target, ctx: ScanContext) -> str:
        """Grab the service banner; for HTTP ports send HEAD and read headers."""
        use_tls = target.port in (443, 8443)
        try:
            ssl_ctx = ctx.get_ssl_context() if use_tls else None
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(target.host, target.port, ssl=ssl_ctx),
                timeout=ctx.timeout,
            )
            try:
                lines = BoundedLineReader(reader, ctx.timeout)
                if target.port in _HTTP_PORTS:
                    request = (
                        f"HEAD / HTTP/1.1\r\n"
                        f"Host: {sanitize_header_value(target.host)}\r\n"
                        f"User-Agent: stegolinopy\r\n"
                        f"\r\n"
                    )
                    writer.write(request.encode())
                    await writer.drain()
                    return await self._read_http_headers(lines)
                # Unknown port: peek at the first line. An HTTP status line
                # means this is really an HTTP service on a non-standard
                # port, so follow up with a HEAD request for the headers.
                line = await lines.next_line()
                text = line.decode("utf-8", errors="replace").strip()
                if _looks_like_http(text):
                    return await self._http_head(lines, writer, target)
                return text
            finally:
                writer.close()
        except Exception:
            logger.debug("cve probe failed on %s", target, exc_info=True)
            return ""

    async def _read_http_headers(self, lines: BoundedLineReader) -> str:
        """Read up to _MAX_HEADERS header lines from a just-sent HEAD request.

        Every line read is bounded in time (`timeout`, derived from the
        caller's ScanContext) and in volume (core/netio.BoundedLineReader):
        a hostile server must not be able to stream unbounded data into
        memory or outrun the module's budget.
        """
        header_lines: list[str] = []
        for _ in range(_MAX_HEADERS):
            try:
                line = await lines.next_line()
            except Exception:
                # Timeout or connection error: report the headers read so far.
                break
            if not line:
                break
            text = line.decode("utf-8", errors="replace").strip()
            if not text:
                break
            header_lines.append(text)
        return "\n".join(header_lines)

    async def _http_head(
        self,
        lines: BoundedLineReader,
        writer: asyncio.StreamWriter,
        target: Target,
    ) -> str:
        """Send a HEAD request on an already-connected HTTP socket and read headers."""
        try:
            request = (
                f"HEAD / HTTP/1.1\r\n"
                f"Host: {sanitize_header_value(target.host)}\r\n"
                f"User-Agent: stegolinopy\r\n"
                f"\r\n"
            )
            writer.write(request.encode())
            await writer.drain()
            return await self._read_http_headers(lines)
        except Exception:
            logger.debug("HEAD follow-up failed on %s", target, exc_info=True)
            return ""

    @staticmethod
    def _version_from(banner: str, port: int) -> str | None:
        """Product version from a banner; HTTP responses use the Server header only.

        A bare HTTP status line ("HTTP/1.1 200 OK") must not be mistaken for
        a product version, so HTTP responses only yield a version when the
        server actually sent a Server header with a version in it.
        """
        if port in _HTTP_PORTS or _looks_like_http(banner.splitlines()[0] if banner else ""):
            for line in banner.splitlines():
                if line.lower().startswith("server:"):
                    return version_from_banner(line.split(":", 1)[1].strip())
            return None
        return version_from_banner(banner)


def _format_score(score: float | None) -> str:
    """Render a CVSS score for the summary line ('-' when absent)."""
    return f"{score:.1f}" if score is not None else "-"

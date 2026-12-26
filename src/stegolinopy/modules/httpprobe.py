"""HTTP/HTTPS HEAD probe (captures raw response bytes).
Last updated: 2026-12-25 22:09

What it is for:
    Fetches the HTTP response headers of a target and reports the server
    identity (status line, Server header, etc.), then rates the response's
    security headers (HSTS, CSP, X-Content-Type-Options, X-Frame-Options,
    Referrer-Policy) as findings. The severity policy lives here, like the
    other probe-level policies; header parsing stays trivial on purpose.

Flow:
    1. Target has no port -> nothing to do, return [].
    2. Connect (optionally TLS for 443/8443) and send a HEAD request.
    3. Read response lines up to the blank line separating headers from body.
    4. Emit one info Finding (status line, parsed headers, raw capture) plus
       one finding per security-header issue (_security_issues policy).
    5. Connection errors or timeouts -> emit nothing.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import asyncio
import logging

from stegolinopy.core.models import Finding, ScanContext, Severity, Target
from stegolinopy.core.module import ScanModule
from stegolinopy.core.netio import BoundedLineReader, sanitize_header_value
from stegolinopy.i18n import tr

logger = logging.getLogger(__name__)

_MAX_HEADERS = 16

#: HSTS max-age (seconds) the policy expects at minimum: one year.
_MIN_HSTS_MAX_AGE = 31536000

#: Severity per security-header issue code (the policy's ordering contract:
#: medium first, then low).
_ISSUE_SEVERITY: dict[str, Severity] = {
    "hsts_missing": "medium",
    "csp_missing": "medium",
    "hsts_weak": "low",
    "xcto_missing": "low",
    "xfo_missing": "low",
    "referrer_missing": "low",
}


def _header_map(headers: list[str]) -> dict[str, str]:
    """Lowercase-name -> value map of raw "Name: value" header lines.

    The status line (no colon) is skipped; on duplicates the first value
    wins. Header names are case-insensitive per RFC 9110.
    """
    result: dict[str, str] = {}
    for line in headers:
        name, sep, value = line.partition(":")
        if not sep:
            continue
        key = name.strip().lower()
        if key and key not in result:
            result[key] = value.strip()
    return result


def _hsts_max_age(value: str) -> int | None:
    """Parse the max-age directive out of an HSTS header value.

    None when the header carries no parseable max-age — an HSTS header
    without a usable max-age is ignored by browsers, so the policy treats
    it the same as a missing header.
    """
    for part in value.split(";"):
        part = part.strip().lower()
        if part.startswith("max-age="):
            try:
                return int(part[len("max-age="):])
            except ValueError:
                return None
    return None


def _csp_has_frame_ancestors(value: str) -> bool:
    """True when a Content-Security-Policy defines frame-ancestors.

    frame-ancestors is the modern replacement for X-Frame-Options, so its
    presence suppresses the "no clickjacking protection" finding.
    """
    for directive in value.split(";"):
        parts = directive.split(None, 1)
        if parts and parts[0].lower() == "frame-ancestors":
            return True
    return False


def _security_issues(headers: dict[str, str], use_tls: bool) -> list[str]:
    """The security-header policy: which issues does this response have?

    Pure function (no I/O, no tr()). HSTS is only rated over TLS — a browser
    must ignore Strict-Transport-Security delivered over plain HTTP (RFC
    6797 §8.1), so flagging it there would be noise. Returns issue codes in
    severity order.
    """
    issues: list[str] = []

    # Medium: transport security and the XSS/clickjacking workhorse.
    hsts_max_age = _hsts_max_age(headers.get("strict-transport-security", "")) if use_tls else None
    if use_tls and hsts_max_age is None:
        issues.append("hsts_missing")
    csp = headers.get("content-security-policy", "")
    if not csp:
        issues.append("csp_missing")

    # Low: the hardening headers.
    if use_tls and hsts_max_age is not None and hsts_max_age < _MIN_HSTS_MAX_AGE:
        issues.append("hsts_weak")
    if headers.get("x-content-type-options", "").lower() != "nosniff":
        issues.append("xcto_missing")
    if "x-frame-options" not in headers and not _csp_has_frame_ancestors(csp):
        issues.append("xfo_missing")
    if "referrer-policy" not in headers:
        issues.append("referrer_missing")

    return issues


def _issue_payload(code: str, headers: dict[str, str]) -> dict[str, object]:
    """JSON-serialisable details for one issue code (for data payloads)."""
    if code == "hsts_weak":
        max_age = _hsts_max_age(headers.get("strict-transport-security", ""))
        return {"issue": code, "max_age": max_age if max_age is not None else 0}
    return {"issue": code}


def _issue_summary(code: str, headers: dict[str, str]) -> str:
    """User-facing summary for one security-header issue code."""
    if code == "hsts_weak":
        max_age = _hsts_max_age(headers.get("strict-transport-security", ""))
        return tr("summary.header_hsts_weak", max_age=max_age if max_age is not None else 0)
    if code == "hsts_missing":
        return tr("summary.header_hsts_missing")
    if code == "csp_missing":
        return tr("summary.header_csp_missing")
    if code == "xcto_missing":
        return tr("summary.header_xcto_missing")
    if code == "xfo_missing":
        return tr("summary.header_xfo_missing")
    return tr("summary.header_referrer_missing")


class HttpProbeModule(ScanModule):
    """Send a HEAD request and capture basic response info."""

    name = "httpprobe"

    async def run(self, target: Target, ctx: ScanContext) -> list[Finding]:
        if target.port is None:
            return []

        use_tls = target.port in (443, 8443)
        try:
            ssl_ctx = ctx.get_ssl_context() if use_tls else None
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(target.host, target.port, ssl=ssl_ctx),
                timeout=ctx.timeout,
            )
            try:
                request = f"HEAD / HTTP/1.1\r\nHost: {sanitize_header_value(target.host)}\r\n\r\n"
                writer.write(request.encode())
                await writer.drain()

                chunks: list[bytes] = []
                headers: list[str] = []
                lines = BoundedLineReader(reader, ctx.timeout)
                for _ in range(_MAX_HEADERS):
                    # Bounded read: a hostile server streaming data without
                    # newlines must not be able to exhaust memory, and the
                    # leftover bytes survive a close-after-response race.
                    line = await lines.next_line()
                    if not line:
                        break
                    chunks.append(line)
                    text = line.decode("utf-8", errors="replace").strip()
                    if text:
                        headers.append(text)
                    if text == "":
                        break

                raw = b"".join(chunks)
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    logger.debug("httpprobe writer close failed", exc_info=True)

            if raw:
                status_line = headers[0] if headers else ""
                logger.info("httpprobe: %s -> %s", target, status_line or "(no response)")
                findings = [
                    Finding(
                        module=self.name,
                        target=target,
                        severity="info",
                        summary=status_line,
                        data={"status_line": status_line, "headers": headers},
                        capture=raw,
                    )
                ]
                header_map = _header_map(headers)
                for code in _security_issues(header_map, use_tls):
                    findings.append(
                        Finding(
                            module=self.name,
                            target=target,
                            severity=_ISSUE_SEVERITY[code],
                            summary=_issue_summary(code, header_map),
                            data=_issue_payload(code, header_map),
                        )
                    )
                return findings
        except Exception:
            logger.debug("httpprobe module failed on %s", target, exc_info=True)

        return []

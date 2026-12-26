"""TLS certificate inspection with real wire capture.
Last updated: 2026-12-25 22:09

What it is for:
    Connects to a TLS service, completes the handshake, and reports the
    server certificate (subject, issuer, expiry, key strength, SAN names)
    plus the negotiated protocol version and cipher suite. Certificate
    problems (expired, self-signed, weak key, hostname mismatch, ...) are
    rated findings with their own severity — this module owns the policy;
    the pure decoding lives in analysis/certs.cert_facts().

Flow:
    1. Target has no port -> nothing to do, return [].
    2. Start a local tee proxy (analysis.capture.WireCapture) that forwards
       every byte to the real target while recording both directions.
    3. Connect through the proxy with TLS (trusting the configured CA or a
       custom ScanContext.ssl_context). If verification fails, retry once
       with a permissive context through the same proxy so the certificate
       can still be inspected and rated.
    4. Decode the peer certificate DER into CertFacts, apply the severity
       policy (_certificate_issues), and emit one info finding (the main
       certificate view, carrying the genuine wire capture) plus one finding
       per detected issue.
    5. Any other handshake failure (plaintext server, reset, timeout) ->
       emit nothing.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import asyncio
import datetime
import ipaddress
import logging
import math
import ssl
from dataclasses import dataclass

from stegolinopy.analysis.capture import WireCapture
from stegolinopy.analysis.certs import CertFacts, cert_facts, is_rsa_algorithm
from stegolinopy.core.models import Finding, ScanContext, Severity, Target
from stegolinopy.core.module import ScanModule
from stegolinopy.i18n import tr

logger = logging.getLogger(__name__)

#: Signature algorithm names that are no longer considered safe.
_WEAK_SIGNATURES = frozenset({
    "md2WithRSAEncryption",
    "md5WithRSAEncryption",
    "sha1WithRSAEncryption",
    "ecdsa-with-SHA1",
})

#: RSA keys shorter than this (in bits) are reported as weak. EC keys are
#: never judged by bit count alone — a P-256 point is 33 bytes yet offers
#: ~128-bit security, so key length would misjudge them.
_MIN_RSA_BITS = 2048

#: Certificates expiring within this window are reported as "expiring soon".
_EXPIRING_SOON_DAYS = 30

#: Severity per certificate issue code (the policy's ordering contract).
_ISSUE_SEVERITY: dict[str, Severity] = {
    "expired": "high",
    "hostname_mismatch": "high",
    "self_signed": "medium",
    "weak_signature": "medium",
    "weak_key": "medium",
    "not_yet_valid": "medium",
    "expiring_soon": "low",
}


def _permissive_context() -> ssl.SSLContext:
    """A client context that accepts any certificate (retry path only)."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def _same_ip(entry: str, host: str) -> bool:
    """True when `entry` and `host` denote the same IP address."""
    try:
        return ipaddress.ip_address(entry) == ipaddress.ip_address(host)
    except ValueError:
        return False


def _dns_covers(names: list[str], host: str) -> bool:
    """True when any SAN dNSName covers `host` (case-insensitive).

    Wildcard entries follow the RFC 6125 convention: "*.example.com" covers
    exactly one further label ("www.example.com" yes, "a.www.example.com"
    no).
    """
    host = host.lower()
    for name in names:
        name = name.lower()
        if name == host:
            return True
        if name.startswith("*.") and host.count(".") == name.count(".") and host.endswith(name[2:]):
            return True
    return False


def _covers_host(facts: CertFacts, host: str) -> bool:
    """Does the certificate cover `host`?

    IP targets match SAN iPAddress entries; DNS targets match SAN dNSName
    entries or — when the certificate carries no DNS SAN at all — the
    subject commonName (RFC 6125 fallback for legacy certificates).
    """
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if facts.san_dns:
            return _dns_covers(facts.san_dns, host)
        common_name = next((value for name, value in facts.subject if name == "commonName"), "")
        return bool(common_name) and _dns_covers([common_name], host)
    return any(_same_ip(entry, host) for entry in facts.san_ips)


def _certificate_issues(facts: CertFacts, host: str, now: datetime.datetime) -> list[str]:
    """The severity policy: which certificate issues does this certificate have?

    Pure function (no I/O, no tr()): `now` is injected so tests can pin
    time. Returns issue codes in severity order (high first).
    """
    issues: list[str] = []

    # High: validity window and identity.
    if facts.not_after is not None and facts.not_after <= now:
        issues.append("expired")
    if not _covers_host(facts, host):
        issues.append("hostname_mismatch")

    # Medium: trust model and cryptography.
    if facts.issuer and facts.issuer == facts.subject:
        issues.append("self_signed")
    if facts.signature_algorithm in _WEAK_SIGNATURES:
        issues.append("weak_signature")
    if (
        is_rsa_algorithm(facts.spki_algorithm)
        and facts.key_bits is not None
        and facts.key_bits < _MIN_RSA_BITS
    ):
        issues.append("weak_key")
    if facts.not_before is not None and facts.not_before > now:
        issues.append("not_yet_valid")

    # Low: expiry horizon.
    if (
        facts.not_after is not None
        and facts.not_after > now
        and facts.not_after - now <= datetime.timedelta(days=_EXPIRING_SOON_DAYS)
    ):
        issues.append("expiring_soon")

    return issues


def _iso(moment: datetime.datetime | None) -> str:
    return moment.isoformat() if moment is not None else ""


def _human(moment: datetime.datetime | None) -> str:
    return f"{moment:%Y-%m-%d %H:%M} UTC" if moment is not None else ""


def _dn_display(dn: list[tuple[str, str]]) -> str:
    """Best-effort human name for a DN: commonName, else first value."""
    for name, value in dn:
        if name == "commonName":
            return value
    return dn[0][1] if dn else "unknown"


def _issue_payload(code: str, facts: CertFacts, host: str, now: datetime.datetime) -> dict[str, object]:
    """JSON-serialisable details for one issue code (for data payloads)."""
    if code == "expired":
        return {"issue": code, "not_after": _iso(facts.not_after)}
    if code == "not_yet_valid":
        return {"issue": code, "not_before": _iso(facts.not_before)}
    if code == "hostname_mismatch":
        return {"issue": code, "host": host}
    if code == "weak_signature":
        return {"issue": code, "algorithm": facts.signature_algorithm}
    if code == "weak_key":
        return {"issue": code, "key_bits": facts.key_bits, "algorithm": facts.spki_algorithm}
    if code == "expiring_soon":
        days = 0
        if facts.not_after is not None:
            days = math.ceil((facts.not_after - now).total_seconds() / 86400)
        return {"issue": code, "not_after": _iso(facts.not_after), "days": days}
    return {"issue": code}  # self_signed


def _issue_summary(code: str, facts: CertFacts, host: str, now: datetime.datetime) -> str:
    """User-facing summary for one issue code (tr()-translated)."""
    subject = _dn_display(facts.subject)
    if code == "expired":
        return tr("summary.cert_expired", subject=subject, not_after=_human(facts.not_after))
    if code == "not_yet_valid":
        return tr("summary.cert_not_yet_valid", subject=subject, not_before=_human(facts.not_before))
    if code == "self_signed":
        return tr("summary.cert_self_signed", subject=subject)
    if code == "hostname_mismatch":
        return tr("summary.cert_hostname_mismatch", subject=subject, host=host)
    if code == "weak_signature":
        return tr("summary.cert_weak_signature", subject=subject, algorithm=facts.signature_algorithm)
    if code == "weak_key":
        return tr("summary.cert_weak_key", subject=subject, bits=facts.key_bits)
    if code == "expiring_soon":
        days = 0
        if facts.not_after is not None:
            days = math.ceil((facts.not_after - now).total_seconds() / 86400)
        return tr("summary.cert_expiring_soon", subject=subject, not_after=_human(facts.not_after), days=days)
    return code


@dataclass(frozen=True, slots=True)
class _Handshake:
    """Everything the probe needs from a completed TLS connection.

    Read while the connection is still open: closing the writer shuts the
    SSL object down, after which getpeercert()/version()/cipher() raise.
    """

    der: bytes | None
    verify_error: str | None
    version: str | None
    cipher: tuple[str, str, int] | None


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
            handshake = await self._connect(ctx, proxy_port)
            if handshake is None or handshake.der is None:
                if handshake is not None:
                    logger.debug("tlsprobe: no peer certificate for %s", target)
                return []
            facts = cert_facts(handshake.der)
            if facts is None:
                logger.debug("tlsprobe: undecodable certificate for %s", target)
                return []

            subject = dict(facts.subject)
            issuer = dict(facts.issuer)
            logger.info(
                "tlsprobe: %s -> subject=%s issuer=%s version=%s cipher=%s verified=%s",
                target, subject.get("commonName", "?"), issuer.get("commonName", "?"),
                handshake.version, handshake.cipher[0] if handshake.cipher else "?",
                handshake.verify_error is None,
            )

            # Best effort: give the capture pump threads a moment to flush
            # before snapshotting. Under heavy load the capture may still
            # be incomplete — the finding remains valid without it.
            await asyncio.sleep(0.05)
            wire = capture.data()
            frames = capture.frames()

            now = datetime.datetime.now(datetime.timezone.utc)
            findings = [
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
                        "not_before": _iso(facts.not_before),
                        "not_after": _iso(facts.not_after),
                        "version": handshake.version,
                        "cipher": handshake.cipher,
                        "trusted": handshake.verify_error is None,
                        "verify_error": handshake.verify_error,
                        "signature_algorithm": facts.signature_algorithm,
                        "key_bits": facts.key_bits,
                        "san_dns": facts.san_dns,
                        "san_ips": facts.san_ips,
                        "serial": facts.serial,
                    },
                    capture=wire or None,
                    frames=frames,
                )
            ]
            for code in _certificate_issues(facts, target.host, now):
                findings.append(
                    Finding(
                        module=self.name,
                        target=target,
                        severity=_ISSUE_SEVERITY[code],
                        summary=_issue_summary(code, facts, target.host, now),
                        data=_issue_payload(code, facts, target.host, now),
                    )
                )
            return findings
        except Exception:
            logger.debug("tlsprobe module failed on %s", target, exc_info=True)
            return []
        finally:
            capture.stop()

    async def _connect(self, ctx: ScanContext, proxy_port: int) -> _Handshake | None:
        """Complete a TLS handshake through the capture proxy.

        Returns None when no TLS connection could be made at all. Otherwise
        a _Handshake carrying the peer certificate DER (None for anonymous
        cipher suites), the negotiated version/cipher, and verify_error —
        the exception text when the configured context rejected the
        certificate and the permissive retry was used.
        """
        verify_error: str | None = None
        try:
            _reader, writer = await asyncio.wait_for(
                asyncio.open_connection("127.0.0.1", proxy_port, ssl=ctx.get_ssl_context()),
                timeout=ctx.timeout,
            )
        except ssl.SSLCertVerificationError as exc:
            # The configured context rejected the certificate. Verification
            # failures fail fast, so retrying once with a permissive context
            # through the same proxy is cheap — and it is what lets the
            # probe report on untrusted/self-signed certificates at all.
            verify_error = str(exc)
            logger.debug("tlsprobe: certificate verification failed: %s", exc)
            try:
                _reader, writer = await asyncio.wait_for(
                    asyncio.open_connection("127.0.0.1", proxy_port, ssl=_permissive_context()),
                    timeout=ctx.timeout,
                )
            except Exception:
                logger.debug("tlsprobe: unverified retry failed", exc_info=True)
                return None
        except Exception:
            logger.debug("tlsprobe: TLS connection failed", exc_info=True)
            return None

        ssl_obj = writer.get_extra_info("ssl_object")
        der: bytes | None = None
        version: str | None = None
        cipher: tuple[str, str, int] | None = None
        if ssl_obj is not None:
            try:
                der = ssl_obj.getpeercert(binary_form=True)
                version = ssl_obj.version()
                cipher = ssl_obj.cipher()
            except Exception:
                logger.debug("tlsprobe: peer certificate unreadable", exc_info=True)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            logger.debug("tlsprobe writer close failed", exc_info=True)
        return _Handshake(der=der, verify_error=verify_error, version=version, cipher=cipher)

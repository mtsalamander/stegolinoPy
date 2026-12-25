"""NVD vulnerability lookup: service-name mapping, banner version parsing, CVE API client.
Last updated: 2026-12-25 00:53

What it is for:
    The data layer of the cve scan module. It maps a service name to a CPE
    product (vendor/product), parses version numbers out of service banner
    lines, and queries the NVD CVE API (services.nvd.nist.gov) using only
    the stdlib (urllib).

Flow:
    1. product_from_service() maps a service name (e.g. "ssh", "httpd")
       onto a CPE (vendor, product) pair; unknown services return None.
    2. version_from_banner() extracts the version number from a banner line.
    3. cpe_match_string() builds the cpe:2.3 virtual match string.
    4. NvdClient.search() queries the API and normalises each record into a
       CveHit. The client throttles itself to respect the free-API rate
       limit (~5 requests per 30 s without an API key) and backs off on
       HTTP 403/429.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import collections
import json
import logging
import os
import re
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass

from stegolinopy.core.models import Severity  # re-exported for convenience

logger = logging.getLogger(__name__)

NVD_API_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
USER_AGENT = "stegolinopy-cve-module"

# The NVD API caps resultsPerPage at 2000.
_MAX_PAGE = 2000

# Sanity cap on a single API response body: a popular product with 2000 CVEs
# can produce a large JSON document, but anything beyond this is treated as
# a malfunction rather than buffered into memory without bound.
_MAX_RESPONSE_BYTES = 64 << 20  # 64 MiB

# Service name -> CPE (vendor, product). Names are matched case-insensitively
# against the normalised service name, exact match first, then longest
# substring. Vendor names must match the NVD CPE dictionary exactly (e.g.
# OpenSSH is "openbsd", not "openssh"); a wrong vendor silently matches zero
# CVEs. Products not listed here yield no product (the module emits a
# lookup hint instead).
_SERVICE_TO_PRODUCT: dict[str, tuple[str, str]] = {
    "httpd": ("apache", "http_server"),
    "apache": ("apache", "http_server"),
    "http": ("apache", "http_server"),
    "https": ("apache", "http_server"),
    "grafana": ("grafana", "grafana"),
    "ollama": ("ollama", "ollama"),
    "nginx": ("nginx", "nginx"),
    "openssh": ("openbsd", "openssh"),
    "ssh": ("openbsd", "openssh"),
    "dropbear": ("dropbear", "dropbear"),
    "libssh": ("libssh", "libssh"),
    "vsftpd": ("vsftpd_project", "vsftpd"),
    "proftpd": ("proftpd", "proftpd"),
    "pure-ftpd": ("pureftpd", "pure-ftpd"),
    "filezilla": ("filezilla", "filezilla"),
    "postfix": ("postfix", "postfix"),
    "exim": ("exim", "exim"),
    "sendmail": ("sendmail", "sendmail"),
    "dovecot": ("dovecot", "dovecot"),
    "imap": ("cyrus", "imap"),
    "openssl": ("openssl", "openssl"),
    "gnutls": ("gnu", "gnutls"),
    "mysql": ("mysql", "mysql"),
    "mariadb": ("mariadb", "mariadb"),
    "postgresql": ("postgresql", "postgresql"),
    "redis": ("redis", "redis"),
    "mongodb": ("mongodb", "mongodb"),
    "memcached": ("memcached", "memcached"),
    "elasticsearch": ("elastic", "elasticsearch"),
    "lighttpd": ("lighttpd", "lighttpd"),
    "haproxy": ("haproxy", "haproxy"),
    "squid": ("squid-cache", "squid"),
    "bind": ("isc", "bind"),
    "unbound": ("unbound", "unbound"),
    "dnsmasq": ("dnsmasq", "dnsmasq"),
    "openvpn": ("openvpn", "openvpn"),
    "wireguard": ("wireguard", "wireguard"),
    "strongswan": ("strongswan", "strongswan"),
    "cisco": ("cisco", "ios"),
    "ios": ("cisco", "ios"),
    "junos": ("juniper", "junos"),
    "routeros": ("mikrotik", "routeros"),
    "tomcat": ("apache", "tomcat"),
    "jetty": ("eclipse", "jetty"),
    "iis": ("microsoft", "internet_information_server"),
    "smb": ("samba", "samba"),
    "samba": ("samba", "samba"),
    "snmp": ("net-snmp", "net-snmp"),
    "rpcbind": ("oracle", "rpcbind"),
    "portmap": ("oracle", "rpcbind"),
    "msrpc": ("microsoft", "windows"),
    "winrm": ("microsoft", "windows"),
}


def _norm(s: str) -> str:
    """Normalise a name for matching: lowercase, keep only [a-z0-9]."""
    return re.sub(r"[^a-z0-9]", "", s.lower())


def _match_product(norm: str) -> tuple[str, str] | None:
    """Resolve a normalised name to a CPE product (exact, then longest substring)."""
    if not norm:
        return None
    if norm in _SERVICE_TO_PRODUCT:
        return _SERVICE_TO_PRODUCT[norm]
    best: tuple[str, str] | None = None
    best_len = 0
    for name, product in _SERVICE_TO_PRODUCT.items():
        if _norm(name) in norm and len(name) > best_len:
            best = product
            best_len = len(name)
    return best


def product_from_service(service: str) -> tuple[str, str] | None:
    """Map a service name to a CPE (vendor, product) pair.

    Matching is case-insensitive: exact match wins, otherwise the longest
    catalog hint that is a substring of the name. Unknown services return
    None so the caller can report a lookup hint instead of guessing.
    """
    return _match_product(_norm(service)) if service else None


# Banner token -> CPE (vendor, product), used to identify the software from
# the banner text itself (the service catalog name is the fallback). Longest
# hint wins, so "openssh" beats "ssh" when the banner carries both. Vendor
# names must match the NVD CPE dictionary (OpenSSH is "openbsd").
_BANNER_HINTS: list[tuple[str, tuple[str, str]]] = [
    ("openssh", ("openbsd", "openssh")),
    ("dropbear", ("dropbear", "dropbear")),
    ("libssh", ("libssh", "libssh")),
    ("nginx", ("nginx", "nginx")),
    ("apache", ("apache", "http_server")),
    ("httpd", ("apache", "http_server")),
    ("tomcat", ("apache", "tomcat")),
    ("jetty", ("eclipse", "jetty")),
    ("lighttpd", ("lighttpd", "lighttpd")),
    ("proftpd", ("proftpd", "proftpd")),
    ("pure-ftpd", ("pureftpd", "pure-ftpd")),
    ("vsftpd", ("vsftpd_project", "vsftpd")),
    ("postfix", ("postfix", "postfix")),
    ("exim", ("exim", "exim")),
    ("sendmail", ("sendmail", "sendmail")),
    ("dovecot", ("dovecot", "dovecot")),
    ("openssl", ("openssl", "openssl")),
    ("gnutls", ("gnu", "gnutls")),
    ("mysql", ("mysql", "mysql")),
    ("mariadb", ("mariadb", "mariadb")),
    ("postgresql", ("postgresql", "postgresql")),
    ("redis", ("redis", "redis")),
    ("mongodb", ("mongodb", "mongodb")),
    ("memcached", ("memcached", "memcached")),
    ("elasticsearch", ("elastic", "elasticsearch")),
    ("haproxy", ("haproxy", "haproxy")),
    ("squid", ("squid-cache", "squid")),
    ("bind", ("isc", "bind")),
    ("unbound", ("unbound", "unbound")),
    ("dnsmasq", ("dnsmasq", "dnsmasq")),
    ("openvpn", ("openvpn", "openvpn")),
    ("wireguard", ("wireguard", "wireguard")),
    ("strongswan", ("strongswan", "strongswan")),
    ("samba", ("samba", "samba")),
    ("snmp", ("net-snmp", "net-snmp")),
    ("grafana", ("grafana", "grafana")),
    ("ollama", ("ollama", "ollama")),
]


def product_from_text(banner: str) -> tuple[str, str] | None:
    """Extract a CPE (vendor, product) from banner text itself.

    Scans for known product hints anywhere in the (lowercased) text — e.g.
    "SSH-2.0-OpenSSH_8.9p1 Debian-3" yields the openssh product — and falls
    back to the service catalog. Returns None when nothing matches.
    """
    if not banner:
        return None
    lowered = banner.lower()
    best: tuple[str, str] | None = None
    best_len = 0
    for hint, product in _BANNER_HINTS:
        if hint in lowered and len(hint) > best_len:
            best = product
            best_len = len(hint)
    return best


# Version-like tokens in banner strings. The primary pattern matches dotted
# versions ("8.9", "1.18.0", "10.0", "3.0.3"); the fallback matches single
# numeric tokens ("Debian-3"). Dotted versions win when present. The token
# may start mid-word ("OpenSSH_9.6" -> "9.6"), so no leading \b.
_VERSION_RE = re.compile(r"(\d+(?:\.\d+)+)(?![\d.])")
_NUMBER_RE = re.compile(r"(\d+)")


def version_from_banner(banner: str) -> str | None:
    """Extract the product version from a service banner line.

    "SSH-2.0-OpenSSH_8.9p1 Debian-3" -> "8.9". Banners carry several numbers
    (protocol version, product version, trailing build numbers), so the
    heuristic is: prefer the last dotted version ("8.9", "1.18.0"), else the
    last numeric token.
    """
    if not banner:
        return None
    matches = _VERSION_RE.findall(banner)
    if matches:
        return matches[-1]
    numbers = _NUMBER_RE.findall(banner)
    if numbers:
        return numbers[-1]
    return None


def cpe_match_string(vendor: str, product: str, version: str | None) -> str:
    """Build a cpe:2.3 virtual match string; version "*" means "any version"."""
    ver = version if version else "*"
    return f"cpe:2.3:a:{vendor}:{product}:{ver}:*:*:*:*:*:*:*"


_SEVERITY_LABELS: dict[Severity, str] = {"high": "HIGH", "medium": "MEDIUM", "low": "LOW", "info": "NONE"}


def severity_to_finding_severity(severity: str, score: float | None) -> Severity:
    """Map an NVD severity label onto the stegolinopy Severity literal."""
    if severity in ("CRITICAL", "HIGH"):
        return "high"
    if severity == "MEDIUM":
        return "medium"
    if severity == "LOW":
        return "low"
    if score is not None:
        return _severity_for_score(score)
    return "info"


def _severity_for_score(score: float) -> Severity:
    """Map a CVSS base score onto the stegolinopy Severity literal."""
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low"


@dataclass(frozen=True, slots=True)
class CveHit:
    """One normalised CVE entry returned by the NVD API."""

    id: str
    published: str
    last_modified: str
    status: str
    description: str
    base_score: float | None
    severity: str
    source: str

    def to_dict(self) -> dict[str, object]:
        return {
            "id": self.id,
            "published": self.published,
            "last_modified": self.last_modified,
            "status": self.status,
            "description": self.description,
            "base_score": self.base_score,
            "severity": self.severity,
            "source": self.source,
        }


class CveLookupError(Exception):
    """Raised when the NVD API cannot be reached or returns an error."""


class _RateLimiter:
    """Thread-safe sliding-window rate limiter.

    The NVD free API allows ~5 requests per 30 s without an API key. A
    fixed "sleep_between" throttle serialises every request behind one
    lock, so N lookups take N*sleep seconds — long enough that a per-module
    timeout cancels the later ones. A sliding window instead allows bursts
    up to the limit and only blocks when the window is full.
    """

    def __init__(self, max_requests: float, window_seconds: float) -> None:
        self._max_requests = max_requests
        self._window = window_seconds
        self._lock = threading.Lock()
        self._timestamps: collections.deque[float] = collections.deque()

    def acquire(self) -> None:
        """Block until a request slot is available."""
        if self._max_requests <= 0 or self._window <= 0:
            return
        while True:
            with self._lock:
                now = time.monotonic()
                # Drop timestamps that have slid out of the window.
                while self._timestamps and now - self._timestamps[0] >= self._window:
                    self._timestamps.popleft()
                if len(self._timestamps) < self._max_requests:
                    self._timestamps.append(now)
                    return
                wait = self._window - (now - self._timestamps[0])
            # Sleep OUTSIDE the lock: holding it across the sleep would
            # serialise every concurrent caller behind one waiter, which is
            # exactly what the sliding window is meant to avoid.
            if wait > 0:
                time.sleep(wait)


class NvdClient:
    """Thin client for the NVD CVE API 2.0 (stdlib urllib only).

    Deliberately simple and synchronous: one search() call per query, which
    the scan module runs via asyncio.to_thread(). The client throttles
    itself to respect the free-API rate limit (~5 requests per 30 s without
    an API key) and backs off on HTTP 403/429.

    An API key raises the limit (NVD: ~30 req/30 s with a key, ~50 req/30 s
    for bulk): set the NVD_API_KEY environment variable, or pass api_key
    explicitly. The key is never logged.
    """

    def __init__(
        self,
        base_url: str = NVD_API_BASE,
        api_key: str | None = None,
        user_agent: str = USER_AGENT,
        max_requests: float = 5,
        window_seconds: float = 30.0,
        max_retries: int = 3,
        timeout: float = 20.0,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        self._base_url = base_url
        # Explicit parameter wins; otherwise fall back to the NVD_API_KEY
        # environment variable (never logged, never echoed in errors).
        self._api_key = api_key if api_key is not None else (os.environ.get("NVD_API_KEY") or "").strip() or None
        self._user_agent = user_agent
        self._max_retries = max_retries
        self._timeout = timeout
        # Default to the system trust store; tests and users can override.
        self._ssl_context = ssl_context or _default_ssl_context()
        self._rate_limiter = _RateLimiter(max_requests, window_seconds)

    def search(self, vendor: str, product: str, version: str | None) -> list[CveHit]:
        """Query the NVD API for CVEs matching one CPE product/version.

        Raises CveLookupError on network or HTTP failure after retries.
        """
        match = cpe_match_string(vendor, product, version)
        body = self._get(self._url(match))
        return self._parse(body)

    def _url(self, match: str) -> str:
        params = {"virtualMatchString": match, "resultsPerPage": str(_MAX_PAGE)}
        return f"{self._base_url}?{urllib.parse.urlencode(params)}"

    def _get(self, url: str) -> str:
        last_error: Exception | None = None
        for attempt in range(self._max_retries):
            try:
                self._throttle()
                logger.debug("NVD GET %s (attempt %d/%d)", url, attempt + 1, self._max_retries)
                request = urllib.request.Request(url, method="GET")
                request.add_header("User-Agent", self._user_agent)
                request.add_header("Accept", "application/json")
                if self._api_key:
                    request.add_header("apiKey", self._api_key)
                with urllib.request.urlopen(request, timeout=self._timeout, context=self._ssl_context) as response:  # nosec B310
                    body = response.read(_MAX_RESPONSE_BYTES + 1)
                if len(body) > _MAX_RESPONSE_BYTES:
                    raise CveLookupError(
                        f"NVD API response exceeds the {_MAX_RESPONSE_BYTES // (1 << 20)} MiB sanity cap"
                    )
                return body.decode("utf-8", errors="replace")
            except urllib.error.HTTPError as exc:
                last_error = exc
                if exc.code in (403, 429):
                    logger.warning("NVD API rate-limited (HTTP %d); backing off", exc.code)
                    self._backoff(attempt)
                    continue
                raise CveLookupError(f"NVD API HTTP {exc.code}: {exc.reason}") from exc
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                last_error = exc
                logger.debug("NVD request failed: %s", exc)
                self._backoff(attempt)
        raise CveLookupError(f"NVD API unreachable after {self._max_retries} attempts: {last_error}")

    def _throttle(self) -> None:
        """Block until the rate limit allows another request.

        Thread-safe: scan modules call search() via asyncio.to_thread, so
        several worker threads can hit this at once. The sliding window in
        _RateLimiter lets up to max_requests through per window instead of
        serialising every request behind a fixed delay.
        """
        self._rate_limiter.acquire()

    def _backoff(self, attempt: int) -> None:
        time.sleep(min(2.0**attempt, 15.0))

    def _parse(self, body: str) -> list[CveHit]:
        try:
            data = json.loads(body)
        except json.JSONDecodeError as exc:
            raise CveLookupError(f"NVD API returned invalid JSON: {exc}") from exc
        hits: list[CveHit] = []
        for item in data.get("vulnerabilities", []):
            cve = item.get("cve", {})
            description = ""
            for desc in cve.get("descriptions", []):
                if desc.get("lang") == "en":
                    description = desc.get("value", "")
                    break
            score, severity = _extract_metrics(cve)
            hits.append(
                CveHit(
                    id=cve.get("id", ""),
                    published=cve.get("published", ""),
                    last_modified=cve.get("lastModified", ""),
                    status=cve.get("vulnStatus", ""),
                    description=description,
                    base_score=score,
                    severity=severity,
                    source=cve.get("sourceIdentifier", ""),
                )
            )
        return hits


def _extract_metrics(cve: dict) -> tuple[float | None, str]:
    """Pick the best CVSS score + severity label from a raw NVD CVE record."""
    best_score: float | None = None
    best_severity = ""
    metrics = cve.get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for entry in metrics.get(key) or []:
            data = entry.get("cvssData", {})
            score = data.get("baseScore")
            severity = data.get("baseSeverity", "")
            if isinstance(score, (int, float)) and (best_score is None or score > best_score):
                best_score = float(score)
                best_severity = severity
    if best_severity:
        return best_score, best_severity
    if best_score is not None:
        return best_score, _SEVERITY_LABELS[_severity_for_score(best_score)]
    return None, ""


# CA bundle locations to fall back through when Python's default trust store
# is empty (framework Python installs on macOS ship without cert.pem).
_CA_BUNDLE_CANDIDATES: tuple[str, ...] = (
    "/etc/ssl/cert.pem",
    "/private/etc/ssl/cert.pem",
    "/private/etc/ssl/openssl.cnf",
)


def _default_ssl_context() -> ssl.SSLContext:
    """An SSL context that verifies against a working trust store.

    Tries Python's default first; if that has no CA file (common on macOS
    framework installs), falls back to the system bundle paths. A context the
    caller passes in always wins over this.
    """
    context = ssl.create_default_context()
    if _has_trust_store(context):
        return context
    for path in _CA_BUNDLE_CANDIDATES:
        if os.path.exists(path):
            try:
                candidate = ssl.create_default_context(cafile=path)
                if _has_trust_store(candidate):
                    return candidate
            except OSError:
                logger.debug("CA bundle %s could not be loaded", path, exc_info=True)
    logger.warning("no CA trust store found; NVD lookups will fail certificate verification")
    return context


def _has_trust_store(context: ssl.SSLContext) -> bool:
    """True if the context loads any CA certificates (a real trust store)."""
    try:
        return bool(context.get_ca_certs())
    except Exception:
        return False

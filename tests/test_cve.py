"""Tests for the NVD analysis layer (analysis/nvd.py) and the cve scan module.
Last updated: 2026-12-25 14:20

What it is for:
    Verifies service->CPE product mapping, banner version extraction,
    severity mapping, NVD API JSON parsing, and the end-to-end cve module
    against a real local banner server (same style as the other module tests).

Flow:
    Pure-python unit tests for the helpers, then real loopback fixtures from
    conftest.py (banner_server) to drive CveScanModule.run() with a stubbed
    NvdClient (network-free).
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import os

import pytest

from stegolinopy.analysis.nvd import (
    CveHit,
    CveLookupError,
    NvdClient,
    cpe_match_string,
    product_from_service,
    product_from_text,
    severity_to_finding_severity,
    version_from_banner,
)
from stegolinopy.core.models import Finding, ScanContext, Target
from stegolinopy.engine.runner import ScanRunner
from stegolinopy.modules import default_registry
from stegolinopy.modules.cve import CveScanModule, _format_score, _shorten

# ---------------------------------------------------------------------------
# Service name -> CPE product mapping
# ---------------------------------------------------------------------------


def test_product_from_service_exact_match() -> None:
    assert product_from_service("nginx") == ("nginx", "nginx")
    assert product_from_service("httpd") == ("apache", "http_server")
    assert product_from_service("SSH") == ("openbsd", "openssh")
    assert product_from_service("grafana") == ("grafana", "grafana")
    assert product_from_service("ollama") == ("ollama", "ollama")


def test_product_from_service_substring_match() -> None:
    # Unknown names resolve via the longest catalog hint that is a substring.
    assert product_from_service("nginx-custom") == ("nginx", "nginx")
    assert product_from_service("my-openssh-server") == ("openbsd", "openssh")


def test_product_from_service_unknown_returns_none() -> None:
    assert product_from_service("") is None
    assert product_from_service("totally-unknown-service") is None


# ---------------------------------------------------------------------------
# Banner version extraction
# ---------------------------------------------------------------------------


def test_version_from_banner_dotted() -> None:
    assert version_from_banner("SSH-2.0-OpenSSH_8.9p1 Debian-3") == "8.9"
    assert version_from_banner("nginx/1.18.0 (Ubuntu)") == "1.18.0"
    assert version_from_banner("220 (vsFTPd 3.0.3)") == "3.0.3"


def test_version_from_banner_number_fallback() -> None:
    assert version_from_banner("smtpd 3") == "3"


def test_version_from_banner_empty_or_numeric_free() -> None:
    assert version_from_banner("") is None
    assert version_from_banner("no numbers here") is None


def test_product_from_text() -> None:
    assert product_from_text("SSH-2.0-OpenSSH_8.9p1 Debian-3") == ("openbsd", "openssh")
    assert product_from_text("nginx/1.18.0") == ("nginx", "nginx")
    assert product_from_text("Grafana v10.4.1") == ("grafana", "grafana")
    assert product_from_text("ollama/0.1.29") == ("ollama", "ollama")
    assert product_from_text("") is None


def test_cpe_match_string() -> None:
    assert cpe_match_string("openbsd", "openssh", "8.9") == "cpe:2.3:a:openbsd:openssh:8.9:*:*:*:*:*:*:*"
    assert cpe_match_string("openbsd", "openssh", None) == "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*"


# ---------------------------------------------------------------------------
# Severity mapping
# ---------------------------------------------------------------------------


def test_severity_to_finding_severity_labels() -> None:
    assert severity_to_finding_severity("CRITICAL", 9.8) == "high"
    assert severity_to_finding_severity("HIGH", 7.5) == "high"
    assert severity_to_finding_severity("MEDIUM", 5.0) == "medium"
    assert severity_to_finding_severity("LOW", 2.0) == "low"


def test_severity_to_finding_severity_score_fallback() -> None:
    assert severity_to_finding_severity("", 9.0) == "high"
    assert severity_to_finding_severity("", 4.0) == "medium"
    assert severity_to_finding_severity("", 0.1) == "low"
    assert severity_to_finding_severity("", None) == "info"


# ---------------------------------------------------------------------------
# NVD API response parsing
# ---------------------------------------------------------------------------


def _nvd_payload() -> str:
    return """
    {
      "resultsPerPage": 1,
      "vulnerabilities": [
        {
          "cve": {
            "id": "CVE-2021-44228",
            "published": "2021-12-10",
            "lastModified": "2023-11-07",
            "vulnStatus": "Analyzed",
            "sourceIdentifier": "nvd@nist.gov",
            "descriptions": [
              {"lang": "en", "value": "Log4Shell vulnerability"},
              {"lang": "de", "value": "deutsche Beschreibung"}
            ],
            "metrics": {
              "cvssMetricV31": [
                {"cvssData": {"baseScore": 7.5, "baseSeverity": "HIGH"}}
              ],
              "cvssMetricV2": [
                {"cvssData": {"baseScore": 9.3}}
              ]
            }
          }
        }
      ]
    }
    """


def test_nvd_client_parse_picks_best_score_and_english_description() -> None:
    client = NvdClient()
    hits = client._parse(_nvd_payload())
    assert len(hits) == 1
    hit = hits[0]
    assert hit.id == "CVE-2021-44228"
    assert hit.description == "Log4Shell vulnerability"
    # Best of the two metric sets wins (V31 7.5 beats nothing; V2 9.3 wins).
    assert hit.base_score == 9.3
    assert hit.severity == "HIGH"
    d = hit.to_dict()
    assert d["id"] == "CVE-2021-44228"
    assert d["base_score"] == 9.3


def test_nvd_client_parse_empty_vulnerabilities() -> None:
    client = NvdClient()
    assert client._parse('{"vulnerabilities": []}') == []


def test_nvd_client_parse_invalid_json_raises() -> None:
    client = NvdClient()
    with pytest.raises(CveLookupError):
        client._parse("not json at all")


def test_nvd_client_search_url_contains_cpe() -> None:
    client = NvdClient(base_url="http://example.invalid/api")
    url = client._url(cpe_match_string("openbsd", "openssh", "8.9"))
    assert url.startswith("http://example.invalid/api?")
    assert "virtualMatchString=cpe" in url


def test_nvd_client_api_key_from_env(monkeypatch) -> None:
    # The NVD_API_KEY environment variable is the documented way to lift
    # the unauthenticated rate limit; surrounding whitespace is trimmed.
    monkeypatch.setenv("NVD_API_KEY", "  secret-key  ")
    assert NvdClient()._api_key == "secret-key"


def test_nvd_client_explicit_api_key_wins_over_env(monkeypatch) -> None:
    monkeypatch.setenv("NVD_API_KEY", "env-key")
    assert NvdClient(api_key="explicit-key")._api_key == "explicit-key"


def test_nvd_client_blank_env_api_key_is_ignored(monkeypatch) -> None:
    monkeypatch.setenv("NVD_API_KEY", "   ")
    assert NvdClient()._api_key is None


def test_nvd_client_no_env_api_key(monkeypatch) -> None:
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    assert NvdClient()._api_key is None


# ---------------------------------------------------------------------------
# Small helpers used by the module's finding summaries
# ---------------------------------------------------------------------------


def test_shorten_truncates() -> None:
    assert _shorten("x" * 200) == "x" * 159 + "…"
    assert _shorten("short") == "short"


def test_format_score() -> None:
    assert _format_score(9.33) == "9.3"
    assert _format_score(None) == "-"


# ---------------------------------------------------------------------------
# End-to-end: CveScanModule against a real loopback banner server
# ---------------------------------------------------------------------------


class StubNvdClient:
    """Network-free stand-in for NvdClient.search()."""

    def __init__(self, hits: list[CveHit] | None = None, error: Exception | None = None) -> None:
        self._hits = hits or []
        self._error = error
        self.calls: list[tuple[str, str, str | None]] = []

    def search(self, vendor: str, product: str, version: str | None) -> list[CveHit]:
        self.calls.append((vendor, product, version))
        if self._error is not None:
            raise self._error
        return self._hits


def _hit(cve_id: str = "CVE-2021-44228", severity: str = "HIGH", score: float | None = 7.5) -> CveHit:
    return CveHit(
        id=cve_id,
        published="2021-12-10",
        last_modified="2023-11-07",
        status="Analyzed",
        description="A test vulnerability",
        base_score=score,
        severity=severity,
        source="nvd@nist.gov",
    )


async def test_cve_module_skips_targets_without_port() -> None:
    module = CveScanModule(client=StubNvdClient())
    assert await module.run(Target(host="127.0.0.1"), ScanContext(timeout=1.0)) == []
    assert await module.run(Target(host="127.0.0.1", port=0), ScanContext(timeout=1.0)) == []


async def test_cve_module_reports_hits_with_severity() -> None:
    # Real loopback server speaking an OpenSSH-style banner so the module
    # derives a known product (openssh) and queries the (stubbed) API.
    import asyncio as aio
    import contextlib

    async def handle(reader, writer):
        writer.write(b"SSH-2.0-OpenSSH_8.9p1 Debian-3\r\n")
        await writer.drain()
        writer.close()
        with contextlib.suppress(Exception):
            await writer.wait_closed()

    server = await aio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        stub = StubNvdClient(hits=[_hit()])
        module = CveScanModule(client=stub)
        target = Target(host="127.0.0.1", port=port)
        findings = await module.run(target, ScanContext(timeout=2.0))

        # One info query-summary finding + one finding per CVE hit.
        summaries = [f for f in findings if f.severity == "info" and "NVD" in f.summary]
        assert len(summaries) == 1
        assert "openssh" in summaries[0].summary
        cve_findings = [f for f in findings if f.severity != "info"]
        assert len(cve_findings) == 1
        assert cve_findings[0].severity == "high"
        assert cve_findings[0].data["cve"]["id"] == "CVE-2021-44228"
        assert stub.calls == [("openbsd", "openssh", "8.9")]
    finally:
        server.close()
        await server.wait_closed()


async def test_cve_module_unknown_service_without_product(banner_server: int) -> None:
    # banner_server sends "TESTBANNER 1.0" — no known product hint, and the
    # test port is not in the service catalog, so the module must emit a single
    # info finding (lookup hint) and query the API zero times.
    stub = StubNvdClient(hits=[_hit()])
    module = CveScanModule(client=stub)
    findings = await module.run(Target(host="127.0.0.1", port=banner_server), ScanContext(timeout=2.0))
    assert len(findings) == 1
    assert findings[0].severity == "info"
    assert findings[0].summary.find("unknown") != -1 or "service" in findings[0].summary.lower()
    assert stub.calls == []


async def test_cve_module_error_path_with_known_banner() -> None:
    import asyncio as aio
    import contextlib

    async def handle(reader, writer):
        writer.write(b"SSH-2.0-OpenSSH_8.9p1\r\n")
        await writer.drain()
        writer.close()
        with contextlib.suppress(Exception):
            await writer.wait_closed()

    server = await aio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        stub = StubNvdClient(error=CveLookupError("rate limited"))
        module = CveScanModule(client=stub)
        findings = await module.run(Target(host="127.0.0.1", port=port), ScanContext(timeout=2.0))
        assert len(findings) == 1
        assert findings[0].severity == "info"
        assert "rate limited" in findings[0].summary
        assert len(stub.calls) == 1
    finally:
        server.close()
        await server.wait_closed()


async def test_cve_module_registered_in_default_registry() -> None:
    registry = default_registry()
    assert "cve" in registry.names()
    module = registry.get("cve")
    assert isinstance(module, CveScanModule)


async def test_cve_module_in_full_run() -> None:
    # The runner fan-out picks the cve module up automatically; with a stubbed
    # client the run must complete and produce findings for the reachable target.
    import asyncio as aio
    import contextlib

    async def handle(reader, writer):
        writer.write(b"SSH-2.0-OpenSSH_8.9p1\r\n")
        await writer.drain()
        writer.close()
        with contextlib.suppress(Exception):
            await writer.wait_closed()

    server = await aio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        stub = StubNvdClient(hits=[_hit(), _hit(cve_id="CVE-2021-44229", severity="LOW", score=3.3)])
        runner = ScanRunner([CveScanModule(client=stub)], concurrency=4)
        targets = [Target(host="127.0.0.1", port=port), Target(host="127.0.0.1", port=port)]
        report = await runner.run(targets, ctx=ScanContext(timeout=2.0))
        assert len(report.findings) >= 6  # per target: 1 summary + 2 CVE hits
        assert all(f.module == "cve" for f in report.findings)
        assert len(stub.calls) == 2
    finally:
        server.close()
        await server.wait_closed()


# ---------------------------------------------------------------------------
# GUI: CVE detail window on double-click
# ---------------------------------------------------------------------------


def _gui_app():
    """Create the main window; skip unless GUI tests are opted in.

    GUI tests open real windows and would scramble the desktop, so they
    are excluded unless STEGOLINOPYPY_GUI_TESTS is set.
    """
    if not os.environ.get("STEGOLINOPYPY_GUI_TESTS"):
        pytest.skip("GUI tests excluded by default; set STEGOLINOPYPY_GUI_TESTS=1 to run them")
    pytest.importorskip("tkinter")
    from stegolinopy.gui import App

    try:
        app = App()
    except Exception as exc:  # no display / headless CI
        pytest.skip(f"no display for GUI test: {exc}")
    app.withdraw()
    return app


def _cve_finding() -> Finding:
    return Finding(
        module="cve",
        target=Target(host="192.168.1.10", port=22),
        severity="high",
        summary="CVE-2021-44228 [HIGH, CVSS 7.5]: test",
        data={
            "port": 22,
            "service": "ssh",
            "product": "openssh",
            "version": "8.9",
            "cpe": "cpe:2.3:a:openbsd:openssh:8.9:*:*:*:*:*:*:*",
            "total": 1,
            "cve": {
                "id": "CVE-2021-44228",
                "published": "2021-12-10",
                "last_modified": "2023-11-07",
                "status": "Analyzed",
                "description": "A test vulnerability description",
                "base_score": 7.5,
                "severity": "HIGH",
                "source": "nvd@nist.gov",
            },
        },
    )


def _collect_window_text(app) -> str:
    """Snapshot all text of the most recently opened Toplevel and close it."""
    import tkinter as tk

    tops = [w for w in app.winfo_children() if isinstance(w, tk.Toplevel)]
    assert tops, "no CVE detail window was opened"
    win = tops[-1]
    chunks: list[str] = []

    def walk(widget) -> None:
        for child in widget.winfo_children():
            try:
                text = child.cget("text")
            except Exception:
                text = None
            if isinstance(text, str) and text:
                chunks.append(text)
            if isinstance(child, tk.Text):
                chunks.append(child.get("1.0", "end-1c"))
            walk(child)

    walk(win)
    win.destroy()
    return "\n".join(chunks)


def test_cve_window_shows_all_fields() -> None:
    app = _gui_app()
    try:
        app._show_cve_details(_cve_finding())
        app.update()
        text = _collect_window_text(app)
        # Every NVD field is present, plus the justification.
        for expected in (
            "CVE-2021-44228",
            "HIGH",
            "7.5",
            "2021-12-10",
            "2023-11-07",
            "Analyzed",
            "nvd@nist.gov",
            "A test vulnerability description",
            "192.168.1.10:22",
            "openssh",
            "8.9",
            "cpe:2.3:a:openbsd:openssh:8.9",
            "Why this CVE is reported",
        ):
            assert expected in text, f"missing {expected!r} in CVE window"
    finally:
        app.destroy()


def test_cve_window_no_version_variant() -> None:
    app = _gui_app()
    try:
        data = _cve_finding().data
        app._show_cve_details(Finding(module="cve", target=Target(host="192.168.1.10", port=22),
                                       severity="high", summary="", data={**data, "version": None}))
        app.update()
        text = _collect_window_text(app)
        assert "could not be determined" in text or "alle Versionen" in text
    finally:
        app.destroy()


def test_cve_window_ignored_for_non_cve() -> None:
    app = _gui_app()
    try:
        import tkinter as tk

        before = len([w for w in app.winfo_children() if isinstance(w, tk.Toplevel)])
        finding = Finding(module="portscan", target=Target(host="127.0.0.1", port=22),
                          severity="info", summary="port 22 open", data={})
        app._show_cve_details(finding)
        after = len([w for w in app.winfo_children() if isinstance(w, tk.Toplevel)])
        assert before == after
    finally:
        app.destroy()


def test_cve_without_nvd_data_still_opens_window() -> None:
    """A CVE finding without NVD hit data still opens a window: every click
    must give visible feedback (recorded facts + an explanation), never silence."""
    app = _gui_app()
    try:
        import tkinter as tk

        finding = Finding(module="cve", target=Target(host="192.168.1.10", port=22),
                          severity="info", summary="no known product mapping",
                          data={"port": 22, "service": "unknown"})
        app._show_cve_details(finding)
        app.update()
        tops = [w for w in app.winfo_children() if isinstance(w, tk.Toplevel)]
        assert len(tops) == 1, "a CVE finding must always give visible click feedback"
        text = _collect_window_text(app)
        assert "no known product mapping" in text
        assert ("no NVD record" in text) or ("NVD-Datensatz" in text)
    finally:
        app.destroy()


def test_cve_window_not_stacked_on_repeat_clicks() -> None:
    """The double-click path routes twice (TreeviewSelect -> _on_row_select,
    then Double-1 -> _on_row_double_click); repeat clicks must re-focus the
    one window instead of stacking duplicates (which livelocked macOS/Aqua)."""
    app = _gui_app()
    try:
        import tkinter as tk

        finding = _cve_finding()
        app._findings.append(finding)
        app._render_rows()
        app.update_idletasks()
        items = app.cve_tree.get_children()
        assert items, "no CVE row was rendered"
        app.cve_tree.selection_set(items[0])
        app._on_row_select(None)
        app._on_row_double_click(None)
        app._show_cve_details(finding)
        app.update()
        assert len([w for w in app.winfo_children() if isinstance(w, tk.Toplevel)]) == 1
    finally:
        app.destroy()


def test_cve_window_reopens_after_close_and_clear() -> None:
    """After WM_DELETE the registry forgets the window, so the next click opens
    a fresh one; _clear() closes leftover windows and drops the registry."""
    app = _gui_app()
    try:
        import tkinter as tk

        finding = _cve_finding()
        app._show_cve_details(finding)
        app.update()
        tops = [w for w in app.winfo_children() if isinstance(w, tk.Toplevel)]
        assert len(tops) == 1
        app._forget_cve_window(id(finding), finding, tops[0])
        assert not [w for w in app.winfo_children() if isinstance(w, tk.Toplevel)]
        app._show_cve_details(finding)
        app.update()
        assert len([w for w in app.winfo_children() if isinstance(w, tk.Toplevel)]) == 1
        app._clear()
        app.update()
        assert not [w for w in app.winfo_children() if isinstance(w, tk.Toplevel)]
        assert not app._cve_detail_windows
    finally:
        app.destroy()


def test_cve_window_opens_on_row_click() -> None:
    """Clicking a row in the CVE table must open the detail window."""
    app = _gui_app()
    try:
        app._findings.append(_cve_finding())
        app._render_rows()
        app.update_idletasks()
        items = app.cve_tree.get_children()
        assert items, "no CVE row was rendered"
        app.cve_tree.selection_set(items[0])
        app._on_row_select(None)
        app.update_idletasks()
        text = _collect_window_text(app)
        assert "CVE-2021-44228" in text
    finally:
        app.destroy()

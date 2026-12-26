"""Tests for the command-line interface (cli.py main()).
Last updated: 2026-12-26 21:24

What it is for:
    Drives the real CLI entry point (main()) end-to-end via monkeypatched
    sys.argv: --self-test, --osi-model, --analyze-pcap, text/JSON/CSV/HTML
    scan output, the target restriction policy (exit code 2 on blocked
    public targets), the no-targets path, and --lang validation. Scan tests
    use the real loopback servers from conftest.py (no mocks); the policy
    tests are rejected before any socket is opened, so they stay hermetic.

Flow:
    Each test patches sys.argv, calls main(), and asserts on the exit code
    plus captured stdout/stderr. An autouse fixture restores the English
    UI language after every test (main() mutates global i18n state).
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import csv
import io
import json
import sys

import pytest

from stegolinopy import i18n
from stegolinopy.cli import main
from stegolinopy.core.models import Finding, Target
from stegolinopy.output.pcap import findings_to_pcap


@pytest.fixture(autouse=True)
def _restore_language():
    """main() switches the global UI language; undo that after each test."""
    yield
    i18n.set_language("en")


def _run(argv: list[str], monkeypatch: pytest.MonkeyPatch) -> int:
    """Invoke the CLI as if launched from a shell."""
    monkeypatch.setattr(sys, "argv", ["stegolinopy", *argv])
    return main()


def test_self_test_scans_loopback_server(monkeypatch, capsys) -> None:
    rc = _run(["--self-test"], monkeypatch)
    out = capsys.readouterr().out
    assert rc == 0
    assert "Self-test OK" in out
    # The loopback server's banner must have been grabbed by the banner
    # module -- that proves the full connect -> read -> finding path ran.
    assert "STEGOLINOPY-SELFTEST" in out


def test_osi_model_prints_mapping_table(monkeypatch, capsys) -> None:
    rc = _run(["--osi-model"], monkeypatch)
    out = capsys.readouterr().out
    assert rc == 0
    assert "L7" in out and "L4" in out


def _sample_capture_findings() -> list[Finding]:
    """One TCP-probe finding with a capture, for --analyze-pcap round trips."""
    return [
        Finding(
            module="tlsprobe",
            target=Target(host="10.0.0.1", port=22),
            severity="info",
            summary="test",
            data={},
            capture=b"hello wire",
            frames=[],
        )
    ]


def test_analyze_pcap_text_output(monkeypatch, capsys, tmp_path) -> None:
    path = tmp_path / "capture.pcap"
    path.write_bytes(findings_to_pcap(_sample_capture_findings(), base_time=1000.0))
    rc = _run(["--analyze-pcap", str(path)], monkeypatch)
    out = capsys.readouterr().out
    assert rc == 0
    assert "TCP conversation: 1 packets, 10 payload bytes" in out
    assert "[info] pcap:" in out


def test_analyze_pcap_json_output(monkeypatch, capsys, tmp_path) -> None:
    path = tmp_path / "capture.pcap"
    path.write_bytes(findings_to_pcap(_sample_capture_findings(), base_time=0.0))
    rc = _run(["--analyze-pcap", str(path), "--format", "json"], monkeypatch)
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert len(payload["findings"]) == 1
    assert payload["findings"][0]["module"] == "pcap"
    assert payload["findings"][0]["target"]["host"] == "10.0.0.1"


def test_analyze_pcap_missing_file_exits_1(monkeypatch, capsys, tmp_path) -> None:
    rc = _run(["--analyze-pcap", str(tmp_path / "nope.pcap")], monkeypatch)
    assert rc == 1
    assert "Error:" in capsys.readouterr().err


def test_analyze_pcap_malformed_file_exits_1(monkeypatch, capsys, tmp_path) -> None:
    path = tmp_path / "bad.pcap"
    path.write_bytes(b"this is not a pcap file at all")
    rc = _run(["--analyze-pcap", str(path)], monkeypatch)
    assert rc == 1
    assert "not a classic libpcap file" in capsys.readouterr().err


def test_analyze_pcap_lang_de_selects_german_summary(monkeypatch, capsys, tmp_path) -> None:
    path = tmp_path / "capture.pcap"
    path.write_bytes(findings_to_pcap(_sample_capture_findings(), base_time=0.0))
    rc = _run(["--analyze-pcap", str(path), "--lang", "de"], monkeypatch)
    assert rc == 0
    assert "TCP-Konversation: 1 Pakete" in capsys.readouterr().out


def test_scan_text_output_summary(monkeypatch, capsys, banner_server: int) -> None:
    rc = _run(["127.0.0.1", "-p", str(banner_server), "--timeout", "1"], monkeypatch)
    out = capsys.readouterr().out
    assert rc == 0
    assert "Scanned" in out and "findings" in out


def test_scan_json_output_is_valid_json(monkeypatch, capsys, banner_server: int) -> None:
    rc = _run(["127.0.0.1", "-p", str(banner_server), "--format", "json", "--timeout", "1"], monkeypatch)
    out = capsys.readouterr().out
    assert rc == 0
    doc = json.loads(out)
    assert set(doc) == {"targets", "findings"}
    assert doc["targets"] == [{"host": "127.0.0.1", "port": banner_server}]


def test_scan_csv_output_parses_with_csv_module(monkeypatch, capsys, banner_server: int) -> None:
    rc = _run(["127.0.0.1", "-p", str(banner_server), "--format", "csv", "--timeout", "1"], monkeypatch)
    out = capsys.readouterr().out
    assert rc == 0
    rows = list(csv.reader(io.StringIO(out)))
    assert rows[0] == ["severity", "module", "host", "port", "summary"]
    assert len(rows) >= 2
    for row in rows[1:]:
        assert row[2] == "127.0.0.1"
        assert row[3] == str(banner_server)


def test_scan_html_output_is_a_document(monkeypatch, capsys, banner_server: int) -> None:
    rc = _run(["127.0.0.1", "-p", str(banner_server), "--format", "html", "--timeout", "1"], monkeypatch)
    out = capsys.readouterr().out
    assert rc == 0
    assert out.startswith("<!DOCTYPE html>")
    assert "<table>" in out and "</html>" in out


def test_public_target_blocked_by_default_policy(monkeypatch, capsys) -> None:
    # 8.8.8.8 is public; the default private-only policy must reject it
    # before any socket work happens (exit code 2).
    rc = _run(["8.8.8.8", "-p", "53"], monkeypatch)
    err = capsys.readouterr().err
    assert rc == 2
    assert "8.8.8.8" in err


def test_no_targets_exits_1(monkeypatch, capsys) -> None:
    rc = _run([], monkeypatch)
    err = capsys.readouterr().err
    assert rc == 1
    assert "No targets parsed" in err


def test_lang_de_selects_german_ui(monkeypatch, capsys) -> None:
    rc = _run(["--lang", "de", "--self-test"], monkeypatch)
    out = capsys.readouterr().out
    assert rc == 0
    assert "Selbsttest OK" in out


def test_unknown_lang_rejected_by_argparse(monkeypatch, capsys) -> None:
    # argparse 'choices' rejects unsupported language codes before main()
    # does any work (SystemExit code 2 from argparse itself).
    with pytest.raises(SystemExit) as excinfo:
        _run(["--lang", "xx", "--self-test"], monkeypatch)
    assert excinfo.value.code == 2

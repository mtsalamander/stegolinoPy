"""Tests for the command-line interface (cli.py main()).
Last updated: 2026-12-29 18:55

What it is for:
    Drives the real CLI entry point (main()) end-to-end via monkeypatched
    sys.argv: --self-test, --osi-model, --analyze-pcap, --wake, text/JSON/
    CSV/HTML scan output, input validation and the target restriction policy
    (exit code 2 on invalid range/port specs, oversized ranges and blocked
    public targets), the no-targets path, --lang validation, and the
    --history-list/--history-diff read-only history views (hermetic via
    STEGOLINOPYPY_HISTORY_DB). Scan tests use the real loopback servers
    from conftest.py (no mocks); the policy tests are rejected before any
    socket is opened, so they stay hermetic. The --wake tests redirect the
    magic packets at a loopback UDP listener — nothing broadcasts for real.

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

from stegolinopy import cli, i18n
from stegolinopy.cli import main
from stegolinopy.core.models import Finding, ScanReport, Target
from stegolinopy.history import HistoryStore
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


def test_analyze_pcap_oversize_file_exits_1(monkeypatch, capsys, tmp_path) -> None:
    """A capture beyond MAX_USER_FILE_BYTES is rejected before parsing."""
    monkeypatch.setattr(cli, "MAX_USER_FILE_BYTES", 16)
    path = tmp_path / "huge.pcap"
    path.write_bytes(b"\xd4\xc3\xb2\xa1" + b"x" * 64)
    rc = _run(["--analyze-pcap", str(path)], monkeypatch)
    assert rc == 1
    assert "exceeds" in capsys.readouterr().err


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


def test_missing_range_exits_1(monkeypatch, capsys) -> None:
    rc = _run([], monkeypatch)
    err = capsys.readouterr().err
    assert rc == 1
    assert i18n.tr("enter_target") in err


def test_invalid_range_exits_2(monkeypatch, capsys) -> None:
    # A malformed range spec is a user input error -> exit code 2, and the
    # rejection happens before any socket is opened.
    rc = _run(["not-a-range"], monkeypatch)
    err = capsys.readouterr().err
    assert rc == 2
    assert "Error:" in err
    assert "not-a-range" in err


def test_oversized_range_exits_2(monkeypatch, capsys) -> None:
    # 10.0.0.0/8 passes the private-only policy but exceeds the 65,536-address
    # expansion cap; it must be rejected as an input error, not scanned.
    rc = _run(["10.0.0.0/8"], monkeypatch)
    err = capsys.readouterr().err
    assert rc == 2
    assert "too large" in err


def test_invalid_port_exits_2(monkeypatch, capsys) -> None:
    # Port validation runs before any socket work; an out-of-range port is an
    # input error -> exit code 2.
    rc = _run(["127.0.0.1", "-p", "99999"], monkeypatch)
    err = capsys.readouterr().err
    assert rc == 2
    assert "invalid port: 99999" in err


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


# ---------------------------------------------------------------------------
# Wake-on-LAN explicit opt-in (--wake)
# ---------------------------------------------------------------------------


def test_wake_invalid_mac_exits_2(monkeypatch, capsys) -> None:
    # All-or-nothing validation: one invalid MAC aborts before the first
    # packet of any kind goes out (user input error -> exit code 2).
    rc = _run(["--wake", "3c:22:fb:00:11:22", "not-a-mac"], monkeypatch)
    err = capsys.readouterr().err
    assert rc == 2
    assert "invalid MAC address: not-a-mac" in err


def test_wake_valid_mac_sends_to_broadcast(monkeypatch, capsys) -> None:
    # The magic packets are redirected at a loopback listener (no broadcast
    # on the test machine); the summary line goes to stdout, exit code 0.
    import socket

    from stegolinopy.modules import wol

    listener = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    listener.bind(("127.0.0.1", 0))
    listener.settimeout(2.0)
    port = listener.getsockname()[1]
    monkeypatch.setattr(wol, "_BROADCAST_ADDR", ("127.0.0.1", port))
    try:
        rc = _run(["--wake", "3C:22:FB:00:11:22"], monkeypatch)
        out = capsys.readouterr().out
        assert rc == 0
        assert "3c:22:fb:00:11:22" in out
        data = listener.recvfrom(200)[0]
        assert data == b"\xff" * 6 + bytes.fromhex("3c22fb001122") * 16
    finally:
        listener.close()


def test_wake_send_failure_exits_1(monkeypatch, capsys) -> None:
    # An unroutable broadcast (OSError) degrades to exit code 1 with the
    # wake_send_failed message on stderr — the MAC itself was valid.
    from stegolinopy.modules import wol

    def _fail(payload: bytes, count: int = wol._PACKET_COUNT) -> None:
        raise OSError("network is unreachable")

    monkeypatch.setattr(wol, "_send_broadcast", _fail)
    rc = _run(["--wake", "3c:22:fb:00:11:22"], monkeypatch)
    err = capsys.readouterr().err
    assert rc == 1
    assert "could not be sent" in err


# ---------------------------------------------------------------------------
# Scan-history access (--history-list / --history-diff / --history-limit)
# ---------------------------------------------------------------------------


def _hist_report(*summaries: str) -> ScanReport:
    """A minimal scan report for seeding the history database.

    Each finding gets a distinct machine key (derived from its summary) so it
    is its own diff identity — like the real modules that can emit several
    detection kinds per target.
    """
    target = Target(host="127.0.0.1", port=22)
    findings = [
        Finding(module="bannerprobe", target=target, severity="info", summary=s,
                key=f"fixture:{s}")
        for s in summaries
    ]
    return ScanReport(targets=[target], findings=findings)


def _seed_history(db_path, reports: list[ScanReport]) -> None:
    with HistoryStore(db_path) as store:
        for report in reports:
            store.record(report)


def test_cli_history_list_text(monkeypatch, capsys, tmp_path) -> None:
    db = tmp_path / "history.db"
    monkeypatch.setenv("STEGOLINOPYPY_HISTORY_DB", str(db))
    _seed_history(db, [_hist_report("a"), _hist_report("b", "c")])
    rc = _run(["--history-list", "--lang", "en"], monkeypatch)
    out = capsys.readouterr().out
    assert rc == 0
    lines = out.strip().splitlines()
    assert len(lines) == 3  # header + two scan rows
    assert "scan #" in lines[0] and "findings" in lines[0]


def test_cli_history_list_json_newest_first(monkeypatch, capsys, tmp_path) -> None:
    db = tmp_path / "history.db"
    monkeypatch.setenv("STEGOLINOPYPY_HISTORY_DB", str(db))
    _seed_history(db, [_hist_report("a"), _hist_report("b", "c")])
    rc = _run(["--history-list", "--format", "json"], monkeypatch)
    payload = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert [s["n_findings"] for s in payload["scans"]] == [2, 1]
    assert {s["id"] for s in payload["scans"]} == {1, 2}
    assert all(s["duration"] >= 0 for s in payload["scans"])


def test_cli_history_list_empty_database(monkeypatch, capsys, tmp_path) -> None:
    monkeypatch.setenv("STEGOLINOPYPY_HISTORY_DB", str(tmp_path / "history.db"))
    rc = _run(["--history-list", "--lang", "en"], monkeypatch)
    assert rc == 0
    assert "No scans recorded yet." in capsys.readouterr().out


def test_cli_history_limit_caps_the_rows(monkeypatch, capsys, tmp_path) -> None:
    db = tmp_path / "history.db"
    monkeypatch.setenv("STEGOLINOPYPY_HISTORY_DB", str(db))
    _seed_history(db, [_hist_report("a"), _hist_report("b"), _hist_report("c")])
    rc = _run(["--history-list", "--history-limit", "2", "--lang", "en"], monkeypatch)
    assert rc == 0
    assert len(capsys.readouterr().out.strip().splitlines()) == 3  # header + 2 rows


def test_cli_history_diff_text_sections(monkeypatch, capsys, tmp_path) -> None:
    db = tmp_path / "history.db"
    monkeypatch.setenv("STEGOLINOPYPY_HISTORY_DB", str(db))
    _seed_history(db, [
        _hist_report("same", "goes away"),
        _hist_report("same", "appears"),
    ])
    rc = _run(["--history-diff", "1", "2", "--lang", "en"], monkeypatch)
    out = capsys.readouterr().out
    assert rc == 0
    assert "Scan 1 → Scan 2" in out
    assert "New findings (1)" in out and "appears" in out
    assert "Resolved findings (1)" in out and "goes away" in out


def test_cli_history_diff_json_payload(monkeypatch, capsys, tmp_path) -> None:
    db = tmp_path / "history.db"
    monkeypatch.setenv("STEGOLINOPYPY_HISTORY_DB", str(db))
    _seed_history(db, [
        _hist_report("same", "goes away"),
        _hist_report("same", "appears"),
    ])
    rc = _run(["--history-diff", "1", "2", "--format", "json"], monkeypatch)
    payload = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert payload["old"] == 1 and payload["new"] == 2
    assert [f["summary"] for f in payload["new_findings"]] == ["appears"]
    assert [f["summary"] for f in payload["resolved_findings"]] == ["goes away"]


def test_cli_history_diff_missing_scan_exits_1(monkeypatch, capsys, tmp_path) -> None:
    db = tmp_path / "history.db"
    monkeypatch.setenv("STEGOLINOPYPY_HISTORY_DB", str(db))
    _seed_history(db, [_hist_report("a")])
    rc = _run(["--history-diff", "1", "99", "--lang", "en"], monkeypatch)
    assert rc == 1
    assert "No scan with id 99" in capsys.readouterr().err


def test_cli_history_diff_rejects_non_integer_ids(monkeypatch, capsys) -> None:
    # argparse type=int rejects garbage ids before any database is opened.
    with pytest.raises(SystemExit) as excinfo:
        _run(["--history-diff", "abc", "1"], monkeypatch)
    assert excinfo.value.code == 2

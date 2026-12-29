"""Command-line interface for stegolinopy.
Last updated: 2026-12-29 18:55

What it is for:
    Non-GUI access to all scan modules: parse the range/ports, run the
    registered modules over them, and print the report as text, JSON, CSV
    or HTML. Every real scan is also recorded in the sqlite3 scan history
    (see history.py), so CLI and GUI runs share one diffable history.
    Also provides --self-test for CI smoke testing. Scan-target restriction
    (which IP ranges may be scanned) is enforced via RestrictionPolicy and
    the --scan-range/--allow-range/--deny-range flags. --wake is the explicit
    Wake-on-LAN opt-in: waking machines has a persistent physical side
    effect, so the wol module is deliberately not part of the default
    registry and only runs when --wake says so.

Flow:
    1. Parse arguments: range, --ports, --timeout, --concurrency, --format,
       --self-test, --osi-model, --analyze-pcap, --wake, --history-list,
       --history-diff, --verbose, --scan-range, --allow-range, --deny-range.
    2. Build a RestrictionPolicy from the flags; parse_targets() enforces it.
    3. --history-list / --history-diff: read the sqlite3 scan history
       (history.py) and print recent runs or a new-vs-resolved diff; no scan.
    4. --self-test: spin up a local loopback server and scan it (sanity check).
    5. --analyze-pcap: read a classic libpcap file (analysis/pcapreader) and
       print its conversations as a report in the chosen --format; no scan,
       no history recording.
    6. --wake: validate every MAC before the first packet, then send one
       magic packet per MAC (modules/wol.py); no scan, no history recording.
    7. Otherwise: parse_targets() -> ScanRunner.run() over default_registry()
       modules -> format_text/json/csv/html to stdout; the report is recorded
       in the history database (best effort, failures are logged and ignored).
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

import argparse
import asyncio
import json
import logging
import sys
import time

from stegolinopy.analysis import osi_table_text
from stegolinopy.analysis.pcapreader import read_pcap
from stegolinopy.core.models import (
    CONCURRENCY_MAX,
    CONCURRENCY_MIN,
    DEFAULT_CONCURRENCY,
    TIMEOUT_MAX,
    TIMEOUT_MIN,
    ScanContext,
    ScanReport,
    Target,
)
from stegolinopy.core.netio import MAX_USER_FILE_BYTES
from stegolinopy.engine import RestrictionPolicy, ScanPolicyError, parse_targets
from stegolinopy.engine.restriction import parse_cidr_list
from stegolinopy.engine.runner import ScanRunner
from stegolinopy.engine.selftest import run_selftest
from stegolinopy.history import HistoryStore
from stegolinopy.i18n import SUPPORTED_LANGUAGES, detect_language, set_language, tr
from stegolinopy.logging_setup import setup_logging
from stegolinopy.modules import default_registry
from stegolinopy.modules.wol import WolModule, parse_mac
from stegolinopy.output import findings_to_csv, findings_to_html, format_json, format_text

logger = logging.getLogger(__name__)


def _self_test() -> int:
    """Run all registered modules against a local loopback server."""
    findings = asyncio.run(run_selftest(default_registry().all()))
    print(tr("self_test_ok", count=len(findings)))
    for f in findings:
        print(f"  [{f.severity}] {f.module}: {f.summary}")
    return 0


def _record_history(report: ScanReport, started_at: float) -> None:
    """Best-effort history recording; never let it break the CLI run."""
    try:
        with HistoryStore() as store:
            scan_id = store.record(report, started_at=started_at)
            logger.debug("scan #%d recorded to history (%s)", scan_id, store.path)
    except Exception:
        logger.debug("history recording failed", exc_info=True)


def _analyze_pcap(path: str, fmt: str) -> int:
    """Read a classic libpcap capture and print it as a report (no scan)."""
    try:
        with open(path, "rb") as fh:
            data = fh.read(MAX_USER_FILE_BYTES + 1)
        if len(data) > MAX_USER_FILE_BYTES:
            raise ValueError(f"capture file exceeds the {MAX_USER_FILE_BYTES // (1024 * 1024)} MiB limit")
        parsed = read_pcap(data)
    except (OSError, ValueError) as exc:
        print(tr("error_prefix", message=exc), file=sys.stderr)
        return 1
    logger.info("pcap analysis: %d packet(s), %d conversation(s) from %s",
                parsed.packet_count, len(parsed.conversations), path)
    report = ScanReport(findings=parsed.to_findings())
    if fmt == "json":
        print(format_json(report))
    elif fmt == "csv":
        print(findings_to_csv(report), end="")
    elif fmt == "html":
        print(findings_to_html(report))
    else:
        print(format_text(report))
    return 0


async def _wake_async(macs: list[str]) -> int:
    """Send one magic packet per MAC; exit 0 when all sends succeeded."""
    module = WolModule()
    ctx = ScanContext()
    failed = False
    for text in macs:
        findings = await module.run(Target(text.strip()), ctx)
        if findings:
            print(findings[0].summary)
        else:
            # Every MAC was validated before the first send, so empty
            # findings here can only mean the broadcast could not be sent.
            print(tr("wake_send_failed", mac=text.strip()), file=sys.stderr)
            failed = True
    return 1 if failed else 0


def _wake_macs(macs: list[str]) -> int:
    """--wake: the explicit Wake-on-LAN opt-in (no scan, no history).

    All MACs are validated before the first packet goes out — one invalid
    MAC aborts the whole request (user input error, exit code 2). A send
    failure is a runtime error (exit code 1) with details in the log.
    """
    for text in macs:
        if parse_mac(text) is None:
            print(tr("invalid_mac", mac=text), file=sys.stderr)
            return 2
    try:
        return asyncio.run(_wake_async(macs))
    except KeyboardInterrupt:
        print("\n" + tr("interrupted"), file=sys.stderr)
        return 130


def _history_list(fmt: str, limit: int) -> int:
    """Print the most recent recorded scans as a text table or JSON list."""
    try:
        with HistoryStore() as store:
            scans = store.list_scans(limit=max(1, limit))
    except Exception as exc:
        print(tr("error_prefix", message=exc), file=sys.stderr)
        return 1
    if fmt == "json":
        payload = {
            "scans": [
                {
                    "id": s.id,
                    "started_at": s.started_at,
                    "finished_at": s.finished_at,
                    "duration": s.finished_at - s.started_at,
                    "n_targets": s.n_targets,
                    "n_findings": s.n_findings,
                }
                for s in scans
            ]
        }
        print(json.dumps(payload, indent=2))
        return 0
    if not scans:
        print(tr("history_empty"))
        return 0
    print(
        f"{tr('history_col_id'):>5}  {tr('history_col_started'):<19}  "
        f"{tr('history_col_duration'):>8}  {tr('history_col_targets'):>7}  "
        f"{tr('history_col_findings'):>8}"
    )
    for s in scans:
        started = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(s.started_at))
        print(
            f"{s.id:>5}  {started:<19}  {s.finished_at - s.started_at:>7.1f}s  "
            f"{s.n_targets:>7}  {s.n_findings:>8}"
        )
    return 0


def _history_diff(old_id: int, new_id: int, fmt: str) -> int:
    """Print what changed between two recorded scans (text sections or JSON)."""
    try:
        with HistoryStore() as store:
            missing = [scan_id for scan_id in (old_id, new_id) if not store.scan_exists(scan_id)]
            if missing:
                for scan_id in missing:
                    print(tr("history_scan_missing", id=scan_id), file=sys.stderr)
                return 1
            diff = store.diff(old_id, new_id)
    except Exception as exc:
        print(tr("error_prefix", message=exc), file=sys.stderr)
        return 1
    if fmt == "json":
        payload = {
            "old": old_id,
            "new": new_id,
            "new_findings": [f.to_json() for f in diff.new],
            "resolved_findings": [f.to_json() for f in diff.resolved],
        }
        print(json.dumps(payload, indent=2))
        return 0
    print(tr("history_diff_title", old=old_id, new=new_id))
    print("")
    print(tr("history_diff_new", count=len(diff.new)))
    print(format_text(ScanReport(findings=diff.new)))
    print("")
    print(tr("history_diff_resolved", count=len(diff.resolved)))
    print(format_text(ScanReport(findings=diff.resolved)))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=tr("cli_description"))
    parser.add_argument("range", nargs="?", metavar="RANGE", help=tr("cli_range_help"))
    parser.add_argument("--ports", "-p", nargs="*", help=tr("cli_ports_help"))
    parser.add_argument("--timeout", type=float, default=2.0, help=tr("cli_timeout_help"))
    parser.add_argument("--concurrency", type=int, default=DEFAULT_CONCURRENCY, help=tr("cli_concurrency_help"))
    parser.add_argument("--format", choices=["text", "json", "csv", "html"], default="text",
                        help=tr("cli_format_help"))
    parser.add_argument("--self-test", action="store_true", help=tr("cli_self_test_help"))
    parser.add_argument(
        "--osi-model",
        action="store_true",
        help=tr("cli_osi_model_help"),
    )
    parser.add_argument(
        "--analyze-pcap",
        metavar="FILE",
        default=None,
        help=tr("cli_analyze_pcap_help"),
    )
    parser.add_argument(
        "--wake",
        nargs="+",
        metavar="MAC",
        default=None,
        help=tr("cli_wake_help"),
    )
    parser.add_argument("--verbose", "-v", action="store_true", help=tr("cli_verbose_help"))
    parser.add_argument(
        "--scan-range",
        choices=["private", "public", "any"],
        default="private",
        help=tr("cli_scan_range_help"),
    )
    parser.add_argument(
        "--allow-range",
        default="",
        help=tr("cli_allow_range_help"),
    )
    parser.add_argument(
        "--deny-range",
        default="",
        help=tr("cli_deny_range_help"),
    )
    parser.add_argument(
        "--lang",
        choices=tuple(SUPPORTED_LANGUAGES),
        default=None,
        help=tr("cli_lang_help"),
    )
    parser.add_argument(
        "--history-list",
        action="store_true",
        help=tr("cli_history_list_help"),
    )
    parser.add_argument(
        "--history-limit",
        type=int,
        default=20,
        help=tr("cli_history_limit_help"),
    )
    parser.add_argument(
        "--history-diff",
        nargs=2,
        type=int,
        metavar=("OLD", "NEW"),
        default=None,
        help=tr("cli_history_diff_help"),
    )

    args = parser.parse_args()

    set_language(args.lang or detect_language())

    # Timing bounds: the same ones the GUI spinboxes enforce (core.models).
    # Out-of-range values are user input errors -> exit code 2. NaN fails
    # both comparisons and is caught here too.
    if not (TIMEOUT_MIN <= args.timeout <= TIMEOUT_MAX):
        print(tr("invalid_timeout", lo=TIMEOUT_MIN, hi=TIMEOUT_MAX), file=sys.stderr)
        return 2
    if not (CONCURRENCY_MIN <= args.concurrency <= CONCURRENCY_MAX):
        print(tr("invalid_concurrency", lo=CONCURRENCY_MIN, hi=CONCURRENCY_MAX), file=sys.stderr)
        return 2

    setup_logging(logging.DEBUG if args.verbose else logging.INFO)
    logger.info("stegolinopy starting: range=%s, timeout=%.1fs, concurrency=%d, format=%s",
                args.range, args.timeout, args.concurrency, args.format)

    if args.history_list:
        return _history_list(args.format, args.history_limit)

    if args.history_diff is not None:
        return _history_diff(args.history_diff[0], args.history_diff[1], args.format)

    if args.self_test:
        return _self_test()

    if args.osi_model:
        print(osi_table_text())
        return 0

    if args.analyze_pcap is not None:
        return _analyze_pcap(args.analyze_pcap, args.format)

    if args.wake is not None:
        return _wake_macs(args.wake)

    if args.range is None:
        print(tr("enter_target"), file=sys.stderr)
        return 1

    try:
        policy = RestrictionPolicy(
            mode=args.scan_range,
            allow=parse_cidr_list(args.allow_range),
            deny=parse_cidr_list(args.deny_range),
        )
    except ValueError as exc:
        print(tr("error_prefix", message=exc), file=sys.stderr)
        return 2

    # Phase 1 -- parse: any error here is user input (bad range/port spec,
    # policy-blocked target, oversized range), all documented as exit code 2.
    try:
        targets = parse_targets(args.range, args.ports, policy=policy)
    except KeyboardInterrupt:
        print("\n" + tr("interrupted"), file=sys.stderr)
        return 130
    except ScanPolicyError as exc:
        print(tr("blocked_by_policy", policy=policy.describe(), reason=exc), file=sys.stderr)
        return 2
    except ValueError as exc:
        print(tr("error_prefix", message=exc), file=sys.stderr)
        return 2
    if not targets:
        print(tr("no_targets_parsed_err"), file=sys.stderr)
        return 1

    # Phase 2 -- scan and print: runtime failures are exit code 1.
    try:
        registry = default_registry()
        runner = ScanRunner(registry.all(), concurrency=args.concurrency)

        started = time.time()
        report = asyncio.run(runner.run(targets, ctx=ScanContext(timeout=args.timeout)))
        _record_history(report, started)

        if args.format == "json":
            print(format_json(report))
        elif args.format == "csv":
            print(findings_to_csv(report), end="")
        elif args.format == "html":
            print(findings_to_html(report))
        else:
            print(format_text(report))

        return 0

    except KeyboardInterrupt:
        print("\n" + tr("interrupted"), file=sys.stderr)
        return 130
    except Exception as e:
        print(tr("error_prefix", message=e), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

"""Command-line interface for stegolinopy.
Last updated: 2026-12-20 09:45

What it is for:
    Non-GUI access to all scan modules: parse targets/ports, run the
    registered modules over them, and print the report as text or JSON.
    Also provides --self-test for CI smoke testing. Scan-target restriction
    (which IP ranges may be scanned) is enforced via RestrictionPolicy and
    the --scan-range/--allow-range/--deny-range flags.

Flow:
    1. Parse arguments: hosts, --ports, --timeout, --concurrency, --format,
       --self-test, --osi-model, --verbose, --scan-range, --allow-range, --deny-range.
    2. Build a RestrictionPolicy from the flags; parse_targets() enforces it.
    3. --self-test: spin up a local loopback server and scan it (sanity check).
    4. Otherwise: parse_targets() -> ScanRunner.run() over default_registry()
       modules -> format_text or format_json to stdout.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

import argparse
import asyncio
import logging
import sys

from stegolinopy.analysis import osi_table_text
from stegolinopy.core.models import DEFAULT_CONCURRENCY, Finding, ScanContext
from stegolinopy.engine import RestrictionPolicy, ScanPolicyError, parse_targets
from stegolinopy.engine.restriction import parse_cidr_list
from stegolinopy.engine.runner import ScanRunner
from stegolinopy.i18n import SUPPORTED_LANGUAGES, detect_language, set_language, tr
from stegolinopy.logging_setup import setup_logging
from stegolinopy.modules import default_registry
from stegolinopy.output import format_json, format_text

logger = logging.getLogger(__name__)


def _self_test() -> int:
    """Run all registered modules against a local loopback server."""

    async def scenario() -> list[Finding]:
        async def handle(_reader, writer):
            writer.write(b"STEGOLINOPYPY-SELFTEST 1.0\r\n")
            await writer.drain()
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                logger.debug("self-test server connection closed early", exc_info=True)

        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        try:
            targets = parse_targets(["127.0.0.1"], [str(port)])
            runner = ScanRunner(default_registry().all(), concurrency=8)
            report = await runner.run(targets, ctx=ScanContext(timeout=2.0))
            return report.findings
        finally:
            server.close()
            await server.wait_closed()

    findings = asyncio.run(scenario())
    print(tr("self_test_ok", count=len(findings)))
    for f in findings:
        print(f"  [{f.severity}] {f.module}: {f.summary}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=tr("cli_description"))
    parser.add_argument("hosts", nargs="*", help=tr("cli_hosts_help"))
    parser.add_argument("--ports", "-p", nargs="*", help=tr("cli_ports_help"))
    parser.add_argument("--timeout", type=float, default=2.0, help=tr("cli_timeout_help"))
    parser.add_argument("--concurrency", type=int, default=DEFAULT_CONCURRENCY, help=tr("cli_concurrency_help"))
    parser.add_argument("--format", choices=["text", "json"], default="text", help=tr("cli_format_help"))
    parser.add_argument("--self-test", action="store_true", help=tr("cli_self_test_help"))
    parser.add_argument(
        "--osi-model",
        action="store_true",
        help=tr("cli_osi_model_help"),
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
        choices=SUPPORTED_LANGUAGES,
        default=None,
        help=tr("cli_lang_help"),
    )

    args = parser.parse_args()

    set_language(args.lang or detect_language())

    setup_logging(logging.DEBUG if args.verbose else logging.INFO)
    logger.info("stegolinopy starting: %d target(s), timeout=%.1fs, concurrency=%d, format=%s",
                len(args.hosts), args.timeout, args.concurrency, args.format)

    if args.self_test:
        return _self_test()

    if args.osi_model:
        print(osi_table_text())
        return 0

    try:
        policy = RestrictionPolicy(
            mode=args.scan_range,
            allow=parse_cidr_list(args.allow_range),
            deny=parse_cidr_list(args.deny_range),
        )
    except ValueError as exc:
        print(tr("error_prefix", message=exc), file=sys.stderr)
        return 2

    try:
        targets = parse_targets(args.hosts, args.ports, policy=policy)
        if not targets:
            print(tr("no_targets_parsed_err"), file=sys.stderr)
            return 1

        registry = default_registry()
        runner = ScanRunner(registry.all(), concurrency=args.concurrency)

        report = asyncio.run(runner.run(targets, ctx=ScanContext(timeout=args.timeout)))

        if args.format == "json":
            print(format_json(report))
        else:
            print(format_text(report))

        return 0

    except KeyboardInterrupt:
        print("\n" + tr("interrupted"), file=sys.stderr)
        return 130
    except ScanPolicyError as exc:
        print(tr("blocked_by_policy", policy=policy.describe(), reason=exc), file=sys.stderr)
        return 2
    except Exception as e:
        print(tr("error_prefix", message=e), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

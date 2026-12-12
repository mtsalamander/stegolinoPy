"""Command-line interface for netprobe.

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
# Project        : netprobe
# Repository     : https://github.com/mtsalamander/stegolinoPy
# ------------------------------------------------------------------------------

import argparse
import asyncio
import logging
import sys

from netprobe.analysis import osi_table_text
from netprobe.core.models import Finding, ScanContext
from netprobe.engine import RestrictionPolicy, ScanPolicyError, parse_targets
from netprobe.engine.restriction import parse_cidr_list
from netprobe.engine.runner import ScanRunner
from netprobe.modules import default_registry
from netprobe.output import format_json, format_text

logger = logging.getLogger(__name__)


def _self_test() -> int:
    """Run all registered modules against a local loopback server."""

    async def scenario() -> list[Finding]:
        async def handle(reader, writer):
            writer.write(b"NETPROBE-SELFTEST 1.0\r\n")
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
    print(f"Self-test OK: {len(findings)} findings against local server")
    for f in findings:
        print(f"  [{f.severity}] {f.module}: {f.summary}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Network scanner with modular architecture")
    parser.add_argument("hosts", nargs="*", help="Hosts, IPs, or CIDR networks")
    parser.add_argument("--ports", "-p", nargs="*", help="Ports to scan (e.g. 80 443 1-1024)")
    parser.add_argument("--timeout", type=float, default=2.0, help="Timeout in seconds")
    parser.add_argument("--concurrency", type=int, default=64, help="Max concurrent connections")
    parser.add_argument("--format", choices=["text", "json"], default="text", help="Output format")
    parser.add_argument("--self-test", action="store_true", help="Scan a local loopback server")
    parser.add_argument(
        "--osi-model",
        action="store_true",
        help="Print the ISO/OSI 7-layer mapping of netprobe's protocols and exit",
    )
    parser.add_argument("--verbose", "-v", action="store_true", help="Verbose logging")
    parser.add_argument(
        "--scan-range",
        choices=["private", "public", "any"],
        default="private",
        help="Which IP ranges may be scanned: private (default, RFC 1918 + "
        "reserved only), public (only globally routable), any (no restriction)",
    )
    parser.add_argument(
        "--allow-range",
        default="",
        help="Comma-separated CIDR list explicitly allowed to be scanned "
        "(overrides the --scan-range mode for those ranges)",
    )
    parser.add_argument(
        "--deny-range",
        default="",
        help="Comma-separated CIDR list explicitly blocked from scanning "
        "(deny wins over allow and over --scan-range)",
    )

    args = parser.parse_args()

    if args.verbose:
        logging.basicConfig(level=logging.DEBUG)
    else:
        logging.basicConfig(level=logging.WARNING)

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
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    try:
        targets = parse_targets(args.hosts, args.ports, policy=policy)
        if not targets:
            print("No targets parsed", file=sys.stderr)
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
        print("\nInterrupted", file=sys.stderr)
        return 130
    except ScanPolicyError as exc:
        print(f"Blocked by scan restriction policy ({policy.describe()}):\n{exc}", file=sys.stderr)
        return 2
    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

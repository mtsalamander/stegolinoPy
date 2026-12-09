"""Command-line interface for netprobe.

What it is for:
    Non-GUI access to all scan modules: parse targets/ports, run the
    registered modules over them, and print the report as text or JSON.
    Also provides --self-test for CI smoke testing.

Flow:
    1. Parse arguments: hosts, --ports, --timeout, --concurrency, --format,
       --self-test, --verbose.
    2. --self-test: spin up a local loopback server and scan it (sanity check).
    3. Otherwise: parse_targets() -> ScanRunner.run() over default_registry()
       modules -> format_text or format_json to stdout.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Last updated   : 2026-12-09
# Project        : netprobe
# Repository     : https://github.com/mtsalamander/stegolinoPy
# ------------------------------------------------------------------------------

import argparse
import asyncio
import logging
import sys

from netprobe.core.models import ScanContext
from netprobe.engine import parse_targets
from netprobe.engine.runner import ScanRunner
from netprobe.modules import default_registry
from netprobe.output import format_json, format_text


def _self_test() -> int:
    """Run all registered modules against a local loopback server."""

    async def scenario() -> list:
        async def handle(reader, writer):
            writer.write(b"NETPROBE-SELFTEST 1.0\r\n")
            await writer.drain()
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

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
    parser.add_argument("--verbose", "-v", action="store_true", help="Verbose logging")

    args = parser.parse_args()

    if args.verbose:
        logging.basicConfig(level=logging.DEBUG)
    else:
        logging.basicConfig(level=logging.WARNING)

    if args.self_test:
        return _self_test()

    try:
        targets = parse_targets(args.hosts, args.ports)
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
    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
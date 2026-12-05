"""Command-line interface for netprobe.
"""

import argparse
import asyncio
import logging
import sys

from netprobe.core.models import ScanContext
from netprobe.engine import parse_targets
from netprobe.engine.runner import ScanRunner
from netprobe.modules import default_registry
from netprobe.output import format_json, format_text


def main() -> int:
    parser = argparse.ArgumentParser(description="Network scanner with modular architecture")
    parser.add_argument("hosts", nargs="+", help="Hosts, IPs, or CIDR networks")
    parser.add_argument("--ports", "-p", nargs="*", help="Ports to scan (e.g. 80 443 1-1024)")
    parser.add_argument("--timeout", type=float, default=2.0, help="Timeout in seconds")
    parser.add_argument("--concurrency", type=int, default=64, help="Max concurrent connections")
    parser.add_argument("--format", choices=["text", "json"], default="text", help="Output format")
    parser.add_argument("--verbose", "-v", action="store_true", help="Verbose logging")

    args = parser.parse_args()

    if args.verbose:
        logging.basicConfig(level=logging.DEBUG)
    else:
        logging.basicConfig(level=logging.WARNING)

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
"""Build the single-file stegolinopy.pyz distribution (a stdlib-only zipapp).
Last updated: 2026-12-29 22:50

What it is for:
    Zero-install distribution: one file that runs the whole scanner with
    nothing but Python 3.10+ — no pip install, no venv, no dependencies.
    The file is a zipapp: the stegolinopy package plus a root __main__.py
    shim (a copy of the package's own __main__.py) that dispatches into
    cli.main(). The same file also serves the GUIs via
    PYTHONPATH=stegolinopy.pyz python -m stegolinopy.gui.

Flow:
    Stage a clean copy of src/stegolinopy (only *.py — the web
    subpackage, __pycache__, and .DS_Store are left out), drop the root
    shim beside it, run `python -m zipapp` with a /usr/bin/env shebang
    (so the .pyz is directly executable on POSIX), then smoke-test the
    result by running `--help` through the current interpreter.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
PACKAGE_DIR = REPO_ROOT / "src" / "stegolinopy"
DEFAULT_OUT = REPO_ROOT / "dist" / "stegolinopy.pyz"


def build(out: Path = DEFAULT_OUT) -> Path:
    """Build the .pyz at `out`, smoke-test it, and return the path."""
    out.parent.mkdir(parents=True, exist_ok=True)
    out.unlink(missing_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        stage = Path(tmp) / "stage"
        shutil.copytree(
            PACKAGE_DIR, stage / "stegolinopy",
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc", ".DS_Store", "web"),
        )
        # A zipapp needs __main__.py at the archive root; the package ships one.
        shutil.copyfile(PACKAGE_DIR / "__main__.py", stage / "__main__.py")
        subprocess.run(
            [sys.executable, "-m", "zipapp", str(stage), "-o", str(out),
             "-p", "/usr/bin/env python3"],
            check=True,
        )
    # Smoke test: the single file must run and print the CLI help.
    proc = subprocess.run(
        [sys.executable, str(out), "--help"],
        capture_output=True, text=True, timeout=120,
    )
    if proc.returncode != 0:
        raise SystemExit(f"smoke test failed: {proc.stderr.strip() or proc.stdout.strip()}")
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Build the single-file stegolinopy.pyz distribution.",
    )
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT,
                        help="output path (default: dist/stegolinopy.pyz)")
    args = parser.parse_args(argv)
    out = build(args.out)
    print(f"built {out} ({out.stat().st_size:,} bytes)")
    print(f"run it with: python {out} --help")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

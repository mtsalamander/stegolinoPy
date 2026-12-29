"""Distribution surface tests: python -m, the zipapp build, the pyz contents.
Last updated: 2026-12-29 22:50

What it is for:
    Guards the ways users can obtain and run stegolinopy without a pip
    install: `python -m stegolinopy` from a checkout, and the
    single-file zipapp built by scripts/build_pyz.py.

Flow:
    Every test shells out to the current interpreter (sys.executable), so
    the checks run against exactly the Python that runs the suite — no
    environment assumptions beyond "this interpreter can import the
    src-layout package" (the venv editable install provides that).
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import subprocess
import sys
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
BUILD_SCRIPT = REPO_ROOT / "scripts" / "build_pyz.py"


def test_python_m_stegolinopy_runs_the_cli() -> None:
    """`python -m stegolinopy --help` exits 0 and prints the usage."""
    proc = subprocess.run(
        [sys.executable, "-m", "stegolinopy", "--help"],
        capture_output=True, text=True, timeout=120,
    )
    assert proc.returncode == 0, proc.stderr
    assert "usage" in proc.stdout.lower()


def test_build_pyz_produces_a_clean_runnable_archive(tmp_path: Path) -> None:
    """The build script emits a zipapp with the package inside, and it runs."""
    out = tmp_path / "stegolinopy.pyz"
    proc = subprocess.run(
        [sys.executable, str(BUILD_SCRIPT), "--out", str(out)],
        capture_output=True, text=True, timeout=300,
    )
    assert proc.returncode == 0, proc.stderr
    assert zipfile.is_zipfile(out), "the .pyz is not a valid zip archive"
    with zipfile.ZipFile(out) as zf:
        names = zf.namelist()
        assert "__main__.py" in names, "the zipapp root has no __main__.py"
        assert "stegolinopy/__init__.py" in names
        assert "stegolinopy/gui_mascot.py" in names
        assert "stegolinopy/translations_fr.py" in names
        assert not any(
            name.startswith("stegolinopy/web/") for name in names
        ), "the web subpackage leaked into the zipapp"
        assert not any("__pycache__" in name for name in names), "stale bytecode shipped"
        assert not any(name.endswith(".DS_Store") for name in names)
    # The single file runs the CLI through the suite's own interpreter.
    proc = subprocess.run(
        [sys.executable, str(out), "--help"],
        capture_output=True, text=True, timeout=120,
    )
    assert proc.returncode == 0, proc.stderr
    assert "usage" in proc.stdout.lower()

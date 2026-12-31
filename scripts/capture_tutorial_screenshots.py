#!/usr/bin/env python3
"""Capture real screenshots of the stegolinopy app windows for docs/img/.

What it is for:
    docs/tutorial.md embeds pictures of three app screens: the main GUI,
    the protocol dataflow animation, and the analysis pipeline window.
    This tool launches each REAL window, drives it to a representative
    state (the GUI runs its loopback self-test so the findings tables,
    severity chips and OSI column populate; the two animations play
    through their steps), captures the window image with screencapture,
    downscales it, and writes docs/img/{gui,flow,analysis}.png — so the
    tutorial pictures match the shipped GUI instead of drifting from it.

    (docs/make_images.py still generates the one remaining picture, the
    architecture.png diagram; the three app screens are real captures.)

Requirements (macOS only):
    * pyobjc-framework-Quartz (in the dev extra on macOS) — window lookup.
    * Pillow (dev extra) — the downscale step.
    * Screen Recording permission for the process hosting this script:
      System Settings -> Privacy & Security -> Screen Recording. Without
      it, screencapture fails or returns a black image.

Usage:
    .venv/bin/python scripts/capture_tutorial_screenshots.py
"""

import os
import subprocess
import sys
import tempfile
import time

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "src"))

#: kind -> seconds to let the window settle after it appears, before capture
#: (gui: the self-test scan fills the tables; flow: the 9-step tlsprobe
#: story plays at ~1s/step, so wait for "Flow complete"; analysis: the
#: pipeline plays through its stages)
SETTLE = {"gui": 9.0, "flow": 15.0, "analysis": 10.0}
#: window order on the command line; also the docs/img/<kind>.png names
KINDS = ("gui", "flow", "analysis")
#: raw captures are retina 2x; downscale to this width for the docs
MAX_WIDTH = 1600

PERMISSION_HINT = (
    "macOS screen-recording permission is missing or not effective.\n"
    "Grant it to the app hosting this session (System Settings -> Privacy\n"
    "& Security -> Screen Recording), then re-run this script. If the toggle\n"
    "does not take effect, restart the hosting app and try again."
)


# --------------------------------------------------------------------------
# child modes: one app window each, kept alive until the parent kills us
# --------------------------------------------------------------------------

def child_gui() -> None:
    """Main window, populated the way the tutorial describes: run the
    loopback self-test so the findings tables fill with real rows."""
    from stegolinopy import gui

    app = gui.App()
    app.after(2000, app._start_self_test)
    app.mainloop()


def child_flow() -> None:
    """Protocol dataflow animation, played through its steps.

    Selects the tlsprobe story (the module dropdown's default would be
    whichever module the registry lists first); TLS is the richest of the
    stories and the one the tutorial's flow section describes."""
    import tkinter as tk

    from stegolinopy import gui_flow
    from stegolinopy.modules import default_registry

    root = tk.Tk()
    root.withdraw()
    app = gui_flow.FlowAnimator(root, default_registry().names(),
                                default_module="tlsprobe")
    root.after(2500, app._toggle_play)
    root.mainloop()


def child_analysis() -> None:
    """Analysis pipeline + data explorer, running on the demo data."""
    import tkinter as tk

    from stegolinopy import gui_analysis

    root = tk.Tk()
    root.withdraw()
    targets, findings = gui_analysis._demo_data()
    app = gui_analysis.PipelineAnimator(root, targets=targets, findings=findings)
    root.after(2000, app._toggle_play)
    root.mainloop()


CHILDREN = {"gui": child_gui, "flow": child_flow, "analysis": child_analysis}


# --------------------------------------------------------------------------
# parent mode: launch the children, find their windows, capture, normalise
# --------------------------------------------------------------------------

def _find_window_id(pid: int) -> int | None:
    """The window id owned by `pid` (largest area wins).

    On-screen windows first, then the full list as a fallback: a window
    spawned from an IDE terminal can land on a different Mission Control
    space and never join the on-screen list, while `screencapture -l`
    still captures its surface (the uniform-frame check in _normalise()
    guards against a bad capture).
    """
    import Quartz

    options = (
        Quartz.kCGWindowListOptionOnScreenOnly | Quartz.kCGWindowListExcludeDesktopElements,
        Quartz.kCGWindowListOptionAll,
    )
    for option in options:
        wins = Quartz.CGWindowListCopyWindowInfo(option, Quartz.kCGNullWindowID) or []
        best_id, best_area = None, 0.0
        for w in wins:
            try:
                if int(w["kCGWindowOwnerPID"]) != pid:
                    continue
                bounds = w["kCGWindowBounds"]
                area = float(bounds["Width"]) * float(bounds["Height"])
                if area > best_area:
                    best_id, best_area = int(w["kCGWindowNumber"]), area
            except (KeyError, TypeError, ValueError):
                continue
        if best_id is not None:
            return best_id
    return None


def _wait_for_window(pid: int, timeout: float = 30.0) -> int:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        wid = _find_window_id(pid)
        if wid is not None:
            return wid
        time.sleep(0.4)
    raise SystemExit(f"no on-screen window appeared for pid {pid}")


def _capture(window_id: int, path: str) -> None:
    subprocess.run(["screencapture", "-l", str(window_id), "-o", path], check=True)


def _normalise(src: str, dst: str) -> tuple[int, int]:
    """Downscale a raw retina capture to docs width; reject uniform frames
    (the signature of a denied screen-recording permission)."""
    from PIL import Image

    im = Image.open(src).convert("RGB")
    colors = im.getcolors(maxcolors=4096)
    if colors is not None and len(colors) <= 2:
        raise SystemExit("captured image is uniform — " + PERMISSION_HINT)
    if im.width > MAX_WIDTH:
        im = im.resize((MAX_WIDTH, max(1, round(im.height * MAX_WIDTH / im.width))),
                       Image.Resampling.LANCZOS)
    im.save(dst, optimize=True)
    return im.size


def capture_all() -> int:
    try:
        import Quartz  # noqa: F401
    except ImportError as err:
        raise SystemExit("Missing dependency: pip install pyobjc-framework-Quartz "
                         "(macOS docs tool; see scripts/capture_tutorial_screenshots.py)") from err

    out_dir = os.path.join(REPO, "docs", "img")
    os.makedirs(out_dir, exist_ok=True)
    tmp_dir = tempfile.mkdtemp(prefix="stegoshot-")
    # Screenshot runs must not pollute the user's real scan history.
    env = dict(os.environ, STEGOLINOPYPY_HISTORY_DB=os.path.join(tmp_dir, "history.db"))

    children: dict[str, subprocess.Popen] = {}
    try:
        for kind in KINDS:
            with open(os.path.join(tmp_dir, f"{kind}.log"), "w") as log:
                child = subprocess.Popen(
                    [sys.executable, os.path.abspath(__file__), "--child", kind],
                    env=env, stdout=subprocess.DEVNULL, stderr=log, text=True,
                )
                children[kind] = child
                print(f"[{kind}] launched (pid {child.pid}), waiting for the window ...")
                _wait_for_window(child.pid)
                print(f"[{kind}] window up; settling {SETTLE[kind]:.0f}s "
                      "(self-test / animation) ...")
                time.sleep(SETTLE[kind])
                wid = _find_window_id(child.pid)
                if wid is None:
                    raise SystemExit(f"[{kind}] window vanished before capture")
                raw = os.path.join(tmp_dir, f"{kind}-raw.png")
                try:
                    _capture(wid, raw)
                except subprocess.CalledProcessError as err:
                    raise SystemExit(f"[{kind}] screencapture failed — " + PERMISSION_HINT) from err
                size = _normalise(raw, os.path.join(out_dir, f"{kind}.png"))
                print(f"[{kind}] wrote docs/img/{kind}.png {size[0]}x{size[1]}")
                child.terminate()
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()
                children.pop(kind)
    finally:
        for child in children.values():
            child.terminate()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
        for path in os.listdir(tmp_dir):
            os.unlink(os.path.join(tmp_dir, path))
        os.rmdir(tmp_dir)
    print("done — docs/img/{gui,flow,analysis}.png now show the real app screens")
    return 0


def main() -> int:
    args = sys.argv[1:]
    if len(args) == 2 and args[0] == "--child":
        CHILDREN[args[1]]()
        return 0
    if args:
        raise SystemExit(f"unknown argument: {args[0]!r} (only --child is internal)")
    return capture_all()


if __name__ == "__main__":
    raise SystemExit(main())

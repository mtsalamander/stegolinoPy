"""Dedicated window that runs the pytest suite and streams its output.
Last updated: 2026-12-25 14:02

What it is for:
    The GUI's "Run Tests" button used to hijack the main window's scan
    state (progress bar, activity counter, status line) for the whole
    duration of the suite and then dump the buffered output into the
    two-line detail strip. This module replaces that with a self-
    contained window: it opens, starts pytest immediately, and streams
    every line as it arrives, while the main window stays fully usable
    (scans can even run while the suite is going).

Flow:
    TestRunnerWindow opens -> worker thread runs pytest_command() via
    Popen (line-buffered, stderr merged) -> lines flow through a queue
    that the Tk after() loop drains into the log widget -> final state
    (passed / failed / stopped) lands in the status line. Closing the
    window, clicking Stop, or destroying the app terminates the
    subprocess. find_project_root() locates the repository: env
    override, CWD, then the source tree next to this file.

Look:
    One monospace log surface in the gui_theme palette, a status line,
    and Stop/Close buttons. Language and theme observers keep the window
    in sync with the app; both are removed on <Destroy>, so no observer
    leaks however the window dies. Launch standalone with:
    python -m stegolinopy.gui_testrunner
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import os
import queue
import subprocess  # nosec B404
import sys
import threading
import tkinter as tk
from collections.abc import Callable
from tkinter import ttk

from stegolinopy import gui_theme
from stegolinopy.gui_common import append_log
from stegolinopy.gui_theme import apply_theme
from stegolinopy.i18n import add_language_observer, remove_language_observer, tr

ctk = gui_theme.ctk


def find_project_root() -> str | None:
    """Locate the repository root, or None when no candidate has tests/.

    Preference order: the STEGOLINOPYPY_PROJECT_ROOT env override (for
    running from an installed package), the current working directory,
    then the source-tree layout two levels above this file.
    """
    candidates = []
    env_root = os.environ.get("STEGOLINOPYPY_PROJECT_ROOT")
    if env_root:
        candidates.append(env_root)
    candidates.append(os.getcwd())
    candidates.append(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
    return next((c for c in candidates if os.path.isdir(os.path.join(c, "tests"))), None)


def pytest_command() -> list[str]:
    """The command line the runner window executes (patchable in tests)."""
    return [sys.executable, "-m", "pytest", "tests/", "-v", "--tb=short"]


class TestRunnerWindow(tk.Toplevel):
    """Runs the test suite as a subprocess and streams its output live."""

    def __init__(self, master, command: list[str] | None = None,
                 on_close: Callable[[], None] | None = None) -> None:
        super().__init__(master)
        apply_theme()
        self.title(tr("testrunner.title"))
        self._command: list[str] = list(command) if command else pytest_command()
        self._on_close_cb = on_close
        self._out_q: queue.Queue = queue.Queue()
        self._proc: subprocess.Popen[str] | None = None
        self._stop_requested = False
        self._finished = False
        self._destroyed = False
        self._state = "running"
        self._exit_code: int | None = None
        self._error_message = ""
        self._observer = self._on_language_changed
        self._build()
        add_language_observer(self._observer)
        gui_theme.add_theme_observer(self._on_theme_changed)
        self.bind("<Destroy>", self._on_destroy, add="+")
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self._center()
        self.lift()
        self.focus_force()
        self._start()

    # ------------------------------------------------------------------ UI

    def _build(self) -> None:
        body = ttk.Frame(self, padding=10)
        body.pack(fill="both", expand=True)
        body.columnconfigure(0, weight=1)
        body.rowconfigure(1, weight=1)

        header = ttk.Frame(body)
        header.grid(row=0, column=0, sticky="ew")
        self._status_var: tk.StringVar = tk.StringVar(value=tr("running_pytest"))
        ttk.Label(header, textvariable=self._status_var).pack(side="left")
        self._close_btn = ttk.Button(header, text=tr("testrunner.close"), command=self._on_close)
        self._close_btn.pack(side="right")
        self._stop_btn = ttk.Button(header, text=tr("stop"), command=self._stop)
        self._stop_btn.pack(side="right", padx=(0, 6))

        log_frame = ttk.Frame(body)
        log_frame.grid(row=1, column=0, sticky="nsew", pady=(8, 0))
        log_frame.columnconfigure(0, weight=1)
        log_frame.rowconfigure(0, weight=1)
        self._log = tk.Text(
            log_frame, wrap="none", state="disabled",
            bg=gui_theme.CARD, fg=gui_theme.TEXT, insertbackground=gui_theme.TEXT,
            font=gui_theme.FONT_MONO, relief="flat",
        )
        self._log.grid(row=0, column=0, sticky="nsew")
        v_scroll = ttk.Scrollbar(log_frame, orient="vertical", command=self._log.yview)
        v_scroll.grid(row=0, column=1, sticky="ns")
        h_scroll = ttk.Scrollbar(log_frame, orient="horizontal", command=self._log.xview)
        h_scroll.grid(row=1, column=0, sticky="ew")
        self._log.configure(yscrollcommand=v_scroll.set, xscrollcommand=h_scroll.set)

    def _center(self) -> None:
        width, height = 980, 620
        x = max(0, (self.winfo_screenwidth() - width) // 2)
        y = max(0, (self.winfo_screenheight() - height) // 3)
        self.geometry(f"{width}x{height}+{x}+{y}")
        self.minsize(560, 360)

    # ------------------------------------------------------------- lifecycle

    def _start(self) -> None:
        threading.Thread(target=self._worker, daemon=True).start()
        self.after(100, self._poll)

    def _worker(self) -> None:
        """Run the command in a subprocess, streaming lines into the queue."""
        root = find_project_root()
        if root is None:
            self._out_q.put(("error", tr("pytest_not_found")))
            return
        try:
            proc = subprocess.Popen(  # nosec B603
                self._command,
                cwd=root,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
            )
            self._proc = proc
            if self._stop_requested:
                proc.terminate()
            stdout = proc.stdout  # PIPE above guarantees it; guard for mypy
            if stdout is not None:
                for line in stdout:
                    self._out_q.put(("line", line.rstrip("\n")))
            self._out_q.put(("done", proc.wait()))
        except Exception as exc:
            self._out_q.put(("error", tr("test_runner_failed", error=exc)))

    def _poll(self) -> None:
        if self._destroyed:
            return
        try:
            while True:
                kind, payload = self._out_q.get_nowait()
                if kind == "line":
                    append_log(self._log, payload)
                elif kind == "done":
                    self._exit_code = payload
                    self._set_state("ok" if payload == 0 else "fail")
                elif kind == "error":
                    self._error_message = str(payload)
                    self._set_state("error")
        except queue.Empty:
            pass
        self.after(100, self._poll)

    def _set_state(self, state: str) -> None:
        if self._stop_requested and state in ("ok", "fail"):
            state = "stopped"
        self._state = state
        self._finished = True
        self._stop_btn.configure(state="disabled")
        self._render_status()

    def _render_status(self) -> None:
        if self._state == "running":
            text = tr("running_pytest")
        elif self._state == "stopped":
            text = tr("testrunner.stopped")
        elif self._state == "ok":
            text = tr("testrunner.done_ok")
        elif self._state == "fail":
            text = tr("testrunner.done_fail", code=self._exit_code)
        else:
            text = self._error_message
        self._status_var.set(text)

    # ---------------------------------------------------------------- actions

    def _stop(self) -> None:
        if self._finished:
            return
        self._stop_requested = True
        proc = self._proc
        if proc is not None and proc.poll() is None:
            proc.terminate()

    def _on_close(self) -> None:
        self._stop_requested = True
        proc = self._proc
        if proc is not None and proc.poll() is None:
            proc.terminate()
        if self._on_close_cb is not None:
            self._on_close_cb()
        self.destroy()

    def _on_destroy(self, _event: object = None) -> None:
        """Single cleanup path: fires for WM close, Stop-free master death alike."""
        if self._destroyed:
            return
        self._destroyed = True
        proc = self._proc
        if proc is not None and proc.poll() is None:
            proc.terminate()
        remove_language_observer(self._on_language_changed)
        gui_theme.remove_theme_observer(self._on_theme_changed)

    # -------------------------------------------------------------- observers

    def _on_language_changed(self) -> None:
        try:
            alive = self.winfo_exists()
        except tk.TclError:
            alive = False
        if not alive:
            return
        self.title(tr("testrunner.title"))
        self._stop_btn.configure(text=tr("stop"))
        self._close_btn.configure(text=tr("testrunner.close"))
        self._render_status()

    def _on_theme_changed(self) -> None:
        try:
            alive = self.winfo_exists()
        except tk.TclError:
            alive = False
        if not alive:
            return
        self._log.configure(bg=gui_theme.CARD, fg=gui_theme.TEXT,
                            insertbackground=gui_theme.TEXT)


def main() -> int:
    from stegolinopy.logging_setup import setup_logging

    setup_logging()
    root = ctk.CTk() if ctk is not None else tk.Tk()
    root.withdraw()
    win = TestRunnerWindow(root)
    # wait_window blocks until the window is destroyed; a withdrawn root's
    # mainloop() would never return on its own.
    win.wait_window(win)
    root.destroy()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

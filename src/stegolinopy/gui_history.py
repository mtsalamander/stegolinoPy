"""Scan-history browser: embedded panel + window wrapper (list, diff, delete).
Last updated: 2026-12-31 21:40

What it is for:
    HistoryPanel is the scan-history browser embedded in the main window's
    History tab: it lists every scan recorded so far (id, start time,
    duration, target/finding counts), lets the user compare exactly two runs
    to see which findings are new and which got resolved, and delete old
    runs. HistoryWindow is the standalone Toplevel hosting the same panel.
    The data comes from the sqlite3 store in history.py — the same database
    the CLI writes to.

Flow:
    HistoryPanel opens -> _refresh() loads store.list_scans() into a
    Treeview (newest first). Compare requires exactly two selected rows:
    the older run is the "from" side, the newer one the "to" side, and
    store.diff() renders as a ScanDiffWindow with two tables (new findings /
    resolved findings). Delete requires exactly one selected row and asks
    for confirmation. The panel registers no observers of its own — its host
    (the main window or HistoryWindow) calls retranslate()/refresh() and
    removes its own observers on destroy. The panel owns its store only when
    none was passed in and closes it on <Destroy>. Launch the window
    standalone with:
    python -m stegolinopy.gui_history
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import time
import tkinter as tk
from collections.abc import Callable
from tkinter import messagebox, ttk

from stegolinopy import gui_theme
from stegolinopy.core.models import Finding
from stegolinopy.gui_theme import apply_theme
from stegolinopy.history import HistoryStore, ScanDiff
from stegolinopy.i18n import add_language_observer, remove_language_observer, tr

ctk = gui_theme.ctk

#: Columns of the scan-list table, in display order.
HISTORY_COLUMNS = ("id", "started", "duration", "targets", "findings")

#: Translation key per scan-list column (falls back to the column name).
HISTORY_COLUMN_KEYS = {
    "id": "history_col_id",
    "started": "history_col_started",
    "duration": "history_col_duration",
    "targets": "history_col_targets",
    "findings": "history_col_findings",
}

#: Display glyphs shown in the severity column (mirrors gui.py's map).
_SEVERITY_GLYPH = {"high": "\U0001f534", "medium": "\U0001f7e0", "low": "\U0001f7e1", "info": "\U0001f7e2"}


def _severity_display(severity: str) -> str:
    """Severity cell text: an emoji dot + the severity word."""
    glyph = _SEVERITY_GLYPH.get(severity, "")
    return f"{glyph} {severity}" if glyph else severity


def _format_started(epoch: float) -> str:
    """Local wall-clock rendering of a scan's start timestamp."""
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(epoch))


def _format_duration(seconds: float) -> str:
    """Human-friendly scan duration: sub-minute in seconds, above in minutes."""
    if seconds < 60:
        return f"{seconds:.2f} s"
    return f"{seconds / 60:.1f} min"


class HistoryPanel(ttk.Frame):
    """Embedded scan-history browser: header actions, scan list, diff opener.

    Registers no observers of its own — the host (the main window or
    HistoryWindow) drives retranslate()/refresh(). The panel owns its store
    only when none was passed in, and closes that store on <Destroy>.
    """

    def __init__(self, master, store: HistoryStore | None = None,
                 on_close: Callable[[], None] | None = None) -> None:
        super().__init__(master)
        self._store = store if store is not None else HistoryStore()
        self._owns_store = store is None
        self._on_close_cb = on_close
        self._destroyed = False
        self._build()
        self.bind("<Destroy>", self._on_destroy, add="+")
        self._refresh()

    # ------------------------------------------------------------------ UI

    def _build(self) -> None:
        self.columnconfigure(0, weight=1)
        self.rowconfigure(1, weight=1)

        header = ttk.Frame(self)
        header.grid(row=0, column=0, sticky="ew")
        self._status_var: tk.StringVar = tk.StringVar(value="")
        ttk.Label(header, textvariable=self._status_var).pack(side="left")
        self._close_btn: ttk.Button | None = None
        if self._on_close_cb is not None:
            self._close_btn = ttk.Button(header, text=tr("testrunner.close"), command=self._on_close)
            self._close_btn.pack(side="right")
        self._delete_btn = ttk.Button(header, text=tr("history_delete"), command=self._delete_selected)
        self._delete_btn.pack(side="right", padx=(0, 6))
        self._compare_btn = ttk.Button(header, text=tr("history_compare"), command=self._compare_selected)
        self._compare_btn.pack(side="right", padx=(0, 6))
        self._refresh_btn = ttk.Button(header, text=tr("history_refresh"), command=self._refresh)
        self._refresh_btn.pack(side="right", padx=(0, 6))

        table_frame = ttk.Frame(self)
        table_frame.grid(row=1, column=0, sticky="nsew", pady=(8, 0))
        table_frame.columnconfigure(0, weight=1)
        table_frame.rowconfigure(0, weight=1)

        self._tree = ttk.Treeview(
            table_frame, columns=HISTORY_COLUMNS, show="headings", selectmode="extended",
        )
        widths = {"id": 70, "started": 170, "duration": 100, "targets": 80, "findings": 90}
        for col in HISTORY_COLUMNS:
            self._tree.heading(col, text=tr(HISTORY_COLUMN_KEYS[col]))
            self._tree.column(col, width=widths[col], stretch=(col == "started"),
                              anchor="center" if col in ("id", "duration", "targets", "findings") else "w")
        self._tree.grid(row=0, column=0, sticky="nsew")
        scroll = ttk.Scrollbar(table_frame, orient="vertical", command=self._tree.yview)
        self._tree.configure(yscrollcommand=scroll.set)
        scroll.grid(row=0, column=1, sticky="ns")
        self._tree.bind("<Double-1>", lambda _event: self._compare_selected())

    # --------------------------------------------------------------- actions

    def _refresh(self) -> None:
        """Reload the scan list from the database (newest first)."""
        self._tree.delete(*self._tree.get_children())
        scans = self._store.list_scans()
        # list_scans() is already newest-first; inserting in that order keeps
        # the newest scan on top of the table.
        for record in scans:
            self._tree.insert(
                "", "end", iid=str(record.id),
                values=(
                    record.id,
                    _format_started(record.started_at),
                    _format_duration(record.finished_at - record.started_at),
                    record.n_targets,
                    record.n_findings,
                ),
            )
        if scans:
            self._status_var.set(tr("history_db", path=self._store.path))
        else:
            self._status_var.set(tr("history_empty"))

    def refresh(self) -> None:
        """Public entry point so the host can reload after a scan."""
        self._refresh()

    def _selected_ids(self) -> list[int]:
        return [int(iid) for iid in self._tree.selection()]

    def _compare_selected(self) -> None:
        """Diff the two selected scans (older = from, newer = to)."""
        ids = self._selected_ids()
        if len(ids) != 2:
            messagebox.showinfo(tr("app_title"), tr("history_need_two"))
            return
        old_id, new_id = sorted(ids)
        ScanDiffWindow(self, old_id=old_id, new_id=new_id, diff=self._store.diff(old_id, new_id))

    def _delete_selected(self) -> None:
        """Delete the one selected scan after confirmation."""
        ids = self._selected_ids()
        if len(ids) != 1:
            messagebox.showinfo(tr("app_title"), tr("history_need_one"))
            return
        scan_id = ids[0]
        if not messagebox.askyesno(tr("app_title"), tr("history_confirm_delete", id=scan_id)):
            return
        self._store.delete_scan(scan_id)
        self._refresh()
        self._status_var.set(tr("history_deleted", id=scan_id))

    def _on_close(self) -> None:
        if self._on_close_cb is not None:
            self._on_close_cb()

    def _on_destroy(self, _event: object = None) -> None:
        """Close the owned store when the panel dies (embedded mode)."""
        if self._destroyed:
            return
        self._destroyed = True
        if self._owns_store:
            self._store.close()

    def retranslate(self) -> None:
        """Re-apply translated button/heading text (host observers call this)."""
        if self._close_btn is not None:
            self._close_btn.configure(text=tr("testrunner.close"))
        self._compare_btn.configure(text=tr("history_compare"))
        self._delete_btn.configure(text=tr("history_delete"))
        self._refresh_btn.configure(text=tr("history_refresh"))
        for col in HISTORY_COLUMNS:
            self._tree.heading(col, text=tr(HISTORY_COLUMN_KEYS[col]))
        self._refresh()


class HistoryWindow(tk.Toplevel):
    """Standalone window hosting the scan-history browser panel."""

    def __init__(self, master, store: HistoryStore | None = None,
                 on_close: Callable[[], None] | None = None) -> None:
        super().__init__(master)
        apply_theme()
        self.title(tr("history_window_title"))
        self._store = store if store is not None else HistoryStore()
        self._owns_store = store is None
        self._on_close_cb = on_close
        self._destroyed = False
        self._observer = self._on_language_changed
        self._build()
        add_language_observer(self._observer)
        gui_theme.add_theme_observer(self._on_theme_changed)
        self.bind("<Destroy>", self._on_destroy, add="+")
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self._center()
        self.lift()
        self.focus_force()

    def _build(self) -> None:
        body = ttk.Frame(self, padding=10)
        body.pack(fill="both", expand=True)
        body.columnconfigure(0, weight=1)
        body.rowconfigure(0, weight=1)
        # The window creates/owns the store and hands it to the panel, so the
        # panel never double-closes a store it does not own.
        self._panel = HistoryPanel(body, store=self._store, on_close=self._on_close)
        self._panel.grid(row=0, column=0, sticky="nsew")

    def _center(self) -> None:
        """Place the window in the middle of the screen."""
        self.update_idletasks()
        width, height = 760, 480
        x = (self.winfo_screenwidth() - width) // 2
        y = (self.winfo_screenheight() - height) // 2
        self.geometry(f"{width}x{height}+{max(x, 0)}+{max(y, 0)}")

    def _on_close(self) -> None:
        if self._on_close_cb is not None:
            self._on_close_cb()
        self.destroy()

    def _on_destroy(self, _event: object = None) -> None:
        """Single cleanup path: fires for WM close, master death alike."""
        if self._destroyed:
            return
        self._destroyed = True
        remove_language_observer(self._on_language_changed)
        gui_theme.remove_theme_observer(self._on_theme_changed)
        if self._owns_store:
            self._store.close()

    # -------------------------------------------------------------- observers

    def _on_language_changed(self) -> None:
        try:
            alive = self.winfo_exists()
        except tk.TclError:
            alive = False
        if not alive:
            return
        self.title(tr("history_window_title"))
        self._panel.retranslate()

    def _on_theme_changed(self) -> None:
        # ttk styles are global: apply_theme() already restyled the widgets.
        return


class ScanDiffWindow(tk.Toplevel):
    """Two tables of findings: what a newer scan added, and what it resolved."""

    DIFF_COLUMNS = ("severity", "module", "target", "summary")

    def __init__(self, master, old_id: int, new_id: int, diff: ScanDiff) -> None:
        super().__init__(master)
        apply_theme()
        self.title(tr("history_diff_title", old=old_id, new=new_id))
        self._old_id = old_id
        self._new_id = new_id
        self._diff = diff
        self._destroyed = False
        self._observer = self._on_language_changed
        self._build()
        add_language_observer(self._observer)
        self.bind("<Destroy>", self._on_destroy, add="+")
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self._center()
        self.lift()
        self.focus_force()

    def _build(self) -> None:
        body = ttk.Frame(self, padding=10)
        body.pack(fill="both", expand=True)
        body.columnconfigure(0, weight=1)
        body.rowconfigure(1, weight=1)
        body.rowconfigure(2, weight=1)

        self._new_label = ttk.Label(body, text="", font=gui_theme.FONT_BASE)
        self._new_label.grid(row=0, column=0, sticky="w")
        self._new_tree = self._make_table(body, row=1)
        self._resolved_label = ttk.Label(body, text="", font=gui_theme.FONT_BASE)
        self._resolved_label.grid(row=2, column=0, sticky="w")
        self._resolved_tree = self._make_table(body, row=3)
        body.rowconfigure(3, weight=1)

        close_btn = ttk.Button(body, text=tr("testrunner.close"), command=self._on_close)
        close_btn.grid(row=4, column=0, pady=(6, 0))
        self._close_btn = close_btn
        self._render()

    def _make_table(self, master: ttk.Frame, row: int) -> ttk.Treeview:
        tree = ttk.Treeview(master, columns=self.DIFF_COLUMNS, show="headings", selectmode="browse")
        for col in self.DIFF_COLUMNS:
            tree.heading(col, text=tr(col))
        tree.column("severity", width=110, stretch=False, anchor="center")
        tree.column("module", width=110, stretch=False)
        tree.column("target", width=200, stretch=False)
        tree.column("summary", width=420)
        gui_theme.configure_severity_tags(tree)
        tree.grid(row=row, column=0, sticky="nsew", pady=(2, 6))
        return tree

    def _center(self) -> None:
        self.update_idletasks()
        width, height = 860, 620
        x = (self.winfo_screenwidth() - width) // 2
        y = (self.winfo_screenheight() - height) // 2
        self.geometry(f"{width}x{height}+{max(x, 0)}+{max(y, 0)}")

    def _rows(self, finding: Finding) -> tuple[str, str, str, str]:
        return (
            _severity_display(finding.severity),
            finding.module,
            str(finding.target),
            finding.summary,
        )

    def _render(self) -> None:
        for tree in (self._new_tree, self._resolved_tree):
            tree.delete(*tree.get_children())
        for findings, tree in ((self._diff.new, self._new_tree), (self._diff.resolved, self._resolved_tree)):
            for finding in findings:
                tree.insert("", "end", values=self._rows(finding))
        self._new_label.configure(text=tr("history_diff_new", count=len(self._diff.new)))
        self._resolved_label.configure(text=tr("history_diff_resolved", count=len(self._diff.resolved)))

    def _on_close(self) -> None:
        self.destroy()

    def _on_destroy(self, _event: object = None) -> None:
        if self._destroyed:
            return
        self._destroyed = True
        remove_language_observer(self._observer)

    def _on_language_changed(self) -> None:
        try:
            alive = self.winfo_exists()
        except tk.TclError:
            alive = False
        if not alive:
            return
        self.title(tr("history_diff_title", old=self._old_id, new=self._new_id))
        self._close_btn.configure(text=tr("testrunner.close"))
        self._render()


def main() -> int:
    from stegolinopy.logging_setup import setup_logging

    setup_logging()
    root = ctk.CTk() if ctk is not None else tk.Tk()
    root.withdraw()
    win = HistoryWindow(root)
    # wait_window blocks until the window is destroyed; a withdrawn root's
    # mainloop() would never return on its own.
    win.wait_window(win)
    root.destroy()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

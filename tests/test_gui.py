"""Tests for the Tk/CTk front ends: palette, tables, guards, cleanup.
Last updated: 2026-12-30 13:02

What it is for:
    Regression coverage for the GUI behaviour that breaks easily while
    restyling: the light/dark palette swap, the module + severity glyphs in
    the findings tables and their amber "produced findings" flag, the scan
    guards (empty target, bad port, policy block, double start, declined
    public scan), the scan-history window (list, diff, delete, recording),
    the findings filter bar and row context menu, the JSON/CSV/HTML export
    buttons, the language re-render of every static widget, fullscreen
    sizing, and observer/widget cleanup so one test cannot poison the next.

Flow:
    The whole module is excluded unless STEGOLINOPYPY_GUI_TESTS is set:
    GUI tests open real windows and would scramble the desktop of
    whoever runs the suite (including via the GUI's own Run Tests
    button). With the env var set, every widget test builds a real
    App() on the process's Tk interpreter, stubs the messagebox (a real
    modal dialog would hang the suite), and withdraws the window. An
    autouse fixture restores the dark palette + English between tests
    and asserts that no i18n/theme observer or scroll page leaks. The
    pure-ttk fallback (customtkinter unavailable) is exercised in a
    fresh subprocess, because the CTk import happens at module-import
    time and cannot be undone in-process.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import contextlib
import ipaddress
import os
import re
import subprocess
import sys
import time
import tkinter as tk
import types
from pathlib import Path
from tkinter import ttk

import pytest

from stegolinopy import gui, gui_devices, gui_history, gui_scroll, gui_testrunner, gui_theme, i18n
from stegolinopy.core.models import Finding, ScanContext, ScanReport, Target
from stegolinopy.engine import covering_networks, parse_range_spec
from stegolinopy.history import HistoryStore
from stegolinopy.modules import default_registry
from stegolinopy.output import findings_to_pcap
from stegolinopy.profiles import ProfileStore, TimingProfile
from stegolinopy.translations_de import TABLE as DE_TABLE
from stegolinopy.translations_en import TABLE as EN_TABLE

# GUI tests open real windows (some fullscreen) and would scramble the
# desktop of whoever runs the suite — including via the GUI's own Run
# Tests button. They are excluded unless explicitly opted in.
if not os.environ.get("STEGOLINOPYPY_GUI_TESTS"):
    pytest.skip(
        "GUI tests excluded by default; set STEGOLINOPYPY_GUI_TESTS=1 to run them",
        allow_module_level=True,
    )

#: Amber marker the GUI uses to flag a module that produced findings.
FLAG_COLOR = "#f59e0b"
#: Suffix the ttk checkbox path appends to flag a module (CTk uses the tint).
FLAG_MARKER = "●"

# The four windows the user asked to open fullscreen.
_FULLSCREEN_WINDOWS = ("main", "flow", "pipeline", "osi")


# ---------------------------------------------------------------------------
# Fixtures / helpers
# ---------------------------------------------------------------------------


#: Can this environment open a real Tk display? Probed once, per session.
_HAS_DISPLAY: bool | None = None


def _display_available() -> bool:
    global _HAS_DISPLAY
    if _HAS_DISPLAY is None:
        try:
            import tkinter as tk

            root = tk.Tk()
            root.withdraw()
            root.destroy()
        except Exception:
            _HAS_DISPLAY = False
        else:
            _HAS_DISPLAY = True
    return bool(_HAS_DISPLAY)


@pytest.fixture(autouse=True)
def _clean_state():
    """Restore the shared UI state between tests and fail on leaks."""
    if not _display_available():
        pytest.skip("no display for GUI test")
    lang_before = len(i18n._observers)
    theme_before = len(gui_theme._theme_observers)
    pages_before = len(gui_scroll._pages)
    i18n.set_language("en")
    gui_theme.set_dark_mode(True)
    _OPEN_APPS.clear()
    yield
    # Close every main window this test opened, whatever happened inside it.
    while _OPEN_APPS:
        app = _OPEN_APPS.pop()
        with contextlib.suppress(Exception):
            app._on_close()
    i18n.set_language("en")
    gui_theme.set_dark_mode(True)
    assert len(i18n._observers) == lang_before, "a window leaked an i18n observer"
    assert len(gui_theme._theme_observers) == theme_before, "a window leaked a theme observer"
    assert len(gui_scroll._pages) == pages_before, "a ScrollablePage leaked"


class FakeMessagebox:
    """Records dialog calls instead of opening a modal window."""

    NO = "no"
    YES = "yes"

    def __init__(self, answer: bool = True) -> None:
        self.calls: list[tuple[str, str, str]] = []
        self.answer = answer

    def showinfo(self, title, message, **_kwargs) -> None:
        self.calls.append(("info", title, message))

    def showwarning(self, title, message, **_kwargs) -> None:
        self.calls.append(("warning", title, message))

    def showerror(self, title, message, **_kwargs) -> None:
        self.calls.append(("error", title, message))

    def askyesno(self, title, message, **_kwargs) -> bool:
        self.calls.append(("askyesno", title, message))
        return self.answer


def make_app(monkeypatch, answer: bool = True) -> tuple[gui.App, FakeMessagebox]:
    """Build the main window with a stubbed messagebox; skip if headless.

    The returned app is torn down (observers/pages removed) by the autouse
    _clean_state fixture, which tracks apps opened during the test.
    """
    pytest.importorskip("tkinter")
    box = FakeMessagebox(answer)
    monkeypatch.setattr(gui, "messagebox", box)
    try:
        app = gui.App()
    except Exception as exc:  # no display server / headless CI
        pytest.skip(f"no display for GUI test: {exc}")
    app.withdraw()
    _OPEN_APPS.append(app)
    return app, box


#: Main windows opened during the current test; closed by _clean_state.
_OPEN_APPS: list[gui.App] = []





def module_label(app, name: str) -> str:
    """The visible label text of one module checkbox (both widget paths)."""
    return str(app._module_boxes[name].cget("text"))


def module_flagged(app, name: str) -> bool:
    """Whether one module checkbox carries the amber findings flag.

    Path-agnostic on purpose: CTk 6.0 stores text_color in the private
    _text_color, which attribute access cannot see — only cget() exposes
    it. The ttk path appends a ● marker to the label. Both signals are
    checked, and the app-internal _flagged_modules set is the ground truth.
    """
    widget = app._module_boxes[name]
    try:
        if widget.cget("text_color") == FLAG_COLOR:
            return True
    except tk.TclError:
        pass
    return module_label(app, name).endswith(FLAG_MARKER)


def finding(module: str, host: str = "10.0.0.1", port: int | None = 22,
            severity: str = "info", summary: str = "ok", data: dict | None = None,
            capture: bytes | None = None,
            frames: list[tuple[str, int]] | None = None) -> Finding:
    """A Finding with sane defaults for the tables under test."""
    return Finding(
        module=module,
        target=Target(host=host, port=port),
        severity=severity,  # type: ignore[arg-type]
        summary=summary,
        data=data or {},
        capture=capture,
        frames=frames or [],
    )


def probe_row_y(tree, iid: str) -> int:
    """A y-coordinate that identify_row() maps to this row.

    Works on a withdrawn window (identify_row is pure geometry there,
    while bbox() returns empty), so the hover tests never flash a window.
    Returns -1 when no y in [0, 400) maps to the row.
    """
    for y in range(400):
        if tree.identify_row(y) == iid:
            return y
    return -1


def static_widget(app, key: str):
    """The widget registered for one translated tool-label key."""
    for widget, name in app._static_text_map:
        if name == key:
            return widget
    raise AssertionError(f"no static widget mapped to {key!r}")


def toplevels(app) -> list:
    """The Toplevel children currently open under the main window."""
    import tkinter as tk

    return [w for w in app.winfo_children() if isinstance(w, tk.Toplevel)]


def _ttk_fallback_script() -> str:
    """Program that blocks the CTk import and drives the ttk fallback."""
    return "\n".join([
        "import builtins, sys",
        "real = builtins.__import__",
        "def blocked(name, *a, **k):",
        "    if name.startswith('customtkinter'):",
        "        raise ImportError('blocked')",
        "    return real(name, *a, **k)",
        "builtins.__import__ = blocked",
        "from stegolinopy import gui, gui_scroll, gui_theme, i18n",
        "app = gui.App()",
        "app.withdraw()",
        "assert gui.ctk is None",
        "assert type(app._module_boxes['portscan']).__module__ == 'tkinter.ttk'",
        "assert not str(app._module_boxes['portscan'].cget('text')).endswith('●')",
        "app._mark_module('portscan')",
        "assert str(app._module_boxes['portscan'].cget('text')).endswith('●')",
        "assert 'portscan' in app._flagged_modules",
        "app._clear()",
        "assert not str(app._module_boxes['portscan'].cget('text')).endswith('●')",
        "assert app.start_btn.cget('text').startswith('▶')",
        "assert app.title() == i18n.tr('window_title')",
        "app._on_close()",
        "print('ttk-fallback ok')",
    ])


def test_ttk_fallback_path_runs_end_to_end() -> None:
    """The pure-ttk rendering path (CTk unavailable) still works."""
    pytest.importorskip("tkinter")
    env = {**__import__("os").environ, "PYTHONPATH": "src", "STEGOLINOPYPY_LANG": "en"}
    proc = subprocess.run(
        [sys.executable, "-c", _ttk_fallback_script()],
        capture_output=True, text=True, timeout=60, env=env,
    )
    assert proc.returncode == 0, f"ttk fallback failed:\n{proc.stderr}"
    assert "ttk-fallback ok" in proc.stdout


# ---------------------------------------------------------------------------
# Palette switching
# ---------------------------------------------------------------------------


def test_dark_palette_is_the_default() -> None:
    """The app ships dark-first: a network scanner's native habitat."""
    assert gui_theme.is_dark() is True
    assert gui_theme.BG == "#0f172a"
    assert gui_theme.CARD == "#1e293b"
    assert gui_theme.ACCENT == "#6366f1"
    assert gui_theme.DANGER == "#f43f5e"


def test_dark_palette_swaps_globals_in_place() -> None:
    gui_theme.set_dark_mode(False)  # leave the shipped dark default first
    assert gui_theme.is_dark() is False
    assert gui_theme.BG == "#f8fafc"
    assert gui_theme.CARD == "#ffffff"
    assert gui_theme.ACCENT == "#4f46e5"
    assert gui_theme.DANGER == "#e11d48"
    gui_theme.set_dark_mode(True)
    assert gui_theme.is_dark() is True
    assert gui_theme.BG == "#0f172a"
    assert gui_theme.CARD == "#1e293b"
    assert gui_theme.ACCENT == "#6366f1"
    assert gui_theme.DANGER == "#f43f5e"
    assert gui_theme.SEVERITY_COLORS["info"] == "#4ade80"
    assert gui_theme.SEVERITY_TINTS["high"] == "#450a0a"


def test_fixed_colors_survive_both_palettes() -> None:
    light = (gui_theme.ACCENT_TEXT, gui_theme.DANGER_TEXT)
    assert light == ("#ffffff", "#ffffff")
    gui_theme.set_dark_mode(True)
    assert light == (gui_theme.ACCENT_TEXT, gui_theme.DANGER_TEXT)
    gui_theme.set_dark_mode(False)
    assert light == (gui_theme.ACCENT_TEXT, gui_theme.DANGER_TEXT)


def test_toggle_dark_mode_round_trips_and_notifies_observers() -> None:
    seen: list[bool] = []
    observer = lambda: seen.append(gui_theme.is_dark())  # noqa: E731
    gui_theme.add_theme_observer(observer)
    try:
        gui_theme.toggle_dark_mode()
        gui_theme.toggle_dark_mode()
        gui_theme.toggle_dark_mode()
    finally:
        gui_theme.remove_theme_observer(observer)
    assert seen == [False, True, False]
    assert gui_theme.is_dark() is False


def test_dark_palette_survives_repeated_toggles() -> None:
    was_dark = gui_theme.is_dark()
    for _ in range(5):
        gui_theme.toggle_dark_mode()
    assert gui_theme.is_dark() is not was_dark  # odd number of flips
    gui_theme.set_dark_mode(was_dark)
    assert gui_theme.is_dark() is was_dark


def test_mix_blends_two_colors() -> None:
    assert gui_theme.mix("#000000", "#ffffff", 0.5) == "#808080"
    assert gui_theme.mix("#000000", "#ffffff", 0.0) == "#000000"
    assert gui_theme.mix("#000000", "#ffffff", 1.0) == "#ffffff"


def test_theme_observer_flips_the_main_window_palette() -> None:
    app, _box = make_app(pytest.MonkeyPatch())
    try:
        assert app.cget("bg") == "#0f172a"  # shipped dark default
        gui_theme.set_dark_mode(False)
        app.update_idletasks()
        assert app.cget("bg") == "#f8fafc"
        gui_theme.set_dark_mode(True)
        app.update_idletasks()
        assert app.cget("bg") == "#0f172a"
    finally:
        app._on_close()


def test_hexdump_view_follows_theme_flips() -> None:
    # Regression: HexdumpView left fg at Tk's default (systemTextColor, which
    # is black on a light Aqua appearance), so the Analysis tab's protocol
    # analysis pane looked completely empty on the dark palette. The widget
    # must track the palette on every flip, in both directions.
    app, _box = make_app(pytest.MonkeyPatch())
    try:
        hx = app.hexdump_view._text
        assert hx.cget("fg") == gui_theme.TEXT
        was_dark = gui_theme.is_dark()
        gui_theme.set_dark_mode(not was_dark)
        app.update_idletasks()
        assert hx.cget("fg") == gui_theme.TEXT
        assert hx.cget("bg") == gui_theme.BG
        gui_theme.set_dark_mode(was_dark)
        app.update_idletasks()
        assert hx.cget("fg") == gui_theme.TEXT
    finally:
        app._on_close()


# ---------------------------------------------------------------------------
# Tool labels + translation-key guards
# ---------------------------------------------------------------------------


def test_tool_label_prefixes_glyph_and_falls_back_to_key() -> None:
    assert gui._tool_label("start_scan") == "▶ Start Scan"
    assert gui._tool_label("stop") == "⏹ Stop"
    assert gui._tool_label("theme") == "🌗 Dark Mode"
    assert gui._tool_label("no_such_key") == "no_such_key"


def test_tool_icon_keys_are_real_translation_keys() -> None:
    for key in gui._TOOL_ICON:
        assert key in EN_TABLE, f"EN table missing {key!r}"
        assert key in DE_TABLE, f"DE table missing {key!r}"


def test_static_text_map_tracks_the_tool_buttons() -> None:
    app, _box = make_app(pytest.MonkeyPatch())
    try:
        keys = [key for _widget, key in app._static_text_map]
        assert {"start_scan", "stop", "theme"} <= set(keys)
        assert static_widget(app, "start_scan") is app.start_btn
        assert static_widget(app, "stop") is app.stop_btn
    finally:
        app._on_close()


def test_tool_button_row_wraps_to_fit_the_window_width() -> None:
    """Each tool group re-grids into more rows when the window gets narrow.

    Regression guard for the clipped-button bug: on a narrow window the
    buttons must wrap onto extra grid rows instead of being cut off at the
    right edge, and on a wide window they must collapse back onto one row
    per group.
    """
    app, _box = make_app(pytest.MonkeyPatch())
    try:
        buttons = [btn for _frame, group in app._tool_groups for btn in group]
        assert buttons, "no tool buttons were created"
        # Narrow window: the groups must wrap onto multiple grid rows.
        app._relayout_tool_buttons(types.SimpleNamespace(width=320))
        rows = {btn.grid_info().get("row") for btn in buttons}
        assert len(rows) > 1, "narrow window did not wrap the tool buttons"
        assert all(btn.grid_info() for btn in buttons)
        # Very wide window: every group collapses back onto a single row.
        app._relayout_tool_buttons(types.SimpleNamespace(width=100_000))
        rows = {btn.grid_info().get("row") for btn in buttons}
        assert rows == {0}
        # An unmapped-window Configure event (width 1) is ignored, not crashed on.
        app._relayout_tool_buttons(types.SimpleNamespace(width=1))
    finally:
        app._on_close()


def test_notebook_has_five_translated_tabs() -> None:
    """The main window splits its content into Scan / Analysis / CVE / Devices / Tools tabs."""
    app, _box = make_app(pytest.MonkeyPatch())
    try:
        nb = app._notebook
        assert nb.index("end") == 5, "expected exactly five notebook tabs"
        keys = ("tab_scan", "tab_analysis", "tab_cve", "tab_devices", "tab_tools")
        texts = [nb.tab(i, "text") for i in range(5)]
        assert texts == [gui._tab_label(k) for k in keys]
        assert all(t.startswith(gui._TAB_ICON[k]) for t, k in zip(texts, keys, strict=True)), \
            "every tab carries its emoji glyph"
        i18n.set_language("de")
        assert [nb.tab(i, "text") for i in range(5)] == [
            f"{gui._TAB_ICON[k]} {DE_TABLE[k]}" for k in keys
        ]
        i18n.set_language("en")
        assert [nb.tab(i, "text") for i in range(5)] == [
            f"{gui._TAB_ICON[k]} {EN_TABLE[k]}" for k in keys
        ]
    finally:
        app._on_close()


def test_cve_hero_badges_click_filters_the_tables() -> None:
    """Standalone hero: tagline + one badge per severity; a click reports it."""
    from stegolinopy.gui_cve import CveHeroBanner

    clicks: list[str] = []
    root = tk.Tk()
    root.geometry("480x120+50+50")
    try:
        hero = CveHeroBanner(root, clicks.append)
        hero.pack(fill="x")
        root.update_idletasks()
        hero.redraw()
        texts = [hero.itemcget(i, "text") for i in hero.find_all()
                 if hero.type(i) == "text"]
        assert i18n.tr("cve.hero.tagline") in texts, "tagline on the hero"
        for sev in ("high", "medium", "low", "info"):
            assert sev in texts, "one badge per severity"
        # click the high badge -> the callback receives its severity
        badge = next(i for i in hero.find_all()
                     if hero.type(i) == "rectangle" and "high" in hero.gettags(i))
        x0, y0, x1, y1 = hero.bbox(badge)
        hero._on_press(types.SimpleNamespace(x=(x0 + x1) // 2, y=(y0 + y1) // 2))
        assert clicks == ["high"], "the badge click reports its severity"
        # the active badge carries a white ring; set_active repaints it
        hero.set_active("high")
        rings = [i for i in hero.find_all()
                 if hero.type(i) == "rectangle" and hero.itemcget(i, "outline") == "#ffffff"]
        assert len(rings) == 1, "exactly one badge is ringed while active"
        hero.set_active("")
    finally:
        root.destroy()


def test_cve_hero_and_pane_follow_theme_and_language() -> None:
    """Theme flip and language switch repaint the CVE hero and re-render the pane."""
    app, _box = make_app(pytest.MonkeyPatch())
    try:
        calls: list[int] = []
        app._cve_hero.redraw = lambda: calls.append(1)  # type: ignore[method-assign]
        gui_theme.set_dark_mode(False)
        assert calls, "theme flip repaints the CVE hero"
        i18n.set_language("de")
        assert len(calls) > 1, "language switch repaints the hero tagline"
        # the pane hint label follows the language (its text is render-time)
        assert app.cve_pane._hint.cget("text") == i18n.tr("cve.pane.select_hint")
        i18n.set_language("en")
        assert app.cve_pane._hint.cget("text") == i18n.tr("cve.pane.select_hint")
    finally:
        app._on_close()


def test_cve_pane_tracks_the_selected_cve_finding() -> None:
    """The inline pane mirrors the CVE selection; Clear resets it to the hint."""
    app, _box = make_app(pytest.MonkeyPatch())
    try:
        assert app.cve_pane._hint.cget("text") == i18n.tr("cve.pane.select_hint")
        hit = finding("cve", severity="high",
                      data={"cve": {"id": "CVE-7", "base_score": 9.1, "status": "listed"}})
        app._on_finding(hit)
        app.update_idletasks()
        app.cve_tree.selection_set(app.cve_tree.get_children()[0])
        app._on_row_select(None)
        texts: list[str] = []

        def walk(widget) -> None:
            for child in widget.winfo_children():
                # container frames carry no text option
                with contextlib.suppress(tk.TclError):
                    texts.append(str(child.cget("text")))
                walk(child)

        walk(app.cve_pane)
        assert "CVE-7" in texts, "the CVE id value shows in the pane"
        assert app.cve_pane._hint.winfo_manager() == "", "the hint steps aside"
        assert len(toplevels(app)) == 1, "the detail popup still opens on selection"
        app._clear()
        assert app.cve_pane._hint.winfo_manager() == "pack", "Clear restores the hint"
    finally:
        app._on_close()


def test_tools_tab_groups_every_tool_button() -> None:
    """The Tools tab holds all tool buttons in five labeled sections."""
    app, _box = make_app(pytest.MonkeyPatch())
    try:
        groups = app._tool_groups
        assert len(groups) == 5, "expected five tool-button groups"
        buttons = [btn for _frame, group in groups for btn in group]
        assert len(buttons) == 15, "expected the fifteen tool buttons"
        # Every group frame is a titled card section whose title re-renders.
        for frame, _group in groups:
            assert isinstance(frame.master, ttk.LabelFrame)
            assert str(frame.master.cget("text")), "a tool group has no title"
        i18n.set_language("de")
        for group_key in ("tools_group_diagnostics", "tools_group_visualizers",
                          "tools_group_mascot", "tools_group_import_export",
                          "tools_group_findings"):
            assert static_widget(app, group_key).cget("text") == DE_TABLE[group_key]
        i18n.set_language("en")
        for group_key in ("tools_group_diagnostics", "tools_group_visualizers",
                          "tools_group_mascot", "tools_group_import_export",
                          "tools_group_findings"):
            assert static_widget(app, group_key).cget("text") == EN_TABLE[group_key]
    finally:
        app._on_close()


def test_analyzing_a_finding_switches_to_the_analysis_tab() -> None:
    """Double-clicking a protocol finding brings the Analysis tab to the front."""
    app, _box = make_app(pytest.MonkeyPatch())
    try:
        nb = app._notebook
        assert nb.index(nb.select()) == 0, "the Scan tab starts selected"
        app._on_finding(finding("portscan", capture=b"\x00\x01\x02\x03"))
        app.tree.selection_set(app.tree.get_children()[0])
        app._analyze_selected()
        assert nb.index(nb.select()) == 1, "analysis did not select the Analysis tab"
    finally:
        app._on_close()


def test_cve_analysis_opens_a_window_and_stays_on_the_scan_tab() -> None:
    """The CVE path opens its own detail window; the tab selection is untouched."""
    app, _box = make_app(pytest.MonkeyPatch())
    try:
        app._on_finding(finding("cve", data={"cve": {"id": "CVE-1", "base_score": 7.5,
                                                      "status": "Analyzed"}}))
        app.cve_tree.selection_set(app.cve_tree.get_children()[0])
        app._analyze_selected()
        assert app._notebook.index(app._notebook.select()) == 0, "the Scan tab must stay selected"
        assert len(toplevels(app)) == 1, "the CVE detail window must open"
    finally:
        app._on_close()


def test_mascot_frames_are_well_formed() -> None:
    """Every personality's gallop cycle is a uniform character grid inside the palettes."""
    from stegolinopy import gui_mascot

    assert gui_mascot.personality_names() == ["stego", "trex", "diplodocus"]
    for name in gui_mascot.personality_names():
        personality = gui_mascot._PERSONALITIES[name]
        frames = personality.frames
        assert len(frames) == 4, "the gallop cycle has four frames"
        for frame in frames:
            assert len(frame) == 12, "every frame has the same height"
            for row in frame:
                assert set(row) <= set(gui_mascot._PALETTES["neon"]) | {"."}, row
        # The behavior keys resolve in both tables (FR symmetry is table-wide).
        assert personality.intro_key in EN_TABLE and personality.intro_key in DE_TABLE
        assert personality.label_key in EN_TABLE and personality.label_key in DE_TABLE
    w, h = gui_mascot.sprite_size()
    assert h == 12
    assert w == max(len(row) for row in gui_mascot._FRAMES[0])
    assert gui_mascot.frame_count() == 4
    assert gui_mascot.palette_names() == ["neon", "silhouette"]


def test_mascot_personality_switching_follows_the_cycle() -> None:
    """set_personality() walks stego -> trex -> diplodocus and ignores unknown names."""
    from stegolinopy import gui_mascot

    try:
        assert gui_mascot.current_name() == "stego"
        assert gui_mascot._PERSONALITIES["stego"].frames is gui_mascot._FRAMES
        assert gui_mascot._PERSONALITIES["trex"].frames is gui_mascot._TREX_FRAMES
        assert gui_mascot._PERSONALITIES["diplodocus"].frames is gui_mascot._DIPLODOCUS_FRAMES
        for name in ("trex", "diplodocus", "stego"):
            gui_mascot.set_personality(name)
            assert gui_mascot.current_name() == name
            assert gui_mascot.frame_count() == 4
            assert gui_mascot.sprite_size()[1] == 12
        # An unknown name silently keeps the current personality.
        gui_mascot.set_personality("no_such_dino")
        assert gui_mascot.current_name() == "stego"
        assert gui_mascot.current() is gui_mascot._PERSONALITIES["stego"]
    finally:
        gui_mascot.set_personality("stego")


def test_cycle_mascot_button_walks_the_personalities() -> None:
    """The Tools-tab mascot button cycles the sprite and reports the new personality."""
    from stegolinopy import gui_mascot

    app, _box = make_app(pytest.MonkeyPatch())
    try:
        button = static_widget(app, "mascot_cycle")
        for name in ("trex", "diplodocus", "stego"):
            button.invoke()
            assert gui_mascot.current_name() == name
            label = gui_mascot._PERSONALITIES[gui_mascot.current_name()].label_key
            assert app.status_var.get() == i18n.tr("mascot_switched", name=i18n.tr(label))
    finally:
        gui_mascot.set_personality("stego")
        app._on_close()


def test_high_severity_finding_makes_the_mascot_react() -> None:
    """A high-severity finding pops the mascot's exclaim for a few animation ticks."""
    from stegolinopy import gui_mascot

    app, _box = make_app(pytest.MonkeyPatch())
    try:
        canvas = app.activity
        react = gui_mascot.current().react

        def texts() -> list[str]:
            return [canvas.itemcget(i, "text") for i in canvas.find_all()
                    if canvas.type(i) == "text"]

        canvas.start()
        try:
            canvas.update_counts(1, severity="high")
            assert react in texts(), "the mascot reacts to a high-severity finding"
            for _ in range(8):
                canvas._pump()
            assert react not in texts(), "the exclaim clears once the tick window passes"
            # Lower severities never trigger the exclaim.
            canvas.update_counts(2, severity="medium")
            canvas._redraw()
            assert react not in texts(), "medium severity does not trigger the exclaim"
        finally:
            canvas.stop()
        assert react not in texts(), "stop() clears the exclaim"
    finally:
        app._on_close()


def test_mascot_draw_merges_runs_and_the_icon_builds() -> None:
    """draw() blits fewer canvas items than pixels; the icon PhotoImage builds."""
    from stegolinopy import gui_mascot

    root = tk.Tk()
    root.withdraw()
    try:
        canvas = tk.Canvas(root, height=80, width=200)
        gui_mascot.draw(canvas, 0, 0, 4, frame=1, palette="silhouette")
        colored = sum(ch != "." for row in gui_mascot._FRAMES[1] for ch in row)
        items = len(canvas.find_all())
        assert 0 < items < colored, "horizontal runs should merge into fewer rects"
        photo = gui_mascot.photo_image(root, "neon", 0)
        assert photo is not None
        assert (photo.width(), photo.height()) == gui_mascot.sprite_size()
        gui_mascot.set_window_icon(root)  # must not raise on any platform
    finally:
        root.destroy()


def test_scan_activity_canvas_gallops_the_pixel_dino() -> None:
    """The activity strip draws the mascot as rectangles, intro text while scanning."""
    app, _box = make_app(pytest.MonkeyPatch())
    try:
        canvas = app.activity
        canvas._redraw()
        idle_texts = [canvas.itemcget(i, "text") for i in canvas.find_all()
                      if canvas.type(i) == "text"]
        assert any(canvas.type(i) == "rectangle" for i in canvas.find_all()), \
            "the pixel dino is drawn as rectangles"
        assert i18n.tr("stego_intro") not in idle_texts, "no intro text while idle"
        canvas.start()
        live_texts = [canvas.itemcget(i, "text") for i in canvas.find_all()
                      if canvas.type(i) == "text"]
        assert i18n.tr("stego_intro") in live_texts, "the galloping dino introduces itself"
        canvas.stop()
        canvas._redraw()
        idle_texts = [canvas.itemcget(i, "text") for i in canvas.find_all()
                      if canvas.type(i) == "text"]
        assert i18n.tr("stego_intro") not in idle_texts, "stop() clears the intro"
    finally:
        app._on_close()


def test_hero_banner_paints_gradient_title_chip_and_mascot() -> None:
    """The banner renders gradient strips, brand text, version chip, silhouette dino."""
    from stegolinopy import __version__
    from stegolinopy.gui_common import HeroBanner

    root = tk.Tk()
    root.geometry("480x120+50+50")
    try:
        banner = HeroBanner(root, height=76)
        banner.pack(fill="x")
        root.update_idletasks()
        banner.redraw()
        rects = [i for i in banner.find_all() if banner.type(i) == "rectangle"]
        texts = [banner.itemcget(i, "text") for i in banner.find_all()
                 if banner.type(i) == "text"]
        assert len(rects) > 60, "gradient strips + version chip + mascot rectangles"
        assert i18n.tr("app_title") in texts, "brand title on the banner"
        assert i18n.tr("tagline") in texts, "tagline on the banner"
        assert f"v{__version__}" in texts, "version chip on the banner"
    finally:
        root.destroy()


def test_hero_banner_follows_theme_and_language() -> None:
    """The theme/language observers repaint the banner (wiring, not pixels)."""
    app, _box = make_app(pytest.MonkeyPatch())
    try:
        banner = app._banner
        calls: list[int] = []
        banner.redraw = lambda: calls.append(1)  # type: ignore[method-assign]
        gui_theme.set_dark_mode(False)
        assert calls, "theme flip repaints the banner gradient"
        i18n.set_language("de")
        assert len(calls) > 1, "language switch repaints the tagline"
        i18n.set_language("en")
        assert len(calls) > 2, "switching back repaints again"
    finally:
        app._on_close()


def test_severity_chips_paint_counts_and_click_toggles_the_filter() -> None:
    """Standalone pills: counts render per severity; a click reports its tag."""
    from stegolinopy.gui_common import SeverityChips

    clicks: list[str] = []
    root = tk.Tk()
    root.geometry("480x80+50+50")
    try:
        chips = SeverityChips(root, clicks.append)
        chips.pack(fill="x")
        root.update_idletasks()
        chips.update_counts({"info": 1, "high": 3})
        assert chips.counts() == {"info": 1, "low": 0, "medium": 0, "high": 3}
        texts = [chips.itemcget(i, "text") for i in chips.find_all()
                 if chips.type(i) == "text"]
        assert "info 1" in texts and "high 3" in texts, "one pill per severity"
        # click the first pill -> the callback receives its severity tag
        x0, y0, x1, y1 = chips.bbox(chips.find_all()[0])
        chips._on_press(types.SimpleNamespace(x=(x0 + x1) // 2, y=(y0 + y1) // 2))
        assert clicks == ["info"]
    finally:
        root.destroy()


def test_chip_dashboard_tracks_the_findings_model() -> None:
    """Pills follow the model; clicking one filters the tables, again clears."""
    app, _box = make_app(pytest.MonkeyPatch())
    try:
        app._on_finding(finding("tls", severity="high"))
        app._on_finding(finding("tls", severity="high"))
        app._on_finding(finding("dns", severity="low"))
        assert app._sev_chips.counts() == {"info": 0, "low": 1, "medium": 0, "high": 2}
        app._toggle_severity_chip("high")
        assert app._severity_filter == "high"
        assert len(app.tree.get_children()) == 2, "only the high rows stay visible"
        app._toggle_severity_chip("high")
        assert app._severity_filter == ""
        assert len(app.tree.get_children()) == 3, "the clear click restores every row"
    finally:
        app._on_close()


def test_activity_canvas_sparklines_findings_over_time() -> None:
    """The gallop strip draws a findings-count line once samples accumulate."""
    app, _box = make_app(pytest.MonkeyPatch())
    try:
        canvas = app.activity
        canvas._redraw()
        assert not any(canvas.type(i) == "line" for i in canvas.find_all()), \
            "no sparkline before a scan"
        canvas.start()
        for count in (0, 2, 5, 9):
            canvas.update_counts(count)
            canvas._pump()
        canvas.stop()
        assert any(canvas.type(i) == "line" for i in canvas.find_all()), \
            "the sparkline appears once findings accumulate"
        canvas._samples = []
        canvas._redraw()
        assert not any(canvas.type(i) == "line" for i in canvas.find_all()), \
            "the sparkline clears with the samples"
    finally:
        app._on_close()


def test_findings_rows_light_up_under_the_pointer() -> None:
    """Motion tints the hovered row (hover tag first), Leave clears it.

    identify_row() is pure geometry on a withdrawn window, so the probe
    helper finds real row coordinates without flashing a window.
    """
    app, _box = make_app(pytest.MonkeyPatch())
    try:
        app._on_finding(finding("tls", severity="high"))
        app._on_finding(finding("dns", severity="low"))
        tree = app.tree
        iids = tree.get_children()
        assert len(iids) == 2
        y0, y1 = probe_row_y(tree, iids[0]), probe_row_y(tree, iids[1])
        assert y0 >= 0 and y1 > y0, "both rows are identifiable"
        # pointer over the first row: it carries the hover tag, first in line
        app._on_row_motion(types.SimpleNamespace(y=y0, widget=tree))
        assert app._hover_iid == iids[0]
        assert tree.item(iids[0], "tags")[0] == "hover"
        # moving down moves the tint, never stacks a second lit row
        app._on_row_motion(types.SimpleNamespace(y=y1, widget=tree))
        assert app._hover_iid == iids[1]
        assert "hover" not in tree.item(iids[0], "tags")
        assert tree.item(iids[1], "tags")[0] == "hover"
        # leaving the table clears the tint
        app._on_table_leave(types.SimpleNamespace(widget=tree))
        assert app._hover_iid == ""
        assert "hover" not in tree.item(iids[1], "tags")
        # a rebuild forgets the old iid; a stale clear must not raise
        app._on_row_motion(types.SimpleNamespace(y=y0, widget=tree))
        app._render_rows()
        app._clear_row_hover()
        assert app._hover_iid == ""
    finally:
        app._on_close()


def test_module_help_covers_every_registered_module() -> None:
    from stegolinopy.modules import default_registry

    names = default_registry().names()
    assert set(names) <= set(gui._MODULE_ICON), "a module has no emoji icon"
    for name in names:
        key = gui._MODULE_HELP_KEYS.get(name)
        assert key is not None, f"module {name!r} has no help key"
        assert key in EN_TABLE and key in DE_TABLE, f"help key {key!r} missing"
    # Unknown modules fall back to the generic explanation.
    assert gui._module_help("mystery") == i18n.tr("help.custom")


def test_every_tr_literal_key_exists_in_both_tables() -> None:
    """No GUI module may reference a tr() key that no table provides."""
    src = Path(__file__).resolve().parent.parent / "src" / "stegolinopy"
    pattern = re.compile(r'tr\(\s*"([A-Za-z0-9_.]+)"')
    for path in sorted(src.glob("gui*.py")):
        keys = set(pattern.findall(path.read_text(encoding="utf-8")))
        for key in keys:
            assert key in EN_TABLE, f"{path.name}: EN table missing {key!r}"
            assert key in DE_TABLE, f"{path.name}: DE table missing {key!r}"


# ---------------------------------------------------------------------------
# Language switching
# ---------------------------------------------------------------------------


def test_language_switch_retitles_window_and_buttons() -> None:
    app, _box = make_app(pytest.MonkeyPatch())
    try:
        assert app.title() == EN_TABLE["window_title"]
        assert app.start_btn.cget("text") == "▶ Start Scan"
        i18n.set_language("de")
        assert app.title() == DE_TABLE["window_title"]
        assert app.start_btn.cget("text") == "▶ Scan starten"
        assert app.stop_btn.cget("text") == "⏹ Stopp"
        assert static_widget(app, "theme").cget("text") == "🌗 Dunkelmodus"
        i18n.set_language("en")
        assert app.start_btn.cget("text") == "▶ Start Scan"
        assert app.title() == EN_TABLE["window_title"]
    finally:
        app._on_close()


def test_language_switch_relabels_tree_headings() -> None:
    app, _box = make_app(pytest.MonkeyPatch())
    try:
        assert app.tree.heading("module", "text") == EN_TABLE["module"]
        assert app.cve_tree.heading("id", "text") == EN_TABLE["cve_id_col"]
        i18n.set_language("de")
        assert app.tree.heading("module", "text") == DE_TABLE["module"]
        assert app.cve_tree.heading("id", "text") == DE_TABLE["cve_id_col"]
        i18n.set_language("en")
        assert app.tree.heading("module", "text") == EN_TABLE["module"]
    finally:
        app._on_close()


def test_language_dropdown_retargets_the_language() -> None:
    app, _box = make_app(pytest.MonkeyPatch())
    try:
        app._lang_sel.set(i18n.language_name("de"))
        app._on_language_selected()
        assert i18n.get_language() == "de"
        assert app.title() == DE_TABLE["window_title"]
        app._lang_sel.set(i18n.language_name("en"))
        app._on_language_selected()
        assert i18n.get_language() == "en"
    finally:
        app._on_close()


def test_language_switch_keeps_the_ctk_dropdown_in_sync() -> None:
    """Bug #4 regression: a programmatic language switch updates the
    dropdown instead of letting it snap back to the system locale."""
    app, _box = make_app(pytest.MonkeyPatch())
    try:
        i18n.set_language("de")
        app.update_idletasks()
        assert i18n.get_language() == "de"
        # The CTk option menu mirrors the *active* language; the ttk path has
        # no option menu (the StringVar drives it), so only assert when present.
        lang_box = getattr(app, "_lang_box", None)
        if lang_box is not None and hasattr(lang_box, "set"):
            assert lang_box.get() == i18n.language_name("de")
        i18n.set_language("en")
        app.update_idletasks()
        if lang_box is not None and hasattr(lang_box, "set"):
            assert lang_box.get() == i18n.language_name("en")
    finally:
        app._on_close()


# ---------------------------------------------------------------------------
# Findings tables: routing, severity, sorting, flags, clear
# ---------------------------------------------------------------------------


def test_finding_routes_to_the_matching_table() -> None:
    app, _box = make_app(pytest.MonkeyPatch())
    try:
        app._on_finding(finding("portscan"))
        app._on_finding(finding("cve", data={"cve": {"id": "CVE-1", "base_score": 7.5, "status": "Analyzed"}}))
        app.update_idletasks()
        assert app.tree.get_children() == ("_finding:0",)
        assert app.cve_tree.get_children() == ("_finding:1",)
        assert len(app._findings) == 2
        assert app.status_var.get() == i18n.tr("findings_count", count=2)
    finally:
        app._on_close()


def test_tree_values_render_severity_capture_frames_and_osi() -> None:
    app, _box = make_app(pytest.MonkeyPatch())
    try:
        f = finding("portscan", capture=b"hello", frames=[("out", 5), ("in", 3)])
        assert app._tree_values(f) == (
            "🟢 info", "portscan", "L4 Transport", "10.0.0.1:22", "5 B", "2", "-", "ok",
        )
    finally:
        app._on_close()


def test_cve_tree_values_render_hit_and_score() -> None:
    app, _box = make_app(pytest.MonkeyPatch())
    try:
        f = finding(
            "cve", severity="high", summary="ok",
            data={"cve": {"id": "CVE-1", "base_score": 7.5, "status": "Analyzed"}},
        )
        assert app._cve_tree_values(f) == ("🔴 high", "CVE-1", "7.5", "Analyzed", "ok")
    finally:
        app._on_close()


def test_cve_tree_values_without_hit_data_show_unknown() -> None:
    app, _box = make_app(pytest.MonkeyPatch())
    try:
        f = finding("cve", data={})
        assert app._cve_tree_values(f) == ("🟢 info", "-", i18n.tr("cve.severity_unknown"), "-", "ok")
    finally:
        app._on_close()


def test_timing_column_sorts_numerically_by_probe_duration() -> None:
    """The Timing column sorts by duration, not lexicographically."""
    app, _box = make_app(pytest.MonkeyPatch())
    try:
        slow = finding("portscan", host="10.0.0.1", port=22, summary="slow")
        fast = finding("portscan", host="10.0.0.2", port=23, summary="fast")
        app._on_finding(slow)
        app._on_finding(fast)
        app._probe_timing[("portscan", str(slow.target))] = 2.5
        app._probe_timing[("portscan", str(fast.target))] = 0.01
        app._sort_by("timing")
        order = [app._findings[int(iid.split(":")[1])] for iid in app.tree.get_children()]
        assert [f.summary for f in order] == ["fast", "slow"]
        app._sort_by("timing")  # second click reverses
        order = [app._findings[int(iid.split(":")[1])] for iid in app.tree.get_children()]
        assert [f.summary for f in order] == ["slow", "fast"]
    finally:
        app._on_close()


def test_scan_worker_fills_the_timing_column(sync_banner_server: int) -> None:
    """A GUI scan records a probe duration per (module, target) and shows it."""
    app, _box = make_app(pytest.MonkeyPatch())
    try:
        targets = [Target(host="127.0.0.1", port=sync_banner_server)]
        modules = [default_registry().get("banner")]
        app._scan_worker(targets, modules, ScanContext(timeout=1.0), 1)
        assert app._probe_timing, "the timed wrapper should record probe durations"
        assert _wait_until(app, lambda: bool(app.tree.get_children())), \
            "the banner probe should have produced at least one row"
        rows = app.tree.get_children()
        for iid in rows:
            timing_cell = app.tree.item(iid, "values")[6]
            assert timing_cell != "-", "a scanned finding must carry its probe timing"
            assert re.match(r"^\d+\.\d{2} (s|min)$", timing_cell), timing_cell
    finally:
        app._on_close()


def test_timing_template_combo_lists_and_applies() -> None:
    """Selecting a timing template drives the timeout/concurrency spinboxes."""
    app, _box = make_app(pytest.MonkeyPatch())
    try:
        assert list(app._profile_combo["values"]) == ["balanced", "fast", "patient"]
        app.profile_var.set("fast")
        app._on_profile_selected()
        assert app.timeout_var.get() == 0.5
        assert app.concurrency_var.get() == 256
        app.profile_var.set("patient")
        app._on_profile_selected()
        assert app.timeout_var.get() == 5.0
        assert app.concurrency_var.get() == 16
    finally:
        app._on_close()


def test_save_and_delete_user_timing_template(monkeypatch) -> None:
    """A saved template persists to the (test-isolated) JSON file and deletes again."""
    monkeypatch.setattr(gui.simpledialog, "askstring", lambda _title=None, _prompt=None, **_kw: "mine")
    app, _box = make_app(pytest.MonkeyPatch())
    try:
        app.timeout_var.set(3.0)
        app.concurrency_var.set(7)
        app._save_profile()
        assert "mine" in list(app._profile_combo["values"])
        assert app.profile_var.get() == "mine"
        assert ProfileStore().get("mine") == TimingProfile("mine", 3.0, 7)

        app.profile_var.set("mine")
        app._delete_profile()
        assert "mine" not in list(app._profile_combo["values"])
        assert ProfileStore().get("mine") is None
    finally:
        app._on_close()


def test_save_timing_template_cancelled_or_empty_changes_nothing(monkeypatch) -> None:
    """Cancel (None) leaves the combo untouched; a blank name warns instead of saving."""
    monkeypatch.setattr(gui.simpledialog, "askstring", lambda _title=None, _prompt=None, **_kw: None)
    app, _box = make_app(pytest.MonkeyPatch())
    try:
        app._save_profile()
        assert list(app._profile_combo["values"]) == ["balanced", "fast", "patient"]
    finally:
        app._on_close()

    monkeypatch.setattr(gui.simpledialog, "askstring", lambda _title=None, _prompt=None, **_kw: "   ")
    app, box = make_app(pytest.MonkeyPatch())
    try:
        app._save_profile()
        assert any(call[0] == "warning" for call in box.calls)
        assert list(app._profile_combo["values"]) == ["balanced", "fast", "patient"]
    finally:
        app._on_close()


def test_delete_builtin_timing_template_is_protected() -> None:
    """Deleting a built-in template shows the read-only notice and keeps it listed."""
    app, box = make_app(pytest.MonkeyPatch())
    try:
        app.profile_var.set("fast")
        app._delete_profile()
        assert any(call[0] == "info" for call in box.calls)
        assert "fast" in list(app._profile_combo["values"])
    finally:
        app._on_close()


def test_timing_template_label_follows_the_language() -> None:
    app, _box = make_app(pytest.MonkeyPatch())
    try:
        assert static_widget(app, "timing_templates").cget("text") == EN_TABLE["timing_templates"]
        i18n.set_language("de")
        assert static_widget(app, "timing_templates").cget("text") == DE_TABLE["timing_templates"]
        i18n.set_language("en")
    finally:
        app._on_close()


def test_severity_display_glyphs_and_unknown_passthrough() -> None:
    app, _box = make_app(pytest.MonkeyPatch())
    try:
        assert app._severity_display("high") == "🔴 high"
        assert app._severity_display("medium") == "🟠 medium"
        assert app._severity_display("low") == "🟡 low"
        assert app._severity_display("info") == "🟢 info"
        assert app._severity_display("critical") == "critical"
    finally:
        app._on_close()


def test_osi_cell_dash_for_unknown_module() -> None:
    app, _box = make_app(pytest.MonkeyPatch())
    try:
        assert app._osi_cell(finding("mystery-module")) == "-"
    finally:
        app._on_close()


def test_rows_get_severity_and_zebra_tags() -> None:
    app, _box = make_app(pytest.MonkeyPatch())
    try:
        app._on_finding(finding("portscan", severity="high"))
        app._on_finding(finding("portscan", severity="low"))
        app.update_idletasks()
        first, second = app.tree.get_children()
        assert app.tree.item(first, "tags") == ("high",)
        assert app.tree.item(second, "tags") == ("low", "odd")
    finally:
        app._on_close()


def test_sort_by_severity_toggles_direction() -> None:
    app, _box = make_app(pytest.MonkeyPatch())
    try:
        app._on_finding(finding("portscan", severity="info", summary="a"))
        app._on_finding(finding("portscan", severity="medium", summary="b"))
        app._on_finding(finding("portscan", severity="high", summary="c"))
        app._sort_by("severity")
        assert [app.tree.item(i, "values")[0] for i in app.tree.get_children()] == [
            "🟢 info", "🟠 medium", "🔴 high",
        ]
        app._sort_by("severity")  # same column again -> reverse
        assert [app.tree.item(i, "values")[0] for i in app.tree.get_children()] == [
            "🔴 high", "🟠 medium", "🟢 info",
        ]
        assert app.status_var.get() == i18n.tr(
            "sorted_by", column=i18n.tr("severity"), direction=i18n.tr("sort_reverse"))
    finally:
        app._on_close()


def test_sort_by_target_orders_host_then_port() -> None:
    app, _box = make_app(pytest.MonkeyPatch())
    try:
        app._on_finding(finding("portscan", host="10.0.0.1", port=443, summary="a"))
        app._on_finding(finding("portscan", host="10.0.0.1", port=80, summary="b"))
        app._sort_by("target")
        targets = [app.tree.item(i, "values")[3] for i in app.tree.get_children()]
        assert targets == ["10.0.0.1:80", "10.0.0.1:443"]
    finally:
        app._on_close()


def test_sort_by_cve_id_and_score() -> None:
    app, _box = make_app(pytest.MonkeyPatch())
    try:
        app._on_finding(finding("cve", data={"cve": {"id": "CVE-9", "base_score": 9.0, "status": "s"}}))
        app._on_finding(finding("cve", data={"cve": {"id": "CVE-1", "base_score": 1.0, "status": "s"}}))
        app._sort_by("id")
        ids = [app.cve_tree.item(i, "values")[1] for i in app.cve_tree.get_children()]
        assert ids == ["CVE-1", "CVE-9"]
        app._sort_by("score")
        scores = [app.cve_tree.item(i, "values")[2] for i in app.cve_tree.get_children()]
        # First click on a fresh column sorts ascending (1.0 before 9.0).
        assert scores == ["1.0", "9.0"]
        app._sort_by("score")  # second click reverses
        scores = [app.cve_tree.item(i, "values")[2] for i in app.cve_tree.get_children()]
        assert scores == ["9.0", "1.0"]
    finally:
        app._on_close()


def test_module_flag_appears_on_finding_and_disappears_on_clear() -> None:
    app, _box = make_app(pytest.MonkeyPatch())
    try:
        app._on_finding(finding("portscan"))
        assert app._flagged_modules == {"portscan"}
        assert module_flagged(app, "portscan")
        app._clear()
        assert app._flagged_modules == set()
        assert not module_flagged(app, "portscan")
    finally:
        app._on_close()


def test_clear_is_idempotent_and_resets_sort_state() -> None:
    app, _box = make_app(pytest.MonkeyPatch())
    try:
        app._on_finding(finding("portscan"))
        app._sort_by("severity")
        app._clear()
        assert app._findings == []
        assert app.tree.get_children() == ()
        assert app.cve_tree.get_children() == ()
        assert app._sort_column is None
        assert app._sort_reverse is False
        assert app.status_var.get() == i18n.tr("cleared")
        app._clear()  # second clear must not raise
        assert app.status_var.get() == i18n.tr("cleared")
    finally:
        app._on_close()


def test_request_clear_confirms_before_discarding_findings() -> None:
    """A declining answer keeps every finding; the dialog is recorded."""
    app, box = make_app(pytest.MonkeyPatch(), answer=False)
    try:
        app._on_finding(finding("portscan"))
        app._request_clear()
        assert box.calls[-1] == ("askyesno", i18n.tr("app_title"), i18n.tr("clear_confirm", n=1))
        assert len(app._findings) == 1
        assert len(app.tree.get_children()) == 1
    finally:
        app._on_close()


def test_request_clear_proceeds_when_confirmed() -> None:
    """An accepting answer runs the clear like the raw _clear() does."""
    app, box = make_app(pytest.MonkeyPatch(), answer=True)
    try:
        app._on_finding(finding("portscan"))
        app._request_clear()
        assert box.calls[-1][0] == "askyesno"
        assert app._findings == []
        assert app.tree.get_children() == ()
        assert app.status_var.get() == i18n.tr("cleared")
    finally:
        app._on_close()


def test_request_clear_without_findings_needs_no_confirmation() -> None:
    """Nothing to lose means no dialog: the clear just runs."""
    app, box = make_app(pytest.MonkeyPatch(), answer=False)
    try:
        app._request_clear()
        assert box.calls == []
        assert app._findings == []
    finally:
        app._on_close()


def test_export_csv_writes_a_spreadsheet_table(monkeypatch, tmp_path) -> None:
    """Export CSV round-trips through the stdlib csv reader."""
    import csv
    import io

    out = tmp_path / "findings.csv"
    monkeypatch.setattr(gui.filedialog, "asksaveasfilename", lambda **_kwargs: str(out))
    app, _box = make_app(monkeypatch)
    try:
        app._on_finding(finding("smtpprobe", host="10.0.0.1", port=25, severity="high",
                                summary="220 test, ESMTP"))
        app._on_finding(finding("portscan", host="10.0.0.2", port=None, summary="open"))
        app._export_csv()
        rows = list(csv.reader(io.StringIO(out.read_text(encoding="utf-8"))))
        assert rows[0] == ["severity", "module", "host", "port", "summary"]
        assert len(rows) == 3
        assert rows[1][0] == "high" and rows[1][4] == "220 test, ESMTP"
        assert rows[2][3] == ""  # port None -> empty cell
        assert app.status_var.get() == i18n.tr("exported", count=2, path=str(out))
    finally:
        app._on_close()


def test_export_html_writes_a_document(monkeypatch, tmp_path) -> None:
    """Export HTML produces a self-contained page with tinted severity cells."""
    out = tmp_path / "findings.html"
    monkeypatch.setattr(gui.filedialog, "asksaveasfilename", lambda **_kwargs: str(out))
    app, _box = make_app(monkeypatch)
    try:
        app._on_finding(finding("smtpprobe", host="10.0.0.1", port=25, severity="high",
                                summary="<script>alert(1)</script>"))
        app._export_html()
        doc = out.read_text(encoding="utf-8")
        assert doc.startswith("<!DOCTYPE html>")
        assert "</html>" in doc
        assert "<script>" not in doc  # hostile content is escaped
        assert 'class="high"' in doc
        assert app.status_var.get() == i18n.tr("exported", count=1, path=str(out))
    finally:
        app._on_close()


def test_export_without_findings_shows_info() -> None:
    app, box = make_app(pytest.MonkeyPatch())
    try:
        app._export()
        assert box.calls and box.calls[-1][0] == "info"
    finally:
        app._on_close()


def test_export_csv_without_findings_shows_info() -> None:
    app, box = make_app(pytest.MonkeyPatch())
    try:
        app._export_csv()
        assert box.calls and box.calls[-1][0] == "info"
    finally:
        app._on_close()


def test_export_html_without_findings_shows_info() -> None:
    app, box = make_app(pytest.MonkeyPatch())
    try:
        app._export_html()
        assert box.calls and box.calls[-1][0] == "info"
    finally:
        app._on_close()


def test_export_pcap_without_findings_shows_info() -> None:
    app, box = make_app(pytest.MonkeyPatch())
    try:
        app._export_pcap()
        assert box.calls and box.calls[-1][0] == "info"
    finally:
        app._on_close()


def test_export_pcap_writes_a_readable_file(monkeypatch, tmp_path) -> None:
    out = tmp_path / "capture.pcap"
    monkeypatch.setattr(gui.filedialog, "asksaveasfilename", lambda **_kwargs: str(out))
    app, _box = make_app(monkeypatch)
    try:
        app._on_finding(finding("smtpprobe", host="10.0.0.1", port=25, capture=b"220 test ESMTP\r\n"))
        app._on_finding(finding("portscan"))  # no capture: contributes no packet
        app._export_pcap()
        data = out.read_bytes()
        assert data[:4] == b"\xd4\xc3\xb2\xa1"  # libpcap magic
        assert len(data) == 24 + 16 + 14 + 20 + 20 + len(b"220 test ESMTP\r\n")
        # The packet bytes are deterministic; only the record timestamps differ
        # between two export invocations (base_time defaults to now). Compare
        # everything after the global header + first record header (40 bytes).
        assert data[40:] == findings_to_pcap(app._findings, base_time=0)[40:]
        assert app.status_var.get() == i18n.tr("exported_pcap", packets=1, path=str(out))
    finally:
        app._on_close()


def test_import_json_appends_the_saved_findings(monkeypatch, tmp_path) -> None:
    """The Import JSON button reloads a saved report, captures included."""
    src = tmp_path / "report.json"
    findings = [
        finding("smtpprobe", host="10.0.0.1", port=25, severity="high", summary="220 test",
                capture=b"220 test ESMTP\r\n", frames=[("s2c", 16)]),
        finding("portscan", host="10.0.0.2", port=22, summary="open"),
    ]
    src.write_text(ScanReport(targets=[], findings=findings).to_json(), encoding="utf-8")
    monkeypatch.setattr(gui.filedialog, "askopenfilename", lambda **_kwargs: str(src))
    app, _box = make_app(monkeypatch)
    try:
        app._import_json()
        assert len(app._findings) == 2
        # Capture bytes and frames survive the round trip, so analysis works.
        assert app._findings[0].capture == b"220 test ESMTP\r\n"
        assert app._findings[0].frames == [("s2c", 16)]
        assert app._findings[1].target == Target(host="10.0.0.2", port=22)
        assert len(app.tree.get_children()) == 2
        assert app.status_var.get() == i18n.tr("imported", count=2, path=str(src))
        # Import appends: a second import doubles the model, never replaces it.
        app._import_json()
        assert len(app._findings) == 4
    finally:
        app._on_close()


def test_import_json_reports_a_malformed_file(monkeypatch, tmp_path) -> None:
    """A corrupt or foreign JSON file raises an error dialog, model untouched."""
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    monkeypatch.setattr(gui.filedialog, "askopenfilename", lambda **_kwargs: str(bad))
    app, box = make_app(monkeypatch)
    try:
        app._import_json()
        assert box.calls and box.calls[-1][0] == "error"
        assert str(bad) in box.calls[-1][2]
        assert app._findings == []
    finally:
        app._on_close()


def test_import_json_empty_file_shows_info(monkeypatch, tmp_path) -> None:
    """A valid report without findings informs instead of importing nothing."""
    empty = tmp_path / "empty.json"
    empty.write_text('{"targets": [], "findings": []}', encoding="utf-8")
    monkeypatch.setattr(gui.filedialog, "askopenfilename", lambda **_kwargs: str(empty))
    app, box = make_app(monkeypatch)
    try:
        app._import_json()
        assert box.calls and box.calls[-1][0] == "info"
        assert app._findings == []
    finally:
        app._on_close()


def test_import_json_cancelled_dialog_changes_nothing(monkeypatch) -> None:
    """Cancelling the file dialog (empty path) is a silent no-op."""
    monkeypatch.setattr(gui.filedialog, "askopenfilename", lambda **_kwargs: "")
    app, box = make_app(monkeypatch)
    try:
        app._import_json()
        assert box.calls == []
        assert app._findings == []
    finally:
        app._on_close()


def test_import_json_rejects_an_oversize_file(monkeypatch, tmp_path) -> None:
    """A file beyond MAX_USER_FILE_BYTES is rejected before parsing."""
    monkeypatch.setattr(gui, "MAX_USER_FILE_BYTES", 32)
    big = tmp_path / "huge.json"
    big.write_bytes(b"[" * 64)
    monkeypatch.setattr(gui.filedialog, "askopenfilename", lambda **_kwargs: str(big))
    app, box = make_app(monkeypatch)
    try:
        app._import_json()
        assert box.calls and box.calls[-1][0] == "error"
        assert "exceeds" in box.calls[-1][2]
        assert app._findings == []
    finally:
        app._on_close()


def test_import_pcap_appends_conversations(monkeypatch, tmp_path) -> None:
    """The Import PCAP button turns capture conversations into findings."""
    src = tmp_path / "capture.pcap"
    src.write_bytes(findings_to_pcap(
        [finding("smtpprobe", host="10.0.0.1", port=25, capture=b"220 test ESMTP\r\n")],
        base_time=0,
    ))
    monkeypatch.setattr(gui.filedialog, "askopenfilename", lambda **_kwargs: str(src))
    app, _box = make_app(monkeypatch)
    try:
        app._import_pcap()
        assert len(app._findings) == 1
        imported = app._findings[0]
        assert imported.module == "pcap"
        assert imported.target == Target(host="10.0.0.1", port=25)
        # The reassembled TCP stream reproduces the captured bytes exactly.
        assert imported.capture == b"220 test ESMTP\r\n"
        assert len(app.tree.get_children()) == 1
        assert app.status_var.get() == i18n.tr("imported", count=1, path=str(src))
        # Import appends: a second import doubles the model, never replaces it.
        app._import_pcap()
        assert len(app._findings) == 2
    finally:
        app._on_close()


def test_import_pcap_reports_a_malformed_file(monkeypatch, tmp_path) -> None:
    """A non-capture file raises an error dialog, model untouched."""
    bad = tmp_path / "bad.pcap"
    bad.write_bytes(b"this is not a pcap file at all")
    monkeypatch.setattr(gui.filedialog, "askopenfilename", lambda **_kwargs: str(bad))
    app, box = make_app(monkeypatch)
    try:
        app._import_pcap()
        assert box.calls and box.calls[-1][0] == "error"
        assert str(bad) in box.calls[-1][2]
        assert app._findings == []
    finally:
        app._on_close()


def test_import_pcap_rejects_an_oversize_file(monkeypatch, tmp_path) -> None:
    """A capture beyond MAX_USER_FILE_BYTES is rejected before parsing."""
    monkeypatch.setattr(gui, "MAX_USER_FILE_BYTES", 32)
    big = tmp_path / "huge.pcap"
    big.write_bytes(b"\xd4\xc3\xb2\xa1" + b"x" * 64)
    monkeypatch.setattr(gui.filedialog, "askopenfilename", lambda **_kwargs: str(big))
    app, box = make_app(monkeypatch)
    try:
        app._import_pcap()
        assert box.calls and box.calls[-1][0] == "error"
        assert "exceeds" in box.calls[-1][2]
        assert app._findings == []
    finally:
        app._on_close()


def test_import_pcap_empty_file_shows_info(monkeypatch, tmp_path) -> None:
    """A valid capture without packets informs instead of importing nothing."""
    empty = tmp_path / "empty.pcap"
    empty.write_bytes(findings_to_pcap([], base_time=0))  # just the global header
    monkeypatch.setattr(gui.filedialog, "askopenfilename", lambda **_kwargs: str(empty))
    app, box = make_app(monkeypatch)
    try:
        app._import_pcap()
        assert box.calls and box.calls[-1][0] == "info"
        assert app._findings == []
    finally:
        app._on_close()


def test_import_pcap_cancelled_dialog_changes_nothing(monkeypatch) -> None:
    """Cancelling the file dialog (empty path) is a silent no-op."""
    monkeypatch.setattr(gui.filedialog, "askopenfilename", lambda **_kwargs: "")
    app, box = make_app(monkeypatch)
    try:
        app._import_pcap()
        assert box.calls == []
        assert app._findings == []
    finally:
        app._on_close()


# ---------------------------------------------------------------------------
# Row interaction: select / double-click / analyze
# ---------------------------------------------------------------------------


def test_row_selection_writes_help_and_opens_cve_window() -> None:
    app, _box = make_app(pytest.MonkeyPatch())
    try:
        app._on_finding(finding("portscan", summary="ssh ok"))
        app.update_idletasks()
        app.tree.selection_set("_finding:0")
        assert app._find_selected() is app._findings[0]
        app._on_row_select(None)
        help_text = app.help_text.get("1.0", "end-1c")
        assert i18n.tr("finding_row_header", severity="info", module="portscan",
                       target=app._findings[0].target) in help_text
        assert toplevels(app) == []  # a portscan finding opens no window

        cve = finding("cve", data={"cve": {"id": "CVE-1", "base_score": 7.5, "status": "Analyzed"}})
        app._on_finding(cve)
        app.update_idletasks()
        iid = app.cve_tree.get_children()[0]
        app.cve_tree.selection_set(iid)
        app._on_row_select(None)
        tops = toplevels(app)
        assert len(tops) == 1
        assert tops[0].title() == i18n.tr("cve.dialog.title")
        tops[0].destroy()
    finally:
        app._on_close()


def test_cve_finding_without_hit_data_still_opens_window() -> None:
    """Every CVE row click must give visible feedback, even when the NVD
    lookup returned nothing: a window opens with the recorded facts plus
    an explanation (the old silent help-pane-only path read as 'nothing
    happens')."""
    app, _box = make_app(pytest.MonkeyPatch())
    try:
        app._on_finding(finding("cve", data={}))
        app.update_idletasks()
        app.cve_tree.selection_set(app.cve_tree.get_children()[0])
        app._on_row_select(None)
        tops = toplevels(app)
        assert len(tops) == 1, "a CVE finding without hit data must still open a window"
        assert tops[0].title() == i18n.tr("cve.dialog.title")
        texts: list[str] = []

        def walk(widget) -> None:
            for child in widget.winfo_children():
                if isinstance(child, tk.Text):
                    texts.append(child.get("1.0", "end-1c"))
                walk(child)

        walk(tops[0])
        assert any(i18n.tr("cve.dialog.no_data_hint") in t for t in texts)
        # The help pane still gets the standard finding header on selection.
        assert i18n.tr("finding_row_header", severity="info", module="cve",
                       target=app._findings[0].target) in app.help_text.get("1.0", "end-1c")
    finally:
        app._on_close()


def test_cve_row_click_with_stale_main_selection_still_opens_window() -> None:
    """User sequence: click a main-table row, then click a CVE row.

    Each table keeps its own selection, so the main table still holds a
    stale selection when the CVE row is clicked. The click must resolve
    through the clicked table -- a first-table-wins lookup would resolve
    the CVE click to the stale main-table finding and open nothing (the
    "details are not shown for the found IPs" regression).
    """
    app, _box = make_app(pytest.MonkeyPatch())
    try:
        app._on_finding(finding("portscan", summary="ssh ok"))
        app._on_finding(finding("cve", data={"cve": {"id": "CVE-1", "base_score": 7.5,
                                                      "status": "Analyzed"}}))
        app.update_idletasks()
        app.tree.selection_set("_finding:0")
        # The stale main selection must survive into the CVE click: no
        # re-render happens between two user clicks in the real GUI.
        assert app.tree.selection() == ("_finding:0",)
        app.cve_tree.selection_set(app.cve_tree.get_children()[0])
        # Tk's selection-change -> <<TreeviewSelect>> trace is unreliable on
        # some platform builds (python.org CPython 3.13 on macOS/Aqua never
        # delivered it), so generate the event a real click would produce --
        # same queue, same bindtag dispatch, deterministic everywhere.
        app.cve_tree.event_generate("<<TreeviewSelect>>")
        delivered = _wait_until(
            app,
            lambda: any(
                t.title() == i18n.tr("cve.dialog.title") for t in toplevels(app)
            ),
        )
        assert delivered, "the CVE-row click never opened its details window"
        tops = toplevels(app)
        assert len(tops) == 1, "a stale main-table selection must not shadow a CVE-row click"
        assert tops[0].title() == i18n.tr("cve.dialog.title")
        assert i18n.tr("finding_row_header", severity="info", module="cve",
                       target=app._findings[1].target) in app.help_text.get("1.0", "end-1c")
        tops[0].destroy()
    finally:
        app._on_close()


def test_cve_double_click_with_stale_main_selection_still_opens_window() -> None:
    """Same shadowing trap via double-click: resolve through the clicked widget."""
    app, _box = make_app(pytest.MonkeyPatch())
    try:
        app._on_finding(finding("portscan", summary="ssh ok"))
        app._on_finding(finding("cve", data={"cve": {"id": "CVE-1", "base_score": 7.5,
                                                      "status": "Analyzed"}}))
        app.update_idletasks()
        app.tree.selection_set("_finding:0")
        app.cve_tree.selection_set(app.cve_tree.get_children()[0])
        app._on_row_double_click(types.SimpleNamespace(widget=app.cve_tree))
        tops = toplevels(app)
        assert len(tops) == 1
        assert tops[0].title() == i18n.tr("cve.dialog.title")
        tops[0].destroy()
    finally:
        app._on_close()


def test_double_click_without_selection_is_a_noop() -> None:
    app, _box = make_app(pytest.MonkeyPatch())
    try:
        app._on_row_double_click(None)
        assert toplevels(app) == []
    finally:
        app._on_close()


def test_analyze_selected_without_selection_shows_info() -> None:
    app, box = make_app(pytest.MonkeyPatch())
    try:
        app._analyze_selected()
        assert box.calls and box.calls[-1][0] == "info"
        assert box.calls[-1][2] == i18n.tr("select_finding_first")
    finally:
        app._on_close()


# ---------------------------------------------------------------------------
# Scan guards
# ---------------------------------------------------------------------------


def test_empty_target_blocks_the_scan() -> None:
    app, box = make_app(pytest.MonkeyPatch())
    try:
        app.range_var.set("")
        app._start_scan()
        assert box.calls and box.calls[-1][0] == "warning"
        assert box.calls[-1][2] == i18n.tr("enter_target")
        assert app._scanning is False
        assert app.start_btn.cget("state") == "normal"
    finally:
        app._on_close()


def test_bad_port_blocks_the_scan() -> None:
    app, box = make_app(pytest.MonkeyPatch())
    try:
        app.range_var.set("127.0.0.1")
        app.port_var.set("not-a-port")
        app._start_scan()
        assert box.calls and box.calls[-1][0] == "error"
        assert app._scanning is False
    finally:
        app._on_close()


def test_private_policy_blocks_public_target() -> None:
    app, box = make_app(pytest.MonkeyPatch())
    try:
        app.range_var.set("8.8.8.8")
        app.port_var.set("80")
        app.policy_var.set("private")
        app._start_scan()
        assert box.calls and box.calls[-1][0] == "error"
        assert app._scanning is False
    finally:
        app._on_close()


def test_declined_public_scan_is_recorded() -> None:
    app, box = make_app(pytest.MonkeyPatch(), answer=False)
    try:
        app.range_var.set("8.8.8.8")
        app.port_var.set("80")
        app.policy_var.set("public")
        app._start_scan()
        assert box.calls and box.calls[-1][0] == "askyesno"
        assert app.status_var.get() == i18n.tr("scan_cancelled_declined")
        assert app._scanning is False
    finally:
        app._on_close()


def test_double_start_is_blocked() -> None:
    app, box = make_app(pytest.MonkeyPatch())
    try:
        app._scanning = True
        app._start_scan()
        assert box.calls and box.calls[-1][0] == "info"
        assert box.calls[-1][2] == i18n.tr("a_scan_is_running")
    finally:
        app._on_close()


def test_stop_without_context_is_a_noop() -> None:
    app, box = make_app(pytest.MonkeyPatch())
    try:
        app._stop()
        assert box.calls == []
        assert app.status_var.get() == i18n.tr("ready")
    finally:
        app._on_close()


def test_open_flow_without_modules_warns() -> None:
    app, box = make_app(pytest.MonkeyPatch())
    try:
        app._module_vars.clear()
        app._open_flow()
        assert box.calls and box.calls[-1][0] == "warning"
        assert toplevels(app) == []
    finally:
        app._on_close()


# ---------------------------------------------------------------------------
# Worker queue -> UI callbacks
# ---------------------------------------------------------------------------


def test_poll_queue_routes_every_message_kind() -> None:
    app, _box = make_app(pytest.MonkeyPatch())
    try:
        app._queue.put(("status", "hello"))
        app._queue.put(("progress", (1, 4, 2.0)))
        app._queue.put(("finding", finding("portscan")))
        app._queue.put(("test_output", "output line"))
        app._queue.put(("done", 1))
        app._poll_queue()
        # The done message wins the status line; its elapsed figure is a
        # wall-clock measurement, so only the stable parts are asserted.
        status = app.status_var.get()
        assert status.startswith("Scan finished: 1/4 probes in ")
        assert app._findings and app._findings[0].module == "portscan"
    finally:
        app._on_close()


def test_on_done_restores_the_start_button() -> None:
    app, _box = make_app(pytest.MonkeyPatch())
    try:
        app._scanning = True
        app._set_start_enabled(False)
        assert app.start_btn.cget("state") == "disabled"
        app._on_done(0)
        assert app._scanning is False
        assert app.start_btn.cget("state") == "normal"
        assert i18n.tr("scan_finished_help", count=0).split(".")[0] in app.help_text.get("1.0", "end-1c")
    finally:
        app._on_close()


def test_on_error_shows_the_message_and_reenables() -> None:
    app, box = make_app(pytest.MonkeyPatch())
    try:
        app._scanning = True
        app._on_error("boom")
        assert app._scanning is False
        assert app.start_btn.cget("state") == "normal"
        assert box.calls and box.calls[-1][0] == "error"
        assert box.calls[-1][2] == "boom"
    finally:
        app._on_close()


# ---------------------------------------------------------------------------
# Fullscreen geometry
# ---------------------------------------------------------------------------


def test_toplevel_windows_open_with_the_full_screen_width() -> None:
    """The main window and the flow/pipeline/OSI Toplevels request
    full-screen geometry.

    The window manager decides how much of a geometry request it honours:
    Linux/Xvfb offsets windows below the menu bar, and macOS CI runners
    variously constrain the width (988 against a 1024 screen) or report a
    tiny placeholder for withdrawn windows (187x52 observed on py3.10).
    The realized geometry is therefore WM- and runner-dependent; the
    contract the code controls is the request itself, so this test spies on
    geometry() and asserts every window asks for the full screen size. The
    owner class is found via the MRO because tkinter moves geometry()
    between base classes across versions (Misc on older Pythons, the Wm
    mixin on 3.14+).
    """
    import tkinter as tk

    requests: list[str] = []
    owners = {
        next(c for c in cls.__mro__ if "geometry" in vars(c))
        for cls in (tk.Tk, tk.Toplevel)
    }

    def make_spy(original):
        def spy(self, newgeometry=None, **kwargs):
            if newgeometry is not None:
                requests.append(str(newgeometry))
            return original(self, newgeometry, **kwargs)
        return spy

    originals = {}
    app = None
    try:
        for owner in owners:
            original = owner.__dict__["geometry"]
            originals[owner] = original
            owner.geometry = make_spy(original)
        app, _box = make_app(pytest.MonkeyPatch())
        expected = f"{app.winfo_screenwidth()}x{app.winfo_screenheight()}+0+0"
        # The main window requests the full screen size during __init__.
        assert expected in requests, requests
        for opener in (app._open_flow, app._open_pipeline, app._open_osi):
            before = len(toplevels(app))
            mark = len(requests)
            opener()
            assert len(toplevels(app)) == before + 1
            assert expected in requests[mark:], requests[mark:]
            win = toplevels(app)[-1]
            # The child window registers an i18n observer; closing it removes
            # that observer again, which is what the next iteration expects.
            win._on_close()
    finally:
        for owner, original in originals.items():
            owner.geometry = original
        if app is not None:
            app._on_close()


# ---------------------------------------------------------------------------
# Child windows: animation state + observer cleanup
# ---------------------------------------------------------------------------


def test_flow_animator_builds_steps_and_steps_through_them() -> None:
    app, _box = make_app(pytest.MonkeyPatch())
    try:
        from stegolinopy.gui_flow import FlowAnimator

        win = FlowAnimator(app, ["portscan"], host="127.0.0.1", port=443)
        assert len(win._steps) == 4
        assert win._index == 0
        win._step_once()
        assert win._index == 1
        i18n.set_language("de")  # language observer rebuilds the steps
        assert len(win._steps) >= 2
        win._on_close()
    finally:
        app._on_close()


def test_pipeline_animator_stages_and_step_once() -> None:
    app, _box = make_app(pytest.MonkeyPatch())
    try:
        from stegolinopy.gui_analysis import STAGES, PipelineAnimator

        assert len(STAGES) == 7
        win = PipelineAnimator(app, targets=[Target("127.0.0.1", 80)], findings=[])
        assert win._stage_i == 0
        win._step_once()
        assert win._stage_i == 1
        win._on_close()
    finally:
        app._on_close()


def test_osi_window_layer_buttons_and_finding_counts() -> None:
    app, _box = make_app(pytest.MonkeyPatch())
    try:
        from stegolinopy.gui_osi import OsIModelWindow

        win = OsIModelWindow(app, findings=[finding("portscan")])
        assert sorted(win._layer_buttons) == [1, 2, 3, 4, 5, 6, 7]
        assert win._selected.number == 7
        assert win._layer_finding_count(4) == 1
        win._select_layer_by_number(4)
        assert win._selected.number == 4
        win._on_close()
    finally:
        app._on_close()


def test_child_windows_register_language_and_theme_observers_and_clean_up() -> None:
    """Each child window registers exactly one i18n and one theme observer
    and removes them both again on close. The observers are bound methods;
    the underlying windows are destroyed in teardown, which is expected here
    (the observers are inert against a destroyed Tcl interpreter)."""
    pytest.importorskip("tkinter")
    import tkinter as tk

    root = tk.Tk()
    root.withdraw()
    try:
        from stegolinopy import gui_theme
        from stegolinopy.gui_analysis import PipelineAnimator
        from stegolinopy.gui_flow import FlowAnimator
        from stegolinopy.gui_osi import OsIModelWindow

        before = len(i18n._observers)
        theme_before = len(gui_theme._theme_observers)
        win_flow = FlowAnimator(root, ["portscan"])
        win_pipe = PipelineAnimator(root, targets=[], findings=[])
        win_osi = OsIModelWindow(root, findings=[])
        assert len(i18n._observers) == before + 3
        assert len(gui_theme._theme_observers) == theme_before + 3
        win_flow._on_close()
        win_pipe._on_close()
        win_osi._on_close()
        assert len(i18n._observers) == before
        assert len(gui_theme._theme_observers) == theme_before
    finally:
        root.destroy()


# ---------------------------------------------------------------------------
# Data export round-trip (models used by the GUI export path)
# ---------------------------------------------------------------------------


def test_scan_report_json_round_trip() -> None:
    import json

    target = Target("127.0.0.1", 80)
    report = ScanReport(targets=[target], findings=[finding("portscan", host="127.0.0.1", port=80)])
    text = report.to_json()
    assert isinstance(text, str)
    data = json.loads(text)
    assert data["targets"] == [{"host": "127.0.0.1", "port": 80}]
    assert data["findings"][0]["target"] == {"host": "127.0.0.1", "port": 80}
    assert data["findings"][0]["osi_layer"] == 4


# ---------------------------------------------------------------------------
# Module checkbox guard: the cve box can never be unchecked
# ---------------------------------------------------------------------------


def test_cve_checkbox_cannot_be_unchecked() -> None:
    app, _box = make_app(pytest.MonkeyPatch())
    try:
        var = app._module_vars["cve"]
        var.set(False)
        assert var.get() is True
    finally:
        app._on_close()


# ---------------------------------------------------------------------------
# Port presets
# ---------------------------------------------------------------------------


def test_port_presets_fill_the_port_field() -> None:
    app, _box = make_app(pytest.MonkeyPatch())
    try:
        app._set_well_known_ports()
        assert app.port_var.get() == "1-1024"
        app._set_all_ports()
        assert app.port_var.get() == "1-65535"
        app._set_custom_ports()
        assert app.port_var.get() == ""
        app._set_top_ports()
        assert app.port_var.get() == ",".join(str(p) for p in gui._TOP_PORTS)
    finally:
        app._on_close()


# ---------------------------------------------------------------------------
# Policy controls
# ---------------------------------------------------------------------------


def test_policy_segmented_control_sets_the_policy() -> None:
    app, _box = make_app(pytest.MonkeyPatch())
    try:
        if hasattr(app, "_policy_segmented"):
            # CTkSegmentedButton.set() does not fire the command callback,
            # so drive the handler directly, as a click would.
            app._policy_segmented.set(i18n.tr("policy_public"))
            app._on_policy_segmented(i18n.tr("policy_public"))
        else:  # ttk fallback: radio buttons
            app.policy_var.set("public")
            app._on_policy_changed()
        assert app.policy_var.get() == "public"
        assert app.policy_info_var.get() == i18n.tr("policy_status", mode="public")
    finally:
        app._on_close()


# ---------------------------------------------------------------------------
# Observer accounting for the main window itself
# ---------------------------------------------------------------------------


def test_main_window_registers_and_unregisters_observers() -> None:
    lang_before = len(i18n._observers)
    theme_before = len(gui_theme._theme_observers)
    pages_before = len(gui_scroll._pages)
    app, _box = make_app(pytest.MonkeyPatch())
    assert len(i18n._observers) == lang_before + 1
    assert len(gui_theme._theme_observers) == theme_before + 1
    assert len(gui_scroll._pages) == pages_before + 1
    app._on_close()
    assert len(i18n._observers) == lang_before
    assert len(gui_theme._theme_observers) == theme_before
    assert len(gui_scroll._pages) == pages_before


# ---------------------------------------------------------------------------
# ttk fallback: module flagging in a subprocess (import hook)
# ---------------------------------------------------------------------------


def test_ttk_fallback_module_flag_round_trip() -> None:
    pytest.importorskip("tkinter")
    script = "\n".join([
        "import builtins, sys",
        "real = builtins.__import__",
        "def blocked(name, *a, **k):",
        "    if name.startswith('customtkinter'):",
        "        raise ImportError('blocked')",
        "    return real(name, *a, **k)",
        "builtins.__import__ = blocked",
        "from stegolinopy import gui, i18n",
        "app = gui.App()",
        "app.withdraw()",
        "assert gui.ctk is None",
        "assert type(app._module_boxes['portscan']).__module__ == 'tkinter.ttk'",
        "label = str(app._module_boxes['portscan'].cget('text'))",
        "assert not label.endswith('●')",
        "app._mark_module('portscan')",
        "assert str(app._module_boxes['portscan'].cget('text')).endswith('●')",
        "app._clear()",
        "assert not str(app._module_boxes['portscan'].cget('text')).endswith('●')",
        "assert app.start_btn.cget('text') == '▶ ' + i18n.tr('start_scan')",
        "app._on_close()",
        "print('ok')",
    ])
    import os

    env = {**os.environ, "PYTHONPATH": "src", "STEGOLINOPYPY_LANG": "en"}
    proc = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True,
                          timeout=60, env=env)
    assert proc.returncode == 0, f"ttk fallback failed:\n{proc.stderr}"
    assert "ok" in proc.stdout


# ---------------------------------------------------------------------------
# Static-text retranslation: every mapped key is a real translation
# ---------------------------------------------------------------------------


def test_static_text_map_keys_all_translate() -> None:
    app, _box = make_app(pytest.MonkeyPatch())
    try:
        for _widget, key in app._static_text_map:
            assert key in EN_TABLE and key in DE_TABLE
    finally:
        app._on_close()


# ---------------------------------------------------------------------------
# Severity tag configuration follows the active palette
# ---------------------------------------------------------------------------


def test_severity_tags_reflect_the_active_palette() -> None:
    app, _box = make_app(pytest.MonkeyPatch())
    try:
        gui_theme.configure_severity_tags(app.tree)
        light = app.tree.tag_configure("high")
        assert light["foreground"] == gui_theme.SEVERITY_COLORS["high"]
        gui_theme.set_dark_mode(True)
        gui_theme.configure_severity_tags(app.tree)
        dark = app.tree.tag_configure("high")
        assert dark["foreground"] == "#f87171"
        assert dark["background"] == "#450a0a"
        gui_theme.set_dark_mode(False)
    finally:
        app._on_close()


def test_dark_toggle_retints_every_table_without_manual_configure() -> None:
    """Bug #3 regression: the theme observer re-tints all tables by itself."""
    app, _box = make_app(pytest.MonkeyPatch())
    try:
        # Starting palette (dark by default): severity/zebra tags carry the
        # active-mode colors.
        light = app.tree.tag_configure("high")
        assert light["foreground"] == gui_theme.SEVERITY_COLORS["high"]
        assert light["background"] == gui_theme.SEVERITY_TINTS["high"]
        gui_theme.set_dark_mode(True)
        app.update_idletasks()
        # Dark palette: _apply_palette() re-tinted every table, no explicit
        # configure_severity_tags call in between.
        for tree in app._trees():
            dark = tree.tag_configure("high")
            assert dark["foreground"] == "#f87171", tree
            assert dark["background"] == "#450a0a", tree
            assert tree.tag_configure("odd")["background"] == "#162032", tree
        gui_theme.set_dark_mode(False)
        app.update_idletasks()
        for tree in app._trees():
            assert tree.tag_configure("high")["foreground"] == gui_theme.SEVERITY_COLORS["high"]
    finally:
        app._on_close()


# ---------------------------------------------------------------------------
# Placeholder labels: shown when empty, hidden when findings exist
# ---------------------------------------------------------------------------


def test_empty_placeholders_track_the_findings_model() -> None:
    app, _box = make_app(pytest.MonkeyPatch())
    try:
        assert len(app._placeholders) == 2
        app._on_finding(finding("portscan"))
        app.update_idletasks()
        for _tree, placeholder in app._placeholders:
            assert placeholder.place_info() == {}
        app._clear()
        app._render_rows()  # _clear() does not re-show placeholders; render does
        app.update_idletasks()
        for _tree, placeholder in app._placeholders:
            assert placeholder.place_info() != {}
    finally:
        app._on_close()


# ---------------------------------------------------------------------------
# Range specs: covering_networks() + parse_range_spec() live in the engine
# ---------------------------------------------------------------------------


def _blocks(nets: list[str]) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """Parsed networks, ordered by their first address."""
    return sorted(
        (ipaddress.ip_network(spec) for spec in nets),
        key=lambda net: int(net.network_address),
    )


@pytest.mark.parametrize(
    "first,last",
    [
        ("10.0.0.7", "10.0.0.7"),          # single host
        ("10.0.0.0", "10.0.0.255"),        # aligned /24
        ("192.168.1.1", "192.168.1.254"), # unaligned, the classic case
        ("192.168.1.254", "192.168.1.1"), # reversed -> auto-swapped
        ("0.0.0.0", "255.255.255.255"),   # the whole IPv4 space
        ("::1", "::4"),                     # IPv6
        ("::", "::"),                        # IPv6 unspecified
        ("fd00::1", "fd00::ff"),            # IPv6 ULA tail
    ],
)
def test_covering_networks_is_an_exact_cover(first: str, last: str) -> None:
    """The blocks tile [first, last] exactly: no gaps, no overlap, aligned."""
    nets = covering_networks(first, last)
    lo = min(int(ipaddress.ip_address(first)), int(ipaddress.ip_address(last)))
    hi = max(int(ipaddress.ip_address(first)), int(ipaddress.ip_address(last)))
    cursor = lo
    for net in _blocks(nets):
        assert int(net.network_address) == cursor, "a gap or overlap between blocks"
        assert cursor % net.num_addresses == 0, "block is not aligned"
        cursor = int(net.broadcast_address) + 1
    assert cursor == hi + 1, "the cover does not end at the last address"


def test_covering_networks_known_decompositions() -> None:
    assert covering_networks("10.0.0.7", "10.0.0.7") == ["10.0.0.7/32"]
    assert covering_networks("10.0.0.0", "10.0.0.255") == ["10.0.0.0/24"]
    assert covering_networks("0.0.0.0", "255.255.255.255") == ["0.0.0.0/0"]
    assert covering_networks("192.168.1.1", "192.168.1.7") == [
        "192.168.1.1/32", "192.168.1.2/31", "192.168.1.4/30",
    ]
    assert covering_networks("::1", "::4") == ["::1/128", "::2/127", "::4/128"]


@pytest.mark.parametrize(
    "first,last",
    [
        ("nope", "10.0.0.1"),
        ("", ""),
        ("10.0.0.1", "::1"),        # mixed families
        ("10.0.0.1", "10.0.0.256"),  # not an address
    ],
)
def test_covering_networks_rejects_bad_input(first: str, last: str) -> None:
    with pytest.raises(ValueError):
        covering_networks(first, last)


@pytest.mark.parametrize(
    "spec,expected",
    [
        ("192.168.1.7", ["192.168.1.7/32"]),                      # bare IP -> /32
        ("192.168.1.1-192.168.1.7", ["192.168.1.1/32", "192.168.1.2/31", "192.168.1.4/30"]),
        ("192.168.1.7-192.168.1.1", ["192.168.1.1/32", "192.168.1.2/31", "192.168.1.4/30"]),
        ("10.0.0.5/24", ["10.0.0.0/24"]),                          # host bits cleared
        ("::", ["::/128"]),
    ],
)
def test_parse_range_spec_normalises(spec: str, expected: list[str]) -> None:
    assert parse_range_spec(spec) == expected


@pytest.mark.parametrize("spec", ["", "   ", "example.com", "256.1.1.1", "10.0.0.1-::1"])
def test_parse_range_spec_rejects_garbage(spec: str) -> None:
    with pytest.raises(ValueError):
        parse_range_spec(spec)


def test_start_scan_triggers_device_discovery() -> None:
    """The Devices tab follows the scan: _start_scan sweeps the scanned range."""
    app, _box = make_app(pytest.MonkeyPatch())
    try:
        app.range_var.set("127.0.0.1")
        app.port_var.set("80")
        app._start_scan()
        assert app._device_ctx is not None, "a scan must kick off device discovery"
        assert _wait_until(app, lambda: not app._scanning), "the loopback scan should finish"
    finally:
        app._on_close()


# ---------------------------------------------------------------------------
# Test runner window (the Run Tests button)
# ---------------------------------------------------------------------------


def _wait_until(app, predicate, timeout: float = 30.0) -> bool:
    """Pump the Tk event loop until predicate() holds, or timeout."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        app.update()
        if predicate():
            return True
        time.sleep(0.02)
    return bool(predicate())


def test_find_project_root_env_override(monkeypatch, tmp_path) -> None:
    (tmp_path / "tests").mkdir()
    monkeypatch.setenv("STEGOLINOPYPY_PROJECT_ROOT", str(tmp_path))
    assert gui_testrunner.find_project_root() == str(tmp_path)
    monkeypatch.delenv("STEGOLINOPYPY_PROJECT_ROOT")
    # Without the override the CWD (the repo, where pytest runs) has tests/.
    assert gui_testrunner.find_project_root() is not None


def test_test_runner_window_streams_output() -> None:
    app, _box = make_app(pytest.MonkeyPatch())
    win = gui_testrunner.TestRunnerWindow(
        app, command=[sys.executable, "-c", "print('runner-marker-42')"]
    )
    try:
        assert _wait_until(app, lambda: win._finished)
        assert win._state == "ok"
        assert "runner-marker-42" in win._log.get("1.0", "end")
        assert win._status_var.get() == i18n.tr("testrunner.done_ok")
        # Language switch re-renders title/status; theme switch recolors the log.
        i18n.set_language("de")
        assert win.title() == i18n.tr("testrunner.title")
        assert win._status_var.get() == i18n.tr("testrunner.done_ok")
        i18n.set_language("en")
        gui_theme.set_dark_mode(True)
        assert win._log.cget("bg") == gui_theme.CARD
        gui_theme.set_dark_mode(False)
    finally:
        win._on_close()


def test_test_runner_window_stop_terminates() -> None:
    app, _box = make_app(pytest.MonkeyPatch())
    win = gui_testrunner.TestRunnerWindow(
        app, command=[sys.executable, "-c", "import time; time.sleep(60)"]
    )
    try:
        assert _wait_until(app, lambda: win._proc is not None)
        win._stop()
        assert _wait_until(app, lambda: win._finished)
        assert win._state == "stopped"
        assert win._stop_btn.instate(["disabled"])
    finally:
        win._on_close()


def test_run_tests_button_opens_dedicated_window() -> None:
    mp = pytest.MonkeyPatch()
    mp.setattr(gui_testrunner, "pytest_command",
                lambda: [sys.executable, "-c", "print('btn-marker')"])
    app, _box = make_app(mp)
    try:
        app._start_test_runner()
        win = app._test_runner_window
        assert win is not None
        # The main window's scan state stays untouched while tests run.
        assert app._scanning is False
        app._start_test_runner()  # a second click refocuses, no duplicate
        assert app._test_runner_window is win
        assert _wait_until(app, lambda: win._finished)
        assert win._state == "ok"
        assert "btn-marker" in win._log.get("1.0", "end")
        win._on_close()
        assert app._test_runner_window is None
    finally:
        mp.undo()


# ---------------------------------------------------------------------------
# Scan history window (the History button)
# ---------------------------------------------------------------------------


def _hist_report(findings: list[Finding]) -> ScanReport:
    """A ScanReport with one target, for the history-store tests below."""
    return ScanReport(targets=[Target(host="127.0.0.1", port=22)], findings=findings)


def test_history_button_opens_window_and_lists_scans() -> None:
    mp = pytest.MonkeyPatch()
    box = FakeMessagebox()
    mp.setattr(gui_history, "messagebox", box)
    app, _box = make_app(mp)
    try:
        with HistoryStore() as store:
            store.record(_hist_report([finding("bannerprobe", summary="one")]))
            store.record(_hist_report([finding("tlsprobe", summary="two")]))
        btn = static_widget(app, "history")
        btn.invoke()
        win = app._history_window
        assert win is not None
        # Newest scan first; both runs are listed.
        iids = win._tree.get_children()
        assert len(iids) == 2
        # Treeview cell values are strings; the findings column is index 4.
        assert int(win._tree.item(iids[0], "values")[4]) == 1
        btn.invoke()  # a second click refocuses, no duplicate window
        assert app._history_window is win
        win._on_close()
        assert app._history_window is None
    finally:
        mp.undo()


def test_history_window_language_switch_rerenders() -> None:
    app, _box = make_app(pytest.MonkeyPatch())
    try:
        app._open_history()
        win = app._history_window
        assert win is not None
        assert win.title() == i18n.tr("history_window_title")
        i18n.set_language("de")
        assert win.title() == i18n.tr("history_window_title")
        assert win._refresh_btn.cget("text") == i18n.tr("history_refresh")
        i18n.set_language("en")
        win._on_close()
        assert app._history_window is None
    finally:
        pass


def test_history_window_delete_flow() -> None:
    mp = pytest.MonkeyPatch()
    box = FakeMessagebox(answer=True)
    mp.setattr(gui_history, "messagebox", box)
    app, _box = make_app(mp)
    try:
        with HistoryStore() as store:
            store.record(_hist_report([finding("bannerprobe")]))
            store.record(_hist_report([finding("bannerprobe")]))
        app._open_history()
        win = app._history_window
        assert win is not None
        # No selection: the window asks for exactly one scan.
        win._delete_selected()
        assert box.calls[-1][2] == i18n.tr("history_need_one")
        # One selected + confirmed: the scan is gone from the table.
        iid = win._tree.get_children()[0]
        win._tree.selection_set(iid)
        win._delete_selected()
        assert box.calls[-1][0] == "askyesno"
        assert len(win._tree.get_children()) == 1
        win._on_close()
    finally:
        mp.undo()


def test_history_window_compare_opens_diff_window() -> None:
    mp = pytest.MonkeyPatch()
    box = FakeMessagebox()
    mp.setattr(gui_history, "messagebox", box)
    app, _box = make_app(mp)
    try:
        with HistoryStore() as store:
            old_id = store.record(_hist_report([
                finding("m1", summary="same"),
                finding("m2", summary="goes away"),
            ]))
            new_id = store.record(_hist_report([
                finding("m1", summary="same"),
                finding("m3", summary="appears"),
            ]))
        app._open_history()
        win = app._history_window
        assert win is not None
        iids = sorted(win._tree.get_children())
        # Fewer than two selected: the window explains what it needs.
        win._compare_selected()
        assert box.calls[-1][2] == i18n.tr("history_need_two")
        win._tree.selection_set(*iids)
        win._compare_selected()
        # The diff window opens as a child of the history window.
        diff_wins = [w for w in win.winfo_children() if isinstance(w, gui_history.ScanDiffWindow)]
        assert len(diff_wins) == 1
        assert diff_wins[0].title() == i18n.tr("history_diff_title", old=old_id, new=new_id)
        win._on_close()
    finally:
        mp.undo()


def test_scan_diff_window_renders_new_and_resolved() -> None:
    app, _box = make_app(pytest.MonkeyPatch())
    with HistoryStore() as store:
        old_id = store.record(_hist_report([finding("m1", summary="same"),
                                           finding("m2", summary="resolved")]))
        new_id = store.record(_hist_report([finding("m1", summary="same"),
                                           finding("m3", summary="new")]))
        diff = store.diff(old_id, new_id)
    win = gui_history.ScanDiffWindow(app, old_id=old_id, new_id=new_id, diff=diff)
    try:
        assert len(win._new_tree.get_children()) == 1
        assert len(win._resolved_tree.get_children()) == 1
        assert win._new_label.cget("text") == i18n.tr("history_diff_new", count=1)
        assert win._resolved_label.cget("text") == i18n.tr("history_diff_resolved", count=1)
        i18n.set_language("de")
        assert win._new_label.cget("text") == i18n.tr("history_diff_new", count=1)
        i18n.set_language("en")
    finally:
        win._on_close()


def test_scan_worker_records_history(sync_banner_server: int) -> None:
    """A completed GUI scan lands in the history database (best effort)."""
    app, _box = make_app(pytest.MonkeyPatch())
    try:
        targets = [Target(host="127.0.0.1", port=sync_banner_server)]
        modules = [default_registry().get("banner")]
        app._scan_worker(targets, modules, ScanContext(timeout=1.0), 1)
        with HistoryStore() as store:
            scans = store.list_scans()
            assert len(scans) == 1
            assert scans[0].n_targets == 1
            assert scans[0].n_findings >= 1
            assert store.load_findings(scans[0].id)
    finally:
        app._on_close()


# ---------------------------------------------------------------------------
# Findings filter bar + row context menu
# ---------------------------------------------------------------------------


def test_filter_text_entry_hides_nonmatching_rows() -> None:
    """The free-text filter matches any cell of either table, live."""
    app, _box = make_app(pytest.MonkeyPatch())
    try:
        app._on_finding(finding("portscan", host="10.0.0.1", port=22, severity="high", summary="SSH open"))
        app._on_finding(finding("portscan", host="10.0.0.2", port=80, severity="low", summary="HTTP open"))
        app._on_finding(finding("cve", host="10.0.0.3", port=None, severity="high", summary="CVE found",
                                 data={"cve": {"id": "CVE-2024-0001"}}))
        app.update_idletasks()
        assert len(app.tree.get_children()) == 2
        assert len(app.cve_tree.get_children()) == 1
        # Case-insensitive substring over every displayed cell.
        app._filter_var.set("SSH")
        app.update_idletasks()
        assert app.tree.get_children() == (app._row_iid(0),)
        assert app.cve_tree.get_children() == ()
        app._filter_var.set("cve-2024")
        app.update_idletasks()
        assert app.tree.get_children() == ()
        assert len(app.cve_tree.get_children()) == 1
        # Host text filters the main table too.
        app._filter_var.set("10.0.0.2")
        app.update_idletasks()
        assert app.tree.get_children() == (app._row_iid(1),)
    finally:
        app._on_close()


def test_severity_combo_filter_and_clear_button() -> None:
    """The dropdown narrows to one severity; the ✕ button drops both filters."""
    app, _box = make_app(pytest.MonkeyPatch())
    try:
        app._on_finding(finding("portscan", severity="high", summary="a"))
        app._on_finding(finding("portscan", severity="low", summary="b"))
        app._on_finding(finding("portscan", severity="info", summary="c"))
        app.update_idletasks()
        assert len(app.tree.get_children()) == 3
        # Severity words stay raw in the dropdown (the tables show the same).
        assert list(app._sev_combo.cget("values")) == [EN_TABLE["filter_severity_all"], *gui._SEVERITY_ORDER]
        app._sev_filter_var.set("low")
        app.update_idletasks()
        assert app.tree.get_children() == (app._row_iid(1),)
        # Text + severity combine; a hopeless text hides everything...
        app._filter_var.set("zzz-no-such-text")
        app.update_idletasks()
        assert app.tree.get_children() == ()
        # ...and the ✕ button restores the full table.
        app._clear_filter()
        app.update_idletasks()
        assert len(app.tree.get_children()) == 3
        assert app._sev_filter_var.get() == EN_TABLE["filter_severity_all"]
    finally:
        app._on_close()


def test_filter_no_matches_placeholder() -> None:
    """An active filter that hides a table swaps in the 'no matches' text."""
    app, _box = make_app(pytest.MonkeyPatch())
    try:
        app._on_finding(finding("portscan", summary="only finding"))
        app.update_idletasks()
        # No filter: placeholders stay hidden with a non-empty model.
        for _tree, placeholder in app._placeholders:
            assert placeholder.place_info() == {}
        app._filter_var.set("nothing-matches-this")
        app.update_idletasks()
        for _tree, placeholder in app._placeholders:
            assert placeholder.place_info() != {}
            assert placeholder.cget("text") == EN_TABLE["filter_no_matches"]
        app._filter_var.set("")
        app.update_idletasks()
        for _tree, placeholder in app._placeholders:
            assert placeholder.place_info() == {}
    finally:
        app._on_close()


def test_filter_state_survives_language_switch() -> None:
    """Switching language re-labels the dropdown but keeps the filter state."""
    app, _box = make_app(pytest.MonkeyPatch())
    try:
        app._on_finding(finding("portscan", severity="high", summary="a"))
        app._on_finding(finding("portscan", severity="low", summary="b"))
        app.update_idletasks()
        app._sev_filter_var.set("low")
        app.update_idletasks()
        assert len(app.tree.get_children()) == 1
        i18n.set_language("de")
        # Severity words are raw; only the "all" entry is localized.
        assert app._sev_filter_var.get() == "low"
        assert len(app.tree.get_children()) == 1
        app._sev_filter_var.set(DE_TABLE["filter_severity_all"])
        app.update_idletasks()
        assert len(app.tree.get_children()) == 2
        i18n.set_language("en")
        # Back to EN: the observer re-localizes the "all" entry in place.
        assert app._sev_filter_var.get() == EN_TABLE["filter_severity_all"]
        assert list(app._sev_combo.cget("values"))[0] == EN_TABLE["filter_severity_all"]
        assert len(app.tree.get_children()) == 2
    finally:
        app._on_close()


def test_context_menu_copy_and_filter_actions() -> None:
    """The right-click menu copies, filters, and analyzes via its own table."""
    app, _box = make_app(pytest.MonkeyPatch())
    try:
        f0 = finding("portscan", host="10.0.0.1", port=22, severity="high", summary="SSH open")
        f1 = finding("portscan", host="10.0.0.2", port=80, severity="low", summary="HTTP open")
        app._on_finding(f0)
        app._on_finding(f1)
        app.update_idletasks()
        app.tree.selection_set(app._row_iid(0))
        menu = app._build_findings_menu(f0, app.tree)
        try:
            # Entry order: analyze, copy summary, copy target, separator,
            # filter severity, filter module, filter host.
            menu.invoke(1)
            assert app.clipboard_get() == "SSH open"
            menu.invoke(2)
            assert app.clipboard_get() == str(f0.target)
            menu.invoke(5)  # filter by module
            app.update_idletasks()
            assert app._filter_var.get() == "portscan"
            assert len(app.tree.get_children()) == 2
            menu.invoke(4)  # filter by severity (f0 is high)
            app.update_idletasks()
            assert app._sev_filter_var.get() == "high"
            assert app.tree.get_children() == (app._row_iid(0),)
            menu.invoke(6)  # filter by host of f0
            app.update_idletasks()
            assert app._filter_var.get() == "10.0.0.1"
            assert app.tree.get_children() == (app._row_iid(0),)
            menu.invoke(0)  # analyze resolves through the clicked table
            assert "SSH open" in app.detail.get("1.0", "end")
        finally:
            menu.destroy()
    finally:
        app._on_close()


def test_context_menu_on_cve_row_resolves_own_table() -> None:
    """A CVE-row menu must not resolve through a stale main-table selection."""
    app, _box = make_app(pytest.MonkeyPatch())
    try:
        main = finding("portscan", host="10.0.0.1", port=22, summary="main row")
        cve_hit = finding("cve", host="10.0.0.2", port=None, severity="high", summary="CVE row",
                          data={"cve": {"id": "CVE-2024-9999", "base_score": 9.1, "status": "listed"}})
        app._on_finding(main)
        app._on_finding(cve_hit)
        app.update_idletasks()
        # Stale selection in the main table must not win over the CVE table.
        app.tree.selection_set(app._row_iid(0))
        app.cve_tree.selection_set(app._row_iid(1))
        menu = app._build_findings_menu(cve_hit, app.cve_tree)
        try:
            menu.invoke(0)  # analyze -> CVE detail window for the CVE row
        finally:
            menu.destroy()
        windows = [w for w in app._cve_detail_windows.values() if w[0].winfo_exists()]
        assert len(windows) == 1
        assert windows[0][1] is cve_hit
    finally:
        app._on_close()


# ---------------------------------------------------------------------------
# Devices tab: hybrid discovery (gui_devices)
# ---------------------------------------------------------------------------


def test_device_sweep_helpers_are_bounded_and_filtered() -> None:
    """expand_networks() caps the probe list; ip_in_networks() filters literals."""
    hosts = gui_devices.expand_networks(["10.0.0.0/29"], cap=4)
    assert hosts == ["10.0.0.0", "10.0.0.1", "10.0.0.2", "10.0.0.3"], \
        "the cap truncates in network order; full blocks expand"
    assert gui_devices.expand_networks(["10.0.0.6/31"]) == ["10.0.0.6", "10.0.0.7"], \
        "/31 keeps both ends"
    assert gui_devices.expand_networks(["10.0.0.9/32"]) == ["10.0.0.9"], \
        "/32 keeps its single address"
    assert gui_devices.ip_in_networks("10.0.0.5", ["10.0.0.0/24"])
    assert not gui_devices.ip_in_networks("10.1.0.5", ["10.0.0.0/24"])
    assert not gui_devices.ip_in_networks("not-an-ip", ["10.0.0.0/24"])
    assert not gui_devices.ip_in_networks("10.0.0.5", ["::1/128"]), \
        "mixed families never match"


def test_applying_a_range_discovers_the_live_banner_host(
    sync_banner_server: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Hybrid discovery E2E: applying 127.0.0.1-127.0.0.1 plots the sweep's live hit."""
    monkeypatch.setattr(gui_devices, "_SWEEP_PORTS", (sync_banner_server,))
    monkeypatch.setattr(gui_devices, "resolve_ptr", lambda ip, timeout: "")
    app, _box = make_app(pytest.MonkeyPatch())
    try:
        app._start_device_discovery(["127.0.0.1/32"])
        assert _wait_until(app, lambda: "127.0.0.1" in app._devices_pane._devices), \
            "the live sweep should confirm 127.0.0.1"
        device = app._devices_pane._devices["127.0.0.1"]
        assert device.live and device.ports == {sync_banner_server}
        summary = i18n.tr("devices.summary", total=1, live=1, arp=0)
        assert _wait_until(app, lambda: summary in str(app._devices_pane._info.cget("text"))), \
            "the info row summarises the book"
    finally:
        app._on_close()


def test_device_sweep_survives_closed_ports(
    sync_banner_server: int, closed_port: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: probe_port() yields None for closed ports; unpacking those
    Nones before filtering raised TypeError, which failed the whole sweep and
    left the worker closing its loop over orphaned tasks ("Event loop is
    closed"). The sweep must finish and report only the open port."""
    monkeypatch.setattr(gui_devices, "_SWEEP_PORTS", (sync_banner_server, closed_port))
    monkeypatch.setattr(gui_devices, "resolve_ptr", lambda ip, timeout: "")
    app, _box = make_app(pytest.MonkeyPatch())
    try:
        app._start_device_discovery(["127.0.0.1/32"])
        assert _wait_until(app, lambda: app._devices_pane._sweep_done), \
            "the sweep must finish even with a closed port in the mix"
        device = app._devices_pane._devices["127.0.0.1"]
        assert device.live and device.ports == {sync_banner_server}, \
            "only the open port is reported"
        assert device.latency_ms is not None, "the open connect still measured"
    finally:
        app._on_close()


def test_passive_arp_fill_merges_with_the_live_sweep(
    sync_banner_server: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An ARP-only fact survives the live confirmation: mac/vendor kept, live upgraded."""
    monkeypatch.setattr(gui_devices, "_SWEEP_PORTS", (sync_banner_server,))
    monkeypatch.setattr(
        gui_devices, "read_arp_cache_with_interface",
        lambda: [("127.0.0.1", "3c:22:fb:00:11:22", "lo0"),
                 ("10.9.8.7", "00:1a:1b:22:33:44", "en0")],
    )
    monkeypatch.setattr(gui_devices, "resolve_ptr", lambda ip, timeout: "")
    app, _box = make_app(pytest.MonkeyPatch())
    try:
        app._start_device_discovery(["127.0.0.1/32"])

        def merged() -> bool:
            device = app._devices_pane._devices.get("127.0.0.1")
            return bool(device and device.live and device.mac == "3c:22:fb:00:11:22")

        assert _wait_until(app, merged), "the sweep upgrades the ARP entry in place"
        device = app._devices_pane._devices["127.0.0.1"]
        assert device.vendor == "Apple", "the OUI lookup fills the vendor"
        assert device.ports == {sync_banner_server}, "the live ports merge in"
        assert device.interface == "lo0", "the ARP interface token survives the merge"
        assert device.latency_ms is not None, "the sweep measured a connect latency"
        assert "10.9.8.7" not in app._devices_pane._devices, "out-of-range ARP stays out"
    finally:
        app._on_close()


def test_policy_blocks_public_hosts_during_the_sweep() -> None:
    """The default private policy never dials public hosts; the sweep counts them."""
    app, _box = make_app(pytest.MonkeyPatch())
    try:
        app._start_device_discovery(["8.8.8.8/32"])
        assert _wait_until(app, lambda: app._devices_pane._sweep_done), "the sweep must finish"
        assert not app._devices_pane._devices, "a blocked host never reaches the book"
        assert app._devices_pane._blocked == 1
        assert i18n.tr("devices.blocked", count=1) in str(app._devices_pane._info.cget("text"))
    finally:
        app._on_close()


def test_device_graph_pill_click_pins_the_selection() -> None:
    """Standalone graph: pills render, a click selects, the info row shows the record."""
    root = tk.Tk()
    root.geometry("480x240+50+50")
    try:
        pane = gui_devices.DeviceGraphPane(root)
        pane.pack(fill="both", expand=True)
        root.update_idletasks()
        pane.upsert(gui_devices.Device(ip="10.0.0.1", mac="3c:22:fb:00:11:22", vendor="Apple"))
        pane.upsert(gui_devices.Device(ip="10.0.0.2", live=True, ports={22}))
        root.update_idletasks()
        graph = pane._graph
        assert graph.winfo_width() > 1, "the mapped canvas must have a real size"
        pills = [i for i in graph.find_all() if graph.type(i) == "text"]
        assert len(pills) == 2, "one text item per device pill"
        # Click a pill -> the info row pins that device's record.
        item = next(i for i in pills if "node" in graph.gettags(i))
        x0, y0, x1, y1 = graph.bbox(item)
        graph._on_press(types.SimpleNamespace(x=(x0 + x1) // 2, y=(y0 + y1) // 2))
        assert "10.0.0." in str(pane._info.cget("text")), "the selection shows its record"
        # Click the empty canvas -> back to the summary line.
        graph._on_press(types.SimpleNamespace(x=0, y=0))
        summary = i18n.tr("devices.summary", total=2, live=1, arp=1)
        assert summary in str(pane._info.cget("text")), "deselection restores the summary"
    finally:
        root.destroy()


def test_resolve_device_hostnames_bounded_pass(monkeypatch: pytest.MonkeyPatch) -> None:
    """The PTR naming pass returns only successful lookups and honours the cap."""
    import asyncio

    calls: list[str] = []
    monkeypatch.setattr(gui_devices, "_PTR_MAX_HOSTS", 2)

    def fake_ptr(ip: str, timeout: float) -> str:
        calls.append(ip)
        return f"host-{ip.rsplit('.', 1)[-1]}.example" if ip.endswith(".10") else ""

    monkeypatch.setattr(gui_devices, "resolve_ptr", fake_ptr)
    ctx = ScanContext(timeout=1.0)
    names = asyncio.run(gui_devices.resolve_device_hostnames(
        ["10.0.0.11", "10.0.0.10", "10.0.0.12"], timeout=1.0, ctx=ctx,
    ))
    # The cap keeps the two lowest IPs (sorted order); only .10 resolves.
    # (to_thread order is racy, so compare as a set.)
    assert sorted(calls) == ["10.0.0.10", "10.0.0.11"], "the cap trims in IP-sorted order"
    assert names == {"10.0.0.10": "host-10.example"}, "failed lookups stay absent"

    # A cancelled context resolves nothing at all.
    ctx.cancel()
    assert asyncio.run(gui_devices.resolve_device_hostnames(
        ["10.0.0.10"], timeout=1.0, ctx=ctx,
    )) == {}


def test_devices_detail_table_rows_and_selection_sync() -> None:
    """The table shows every fact; table and graph selections stay in sync."""
    from stegolinopy import services

    root = tk.Tk()
    root.geometry("640x360+50+50")
    try:
        pane = gui_devices.DeviceGraphPane(root)
        pane.pack(fill="both", expand=True)
        root.update_idletasks()
        arp_only = gui_devices.Device(ip="10.0.0.1", mac="3c:22:fb:00:11:22",
                                      vendor="Apple", interface="en0")
        live = gui_devices.Device(ip="10.0.0.2", live=True, ports={22, 80},
                                  latency_ms=1.5, hostname="box.example")
        pane.upsert(arp_only)
        pane.upsert(live)
        root.update_idletasks()

        rows = pane._table.get_children()
        assert len(rows) == 2, "one row per device, IP-sorted"
        assert list(pane._table.item(rows[0], "values")) == [
            i18n.tr("devices.status.arp"), "10.0.0.1", "—", "3c:22:fb:00:11:22",
            "Apple", "—", "—", "en0 · v4",
        ], "the ARP-only row carries every known fact"
        values = list(pane._table.item(rows[1], "values"))
        assert values[0] == i18n.tr("devices.status.live")
        assert values[1] == "10.0.0.2"
        assert values[2] == "box.example", "the PTR name shows up"
        assert values[5] == f"22/{services.lookup(22).name}, 80/{services.lookup(80).name}", \
            "ports carry their service names"
        assert values[6] == "1.5 ms", "the sweep latency is formatted"

        # Table selection -> graph selection (the ring) and the info row.
        pane._table.selection_set(rows[1])
        pane._on_table_select()
        assert pane._selected == "10.0.0.2"
        assert i18n.tr("devices.status.live") in str(pane._info.cget("text"))
        # Graph click -> table selection follows.
        pane._on_pick("10.0.0.1")
        assert list(pane._table.selection()) == [rows[0]]
        assert pane._selected == "10.0.0.1"

        # The hover tooltip formatter lists every known fact, one per line.
        tip = pane._device_tooltip(live)
        for fragment in ("10.0.0.2", "box.example", "22/", "1.5 ms", "v4"):
            assert fragment in tip, f"the tooltip mentions {fragment!r}"
        # Headings come from the translation table (and survive a switch).
        assert pane._table.heading("hostname", "text") == i18n.tr("devices.col.hostname")
        i18n.set_language("de")
        try:
            pane.retranslate()
            assert pane._table.heading("iface", "text") == i18n.tr("devices.col.iface")
            assert pane._table.heading("iface", "text") != "Interface"
        finally:
            i18n.set_language("en")
    finally:
        root.destroy()

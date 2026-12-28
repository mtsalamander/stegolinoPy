"""The CVE tab: gradient hero banner, severity badges, inline detail pane.
Last updated: 2026-12-28 08:05

What it is for:
    The fourth notebook tab is the CVE dashboard. Three pieces:

      1. cve_detail_fields() — the shared (fields, notice_title, notice)
         triple behind every CVE record view. The double-click popup window
         and the inline pane both render through it, so the two can never
         drift apart (field set, labels, applicability justification).
      2. CveHeroBanner — a gradient hero strip for the tab: shield glyph,
         tagline, a row of clickable severity badges (click one to narrow
         the findings tables to that severity, click the active one again to
         clear) and the silhouette stegosaurus. It subclasses the main
         window's HeroBanner and reuses its gradient strips.
      3. CveDetailPane — the inline record view pinned to the bottom of the
         tab: the selected CVE's full record in three label/value columns
         plus the applicability notice; a muted hint while no CVE row is
         selected.

    Every colour is read from gui_theme at draw/render time and every string
    from tr(), so the owner's theme observer (apply_palette) and language
    observer (retranslate) only need to trigger a re-render.
"""
from __future__ import annotations

import tkinter as tk
from collections.abc import Callable
from tkinter import ttk

from stegolinopy import gui_mascot, gui_theme
from stegolinopy.core.models import Finding
from stegolinopy.gui_common import HeroBanner
from stegolinopy.i18n import tr
from stegolinopy.services import describe_port

#: Shield glyph shown left of the hero tagline (same as the tab icon).
_SHIELD_GLYPH = "\U0001f6e1"  # 🛡


def cve_detail_fields(finding: Finding) -> tuple[list[tuple[str, str]], str, str]:
    """Build the shared CVE record triple: (fields, notice_title, notice).

    ``fields`` is the ordered (label, value) list every CVE view shows — the
    full NVD field set when the finding carries hit data, a compact recorded-
    facts fallback when it does not. ``notice_title``/``notice`` explain why
    the entry was reported (applicability justification, or the no-data hint).
    """
    hit = finding.data.get("cve")
    hit = hit if isinstance(hit, dict) else {}
    product = str(finding.data.get("product", "") or "-")
    version = str(finding.data.get("version") or "")
    service = describe_port(finding.target.port) if finding.target.port is not None else tr("no_port_target")
    cpe = str(finding.data.get("cpe", "") or "-")
    score = hit.get("base_score")
    score_text = f"{score:.1f}" if isinstance(score, (int, float)) else tr("cve.severity_unknown")

    if hit.get("id"):
        fields = [
            (tr("cve.dialog.id"), str(hit.get("id", "-"))),
            (tr("cve.dialog.severity"), str(hit.get("severity") or tr("cve.severity_unknown"))),
            (tr("cve.dialog.score"), score_text),
            (tr("cve.dialog.published"), str(hit.get("published", "-"))),
            (tr("cve.dialog.modified"), str(hit.get("last_modified", "-"))),
            (tr("cve.dialog.status"), str(hit.get("status", "-"))),
            (tr("cve.dialog.source"), str(hit.get("source", "-"))),
            (tr("cve.dialog.description"), str(hit.get("description", "-"))),
            (tr("cve.dialog.target"), str(finding.target)),
            (tr("cve.dialog.port"), f"{finding.target.port}: {service}"),
            (tr("cve.dialog.product"), product),
            (tr("cve.dialog.version"), version or tr("cve.severity_unknown")),
            (tr("cve.dialog.cpe"), cpe),
        ]
        if version:
            notice = tr(
                "cve.dialog.justification.text",
                target=finding.target.host,
                port=finding.target.port,
                service=service,
                product=product,
                version=version,
                cpe=cpe,
            )
        else:
            notice = tr(
                "cve.dialog.justification.text.noversion",
                target=finding.target.host,
                port=finding.target.port,
                service=service,
                product=product,
            )
        notice_title = tr("cve.dialog.justification")
    else:
        # CVE findings without NVD hit data (no product mapping, lookup
        # failed, etc.): still show every recorded fact plus an explanation.
        fields = [
            (tr("cve.dialog.target"), str(finding.target)),
            (tr("cve.dialog.port"), f"{finding.target.port}: {service}"),
            (tr("summary"), finding.summary),
        ]
        notice_title = tr("cve.dialog.no_data")
        notice = tr("cve.dialog.no_data_hint")
    return fields, notice_title, notice


class CveHeroBanner(HeroBanner):
    """Gradient hero banner for the CVE tab: shield, tagline, badges, mascot.

    Mirrors the main window's HeroBanner (gradient strips, silhouette
    stegosaurus on the right edge) but swaps the brand title and version
    chip for the tab's own tagline (tr("cve.hero.tagline")) and a row of
    clickable severity badges: clicking one asks the owner to narrow the
    findings tables to that severity (clicking the active badge clears the
    filter again). Colors are read from gui_theme at draw time; the owner
    calls redraw() from its theme observer and set_active() when the
    severity filter changes.
    """

    SEVERITIES: tuple[str, ...] = ("high", "medium", "low", "info")

    def __init__(self, master, on_severity: Callable[[str], None], **kwargs):
        super().__init__(master, **kwargs)
        self._on_severity = on_severity
        self._active_severity = ""
        self.bind("<Button-1>", self._on_press)
        # Hand cursor while over a badge (tag bindings apply to future items).
        self.tag_bind("badge", "<Enter>", lambda _e: self.configure(cursor="hand2"))
        self.tag_bind("badge", "<Leave>", lambda _e: self.configure(cursor="arrow"))

    def set_active(self, severity: str) -> None:
        """Ring the badge whose severity is the active table filter ("" = none)."""
        if severity == self._active_severity:
            return
        self._active_severity = severity
        self.redraw()

    def redraw(self) -> None:
        """Repaint gradient, shield, tagline, severity badges and mascot."""
        self.delete("all")
        w = self.winfo_width()
        h = self.winfo_height()
        if w <= 1 or h <= 1:
            return  # not mapped yet; <Configure> will fire then
        self._draw_gradient(w, h)
        self._draw_header(w, h)
        self._draw_badges(w, h)
        self._draw_mascot(w, h)

    def _draw_header(self, w: int, h: int) -> None:
        # Shield glyph + tagline on one line, with a soft shadow so the text
        # stays readable on the bright cyan end of the gradient.
        shadow = gui_theme.mix(gui_theme.ACCENT_DARK, "#000000", 0.4)
        y = int(h * 0.36)
        self.create_text(16, y, text=_SHIELD_GLYPH, anchor="w",
                         font=("TkDefaultFont", 18, "bold"))
        self.create_text(52, y + 1, text=tr("cve.hero.tagline"), anchor="w",
                         fill=shadow, font=("TkDefaultFont", 13, "bold"))
        self.create_text(51, y, text=tr("cve.hero.tagline"), anchor="w",
                         fill="#ffffff", font=("TkDefaultFont", 13, "bold"))

    def _draw_badges(self, w: int, h: int) -> None:
        # One solid pill per severity along the bottom edge; the active one
        # (the current severity filter) gets a white ring. Severity words stay
        # untranslated, exactly like the tables and the Scan-tab chips.
        x = 16
        y0, y1 = h - 26, h - 6
        for sev in self.SEVERITIES:
            color = gui_theme.SEVERITY_COLORS[sev]
            pill_w = max(64, len(sev) * 8 + 28)
            active = sev == self._active_severity
            self.create_rectangle(
                x, y0, x + pill_w, y1, fill=color,
                outline="#ffffff" if active else "", width=2 if active else 1,
                tags=("badge", sev),
            )
            self.create_text(
                x + pill_w // 2, (y0 + y1) // 2, text=sev, fill="#ffffff",
                font=("TkDefaultFont", 9, "bold"), tags=("badge", sev),
            )
            x += pill_w + 8

    def _draw_mascot(self, w: int, h: int) -> None:
        # Silhouette mascot (the current gui_mascot personality) guarding the
        # right edge; no version chip: the main window's banner carries that.
        if w < 420:
            return  # too narrow: keep the badges readable instead
        scale = 3
        dino_w, dino_h = gui_mascot.sprite_size()
        dino_x = w - dino_w * scale - 16
        gui_mascot.draw(self, dino_x, (h - dino_h * scale) // 2, scale,
                        frame=0, palette="silhouette")

    def _on_press(self, event: tk.Event) -> None:
        """Click on a badge: report that severity to the owner (first hit wins)."""
        for item in self.find_overlapping(event.x, event.y, event.x, event.y):
            for tag in self.gettags(item):
                if tag in self.SEVERITIES:
                    self._on_severity(tag)
                    return


class CveDetailPane(tk.Frame):
    """Inline record view for the selected CVE finding, bottom of the CVE tab.

    Shows the finding's full record — the same fields as the double-click
    popup, via cve_detail_fields() — in three label/value columns plus the
    applicability notice; while no CVE row is selected it shows a muted hint
    instead. Every color is read from gui_theme and every string from tr() at
    render time, so apply_palette() and retranslate() are just a re-render.
    """

    #: Label/value pairs are spread across this many grid columns.
    COLUMNS = 3

    def __init__(self, master, **kwargs):
        super().__init__(master, bg=gui_theme.BG, **kwargs)
        self._finding: Finding | None = None
        self._hint = tk.Label(self, bg=gui_theme.BG, fg=gui_theme.TEXT_MUTED,
                              font=gui_theme.FONT_SMALL, anchor="w")
        self._hint.pack(fill="x", padx=8, pady=(4, 0))
        self._columns_frame = tk.Frame(self, bg=gui_theme.BG)
        self._columns_frame.pack(fill="x", padx=8, pady=(2, 0))
        self._notice = tk.Label(self, bg=gui_theme.BG, fg=gui_theme.TEXT_MUTED,
                                font=gui_theme.FONT_SMALL, anchor="w",
                                justify="left", wraplength=720)
        self._render()

    def show(self, finding: Finding | None) -> None:
        """Display the record of the given CVE finding (None -> the hint)."""
        self._finding = finding if finding is not None and finding.module == "cve" else None
        self._render()

    def clear(self) -> None:
        """Reset to the hint (the Clear button path)."""
        self.show(None)

    def retranslate(self) -> None:
        """Re-render after a language switch (labels come from tr())."""
        self._render()

    def apply_palette(self) -> None:
        """Re-render after a palette flip (colors come from gui_theme)."""
        self._render()

    def _render(self) -> None:
        # Everything below is rebuilt from the active palette on every render:
        # the column sub-frames and value labels are cheap, and it keeps the
        # theme/language refresh paths down to a single call.
        for child in self._columns_frame.winfo_children():
            child.destroy()
        if self._finding is None:
            self._hint.configure(text=tr("cve.pane.select_hint"))
            self._hint.pack(fill="x", padx=8, pady=(4, 0), before=self._columns_frame)
            self._notice.pack_forget()
            return
        self._hint.pack_forget()
        fields, _notice_title, notice = cve_detail_fields(self._finding)
        self._notice.configure(text=notice)
        self._notice.pack(fill="x", padx=8, pady=(2, 4))
        chunk_size = -(-len(fields) // self.COLUMNS)  # ceil division
        for col in range(self.COLUMNS):
            chunk = fields[col * chunk_size:(col + 1) * chunk_size]
            sub = tk.Frame(self._columns_frame, bg=gui_theme.BG)
            sub.grid(row=0, column=col, sticky="nw", padx=(0, 18))
            self._columns_frame.columnconfigure(col, weight=1)
            for row, (label, value) in enumerate(chunk):
                ttk.Label(sub, text=label + ":", style="Muted.TLabel").grid(
                    row=row, column=0, sticky="nw", padx=(0, 6), pady=1)
                tk.Label(sub, text=value, bg=gui_theme.BG, fg=gui_theme.TEXT,
                         font=gui_theme.FONT_SMALL, anchor="w", justify="left",
                         wraplength=260).grid(row=row, column=1, sticky="w", pady=1)

"""Analysis-pipeline visualization knowledge: stages, icons, token text.
Last updated: 2026-12-30 22:28

What it is for:
    The Tk-free source of truth for the pipeline animation: the ordered
    stage list (id + label key), the per-stage i18n token keys and icon
    glyphs, and the raw per-stage token parameters computed from the current
    findings/targets — the same text the tkinter GUI's PipelineAnimator logs
    and the web client renders.

Flow:
    stage_token_params() exposes the raw, untranslated params (lists stay
    lists for API clients); render_stage_token() joins them the way the GUI
    has always logged them (", " or tr("none")) and translates the token
    key. gui_analysis.py re-exports the tables and delegates to both.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

from stegolinopy.core.models import Finding, Target
from stegolinopy.i18n import tr

STAGES = [
    ("targets", "pipeline.stage.targets"),
    ("engine", "pipeline.stage.engine"),
    ("modules", "pipeline.stage.modules"),
    ("capture", "pipeline.stage.capture"),
    ("parser", "pipeline.stage.parser"),
    ("findings", "pipeline.stage.findings"),
    ("gui", "pipeline.stage.gui"),
]

STAGE_TOKEN_KEYS = {
    "targets": "pipeline.tokens.targets",
    "engine": "pipeline.tokens.engine",
    "modules": "pipeline.tokens.modules",
    "capture": "pipeline.tokens.capture",
    "parser": "pipeline.tokens.parser",
    "findings": "pipeline.tokens.findings",
    "gui": "pipeline.tokens.gui",
}

# Icon glyph per stage (drawn inside the stage card). Emoji render on macOS /
# Tk; if the platform font lacks them the card label still reads fine.
STAGE_ICONS = {
    "targets": "\U0001f3af",    # 🎯
    "engine": "\u2699",
    "modules": "\U0001f9e9",
    "capture": "\U0001f4e1",
    "parser": "\U0001f9ec",
    "findings": "\U0001f50d",
    "gui": "\U0001f5a5",
}


def stage_token_params(
    stage: str, findings: list[Finding], targets: list[Target]
) -> dict[str, object] | None:
    """Raw, untranslated per-stage token params (None for an unknown stage)."""
    if stage not in STAGE_TOKEN_KEYS:
        return None
    if stage == "targets":
        return {"count": len(targets), "hosts": [str(t) for t in targets[:4]]}
    if stage == "engine":
        return {"count": len(findings)}
    if stage == "modules":
        return {"mods": sorted({f.module for f in findings})}
    if stage == "capture":
        return {
            "bytes": sum(len(f.capture or b"") for f in findings),
            "frames": sum(len(f.frames) for f in findings),
        }
    if stage == "parser":
        return {"kinds": sorted({f.module for f in findings})}
    if stage == "findings":
        return {"count": len(findings), "sev": sorted({f.severity for f in findings})}
    # The only stage left after the guard is "gui", which carries no params.
    return {}


def render_stage_token(stage: str, findings: list[Finding], targets: list[Target]) -> str:
    """Human-readable per-stage token description for the log.

    List params join with ", " (or tr("none") when empty) exactly as the
    GUI has always logged them; an unknown stage renders as "".
    """
    params = stage_token_params(stage, findings, targets)
    if params is None:
        return ""
    rendered = {
        name: (", ".join(value) or tr("none")) if isinstance(value, list) else value
        for name, value in params.items()
    }
    return tr(STAGE_TOKEN_KEYS[stage], **rendered)

"""Meta routes: health, module catalog, timing templates, i18n, mascot data.
Last updated: 2026-12-30 14:33

What it is for:
    Read-only endpoints the SPA needs before it can do anything: liveness +
    version, the module catalog with the timing limits the scan form
    enforces, timing-template CRUD, the translation tables for client-side
    i18n, and the mascot's sprite data — served rather than copied into the
    frontend, so the two can never drift apart.

Flow:
    Every route is a pure function of existing engine state — no scan
    lifecycle involved (that lives in jobs.py / routes_scans.py). Profile
    routes instantiate ProfileStore per request, so the store always
    reflects the JSON file on disk (the tkinter GUI may have edited it
    meanwhile) and the STEGOLINOPYPY_PROFILES override keeps taking
    effect. Errors leave through HTTPException with the envelope detail
    from schemas.error_detail().
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException, Response

from stegolinopy import __version__
from stegolinopy.core.models import CONCURRENCY_MAX, CONCURRENCY_MIN, DEFAULT_CONCURRENCY, TIMEOUT_MAX, TIMEOUT_MIN
from stegolinopy.i18n import available_languages, language_name, translations_for
from stegolinopy.mascot import DEFAULT_PERSONALITY, PALETTES, PERSONALITIES, Personality
from stegolinopy.modules import default_registry
from stegolinopy.profiles import BUILTIN_PROFILES, ProfileStore, TimingProfile
from stegolinopy.web.schemas import ProfileIn, error_detail

router = APIRouter(prefix="/api", tags=["meta"])

#: The catalog is immutable once built; the modules are stateless singletons.
_REGISTRY = default_registry()


@router.get("/health")
def health() -> dict[str, str]:
    """Liveness probe: the app is up and reports its version."""
    return {"status": "ok", "version": __version__}


@router.get("/modules")
def modules() -> dict[str, Any]:
    """The scan-module catalog plus the timing limits the scan form enforces."""
    return {
        "modules": [
            {"name": m.name, "timeout_floor": m.timeout_floor} for m in _REGISTRY.all()
        ],
        "limits": {
            "timeout_min": TIMEOUT_MIN,
            "timeout_max": TIMEOUT_MAX,
            "concurrency_min": CONCURRENCY_MIN,
            "concurrency_max": CONCURRENCY_MAX,
            "concurrency_default": DEFAULT_CONCURRENCY,
        },
    }


@router.get("/profiles")
def list_profiles() -> dict[str, Any]:
    """All timing templates, sorted by name; a user template may shadow a built-in."""
    store = ProfileStore()
    users = store.user_names()
    builtin_names = {p.name for p in BUILTIN_PROFILES}
    return {
        "profiles": [
            {
                "name": p.name,
                "timeout": p.timeout,
                "concurrency": p.concurrency,
                # A shadow is user-owned: deletable, unlike the built-in it shadows.
                "builtin": p.name in builtin_names and p.name not in users,
            }
            for p in store.list_profiles()
        ]
    }


@router.post("/profiles")
def save_profile(body: ProfileIn) -> dict[str, Any]:
    """Validate and persist one user template (an upsert: shadows built-ins).

    Bounds are checked here — the same ones the scan form enforces — so a
    violation leaves as a keyed 400 the SPA can translate.
    """
    name = body.name.strip()
    if not name:
        raise HTTPException(status_code=400, detail=error_detail("profile_name_empty"))
    if not TIMEOUT_MIN <= body.timeout <= TIMEOUT_MAX:
        raise HTTPException(
            status_code=400,
            detail=error_detail("invalid_timeout", {"lo": TIMEOUT_MIN, "hi": TIMEOUT_MAX}),
        )
    if not CONCURRENCY_MIN <= body.concurrency <= CONCURRENCY_MAX:
        raise HTTPException(
            status_code=400,
            detail=error_detail(
                "invalid_concurrency", {"lo": CONCURRENCY_MIN, "hi": CONCURRENCY_MAX}
            ),
        )
    store = ProfileStore()
    try:
        store.save(TimingProfile(name, body.timeout, body.concurrency))
    except OSError as exc:  # unwritable config directory/disk — same as the GUI
        raise HTTPException(
            status_code=500, detail=error_detail("error_prefix", {"message": str(exc)})
        ) from exc
    return {
        "profile": {
            "name": name,
            "timeout": body.timeout,
            "concurrency": body.concurrency,
            "builtin": False,
        }
    }


@router.delete("/profiles/{name}", status_code=204)
def delete_profile(name: str) -> Response:
    """Delete a user template; built-ins answer 409, unknown names 404.

    delete() runs first so a template shadowing a built-in name is removed
    (the built-in reappears), mirroring the GUI's delete-then-check flow.
    """
    store = ProfileStore()
    if store.delete(name):
        return Response(status_code=204)
    if store.is_builtin(name):
        raise HTTPException(status_code=409, detail=error_detail("profile_builtin_protected"))
    raise HTTPException(status_code=404, detail=error_detail("not_found"))


@router.get("/i18n")
def languages() -> dict[str, Any]:
    """The languages this build ships translation tables for, in display order."""
    return {
        "languages": [
            {"code": code, "name": language_name(code)} for code in available_languages()
        ]
    }


@router.get("/i18n/{lang}")
def language_table(lang: str) -> dict[str, Any]:
    """One full translation table as JSON — the SPA translates client-side."""
    table = translations_for(lang)
    if table is None:
        raise HTTPException(status_code=404, detail=error_detail("not_found"))
    return {"code": lang, "name": language_name(lang), "translations": table}


def _sprite_size(personality: Personality) -> dict[str, int]:
    """One frame's (width, height) in sprite pixels — sprite_size()'s per-personality view."""
    rows = personality.frames[0]
    return {"width": max(len(row) for row in rows), "height": len(rows)}


@router.get("/mascot")
def mascot() -> dict[str, Any]:
    """The mascot personalities as sprite data, for the header buddy to animate.

    The frames are character grids, not images: the client maps each character
    through a palette to a rectangle, exactly as gui_mascot.draw() does, so a
    personality costs a few hundred bytes instead of a committed asset that
    could drift from the tkinter GUI's.
    """
    return {
        "default": DEFAULT_PERSONALITY,
        "personalities": [
            {
                "name": personality.name,
                "tempo_ms": personality.tempo_ms,
                "notes": list(personality.notes),
                "react": personality.react,
                "intro_key": personality.intro_key,
                "label_key": personality.label_key,
                "frames": personality.frames,
                "size": _sprite_size(personality),
            }
            for personality in PERSONALITIES.values()
        ],
        "palettes": PALETTES,
    }

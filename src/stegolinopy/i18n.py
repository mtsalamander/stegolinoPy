"""Runtime internationalization (i18n) for stegolinopy: English + German + French.
Last updated: 2026-12-29 19:56

What it is for:
    A small, dependency-free translation layer so every user-facing string
    (GUI labels, CLI help, finding summaries, OSI layer names) can be shown
    in the language the user picks at runtime.

Flow:
    Translations live in per-language tables keyed by stable message keys.
    tr("key") returns the translation for the active language, falling back
    to English, then to the key itself. Templates may use {name} placeholders
    filled via tr("key", name=value). set_language() switches the active
    language and notifies registered observers so open GUI windows re-render.
    The CLI picks the language from --lang (or STEGOLINOPYPY_LANG), defaulting to
    the system locale when available. translations_for() hands out a copy of one
    language's full table — the web app serves those as JSON for client-side
    translation.

Extending:
    Add a new language by calling register_language("xx", {...}) from a
    translations module and appending the code to SUPPORTED_LANGUAGES.
"""

from __future__ import annotations

import contextlib
import os
from collections.abc import Callable

#: Language codes this build ships. Order matters for the GUI dropdown.
SUPPORTED_LANGUAGES: list[str] = ["en", "de", "fr"]

#: Human-readable names shown in the language selector.
LANGUAGE_NAMES: dict[str, str] = {
    "en": "English",
    "de": "Deutsch",
    "fr": "Français",
}

_current: str = "en"

# Translation tables. English is the fallback source of truth: any key missing
# from a language falls back to English, then to the key itself.
_TRANSLATIONS: dict[str, dict[str, str]] = {"en": {}, "de": {}, "fr": {}}

# Observers notified whenever the active language changes (GUI re-renders).
_observers: list[Callable[[], None]] = []


def register_language(lang: str, table: dict[str, str]) -> None:
    """Merge a translation table into the store for one language."""
    if lang not in SUPPORTED_LANGUAGES:
        SUPPORTED_LANGUAGES.append(lang)
    _TRANSLATIONS.setdefault(lang, {}).update(table)


def set_language(lang: str) -> None:
    """Switch the active language and notify observers.

    Unknown codes fall back to English.
    """
    global _current
    if lang not in SUPPORTED_LANGUAGES:
        lang = "en"
    if lang == _current:
        return
    _current = lang
    for observer in _observers:
        observer()


def add_language_observer(callback: Callable[[], None]) -> None:
    """Register a zero-arg callback run whenever the language changes."""
    _observers.append(callback)


def remove_language_observer(callback: Callable[[], None]) -> None:
    """Unregister a callback added by add_language_observer()."""
    with contextlib.suppress(ValueError):
        _observers.remove(callback)


def get_language() -> str:
    """The currently active language code."""
    return _current


def available_languages() -> list[str]:
    """Supported language codes, in display order."""
    return list(SUPPORTED_LANGUAGES)


def language_name(lang: str) -> str:
    """Human-readable name for a language code (falls back to the code)."""
    return LANGUAGE_NAMES.get(lang, lang)


def translations_for(lang: str) -> dict[str, str] | None:
    """A copy of one language's full translation table, or None if unknown.

    The copy keeps the internal store private; the web app serves the
    tables as JSON so the SPA can translate client-side.
    """
    table = _TRANSLATIONS.get(lang)
    return dict(table) if table is not None else None


def tr(key: str, **kwargs) -> str:
    """Translate `key` into the active language.

    Returns the English template when the key is missing from the active
    language, and the key itself when it is missing everywhere. When kwargs
    are given, the template is formatted with them (str.format).
    """
    table = _TRANSLATIONS.get(_current, {})
    template = table.get(key) or _TRANSLATIONS["en"].get(key) or key
    if kwargs:
        try:
            return template.format(**kwargs)
        except (KeyError, IndexError, ValueError):
            return template
    return template


def detect_language() -> str:
    """Best-effort active language: STEGOLINOPYPY_LANG env, else system locale.

    Returns a supported language code, defaulting to English.
    """
    env = os.environ.get("STEGOLINOPYPY_LANG", "").strip().lower()
    if env:
        base = env.replace("-", "_").split("_")[0]
        if base in SUPPORTED_LANGUAGES:
            return base
    try:
        import locale

        loc = locale.getlocale()[0]
    except Exception:
        loc = None
    if loc:
        base = loc.split("_")[0].split("-")[0].lower()
        if base in SUPPORTED_LANGUAGES:
            return base
    return "en"

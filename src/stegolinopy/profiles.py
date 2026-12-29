"""Named scan timing templates (timeout + concurrency presets).
Last updated: 2026-12-29 19:56

What it is for:
    Timing templates bundle a per-probe timeout and a concurrency limit
    under one name, so recurring scan shapes (a quick top-ports sweep, a
    thorough slow-network walk) are one click away in the GUI instead of
    re-typing two spinboxes. Built-in templates ship with the package;
    user templates persist in a small JSON file. Stdlib only (json/os/
    pathlib) — no third-party dependency.

Flow:
    ProfileStore(path=None) resolves the JSON file from the
    STEGOLINOPYPY_PROFILES env override or ~/.stegolinopy/profiles.json
    and loads any user templates eagerly (a corrupt or unreadable file
    degrades to "no user templates", never crashes the GUI). list_profiles()
    merges built-ins with user templates (a user template shadows a
    built-in of the same name); save() validates and persists; delete()
    removes user templates only — built-ins are read-only; user_names()
    reports the owned names, so a shadow is distinguishable from the
    built-in it shadows.

Scope:
    Validation lives here (ValueError on bad input); the GUI translates
    the failure. Template names are opaque data, not UI text: they are
    never run through tr().
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import json
import logging
import os
import threading
from dataclasses import dataclass
from pathlib import Path

_LOG = logging.getLogger(__name__)

#: Environment variable that redirects the template file (tests, portables).
ENV_PROFILES = "STEGOLINOPYPY_PROFILES"

#: File name inside the default config directory.
FILENAME = "profiles.json"


@dataclass(frozen=True, slots=True)
class TimingProfile:
    """One named scan timing template."""

    name: str
    timeout: float
    concurrency: int


#: Templates that ship with the package; user templates may shadow these.
BUILTIN_PROFILES: tuple[TimingProfile, ...] = (
    TimingProfile("fast", 0.5, 256),
    TimingProfile("balanced", 2.0, 64),
    TimingProfile("patient", 5.0, 16),
)


def default_profiles_path() -> Path:
    """Where the template file lives: env override, else ~/.stegolinopy."""
    env = os.environ.get(ENV_PROFILES, "").strip()
    if env:
        return Path(env).expanduser()
    return Path.home() / ".stegolinopy" / FILENAME


class ProfileStore:
    """Read/write access to the user's timing templates (JSON file)."""

    def __init__(self, path: str | Path | None = None) -> None:
        self._path = Path(path) if path is not None else default_profiles_path()
        self._lock = threading.Lock()
        self._user: dict[str, TimingProfile] = {}
        self._load()

    @property
    def path(self) -> Path:
        """The JSON file backing the user templates."""
        return self._path

    def list_profiles(self) -> list[TimingProfile]:
        """Built-ins plus user templates, sorted by name (user shadows)."""
        with self._lock:
            merged = {p.name: p for p in BUILTIN_PROFILES}
            merged.update(self._user)
            return [merged[name] for name in sorted(merged)]

    def get(self, name: str) -> TimingProfile | None:
        """The template with this name, or None when unknown."""
        with self._lock:
            return self._user.get(name) or next(
                (p for p in BUILTIN_PROFILES if p.name == name), None
            )

    def is_builtin(self, name: str) -> bool:
        """Whether the name is one of the read-only built-in templates."""
        return any(p.name == name for p in BUILTIN_PROFILES)

    def user_names(self) -> set[str]:
        """The template names the user has saved (a name may shadow a built-in)."""
        with self._lock:
            return set(self._user)

    def save(self, profile: TimingProfile) -> None:
        """Validate and persist one user template (shadows built-ins)."""
        name = profile.name.strip()
        if not name:
            raise ValueError("template name must not be empty")
        if profile.timeout <= 0:
            raise ValueError("timeout must be positive")
        if profile.concurrency < 1:
            raise ValueError("concurrency must be at least 1")
        with self._lock:
            self._user[name] = TimingProfile(name, float(profile.timeout), int(profile.concurrency))
            self._write()

    def delete(self, name: str) -> bool:
        """Remove a user template; returns False for built-ins/unknown names."""
        with self._lock:
            if name not in self._user:
                return False
            del self._user[name]
            self._write()
            return True

    def _load(self) -> None:
        """Read the JSON file if present; any problem means "no user templates"."""
        try:
            raw = json.loads(self._path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return
        except (OSError, ValueError) as exc:
            _LOG.warning("ignoring unreadable timing templates %s: %s", self._path, exc)
            return
        if not isinstance(raw, dict):
            _LOG.warning("ignoring malformed timing templates %s", self._path)
            return
        for name, value in raw.items():
            try:
                profile = TimingProfile(str(name), float(value[0]), int(value[1]))
            except (TypeError, ValueError, IndexError, KeyError):
                _LOG.warning("skipping malformed timing template %r", name)
                continue
            self._user[profile.name] = profile

    def _write(self) -> None:
        """Atomically write the user templates (tmp file + replace)."""
        self._path.parent.mkdir(parents=True, exist_ok=True)
        payload = {name: [p.timeout, p.concurrency] for name, p in sorted(self._user.items())}
        tmp = self._path.with_suffix(self._path.suffix + ".tmp")
        tmp.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        tmp.replace(self._path)

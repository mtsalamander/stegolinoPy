"""Tests for the timing-template store (profiles.py).
Last updated: 2026-12-29 19:56

What it is for:
    Regression coverage for the named timeout+concurrency presets: built-in
    templates, the save/delete JSON round trip, user shadowing of built-ins,
    user_names ownership, the STEGOLINOPYPY_PROFILES override, corrupt-file
    degradation, and the ValueError validation contract.

Flow:
    Pure-python tests on tmp_path files; the autouse conftest fixture already
    isolates STEGOLINOPYPY_PROFILES per test, so nothing touches ~/.stegolinopy.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import json

import pytest

from stegolinopy.profiles import BUILTIN_PROFILES, ProfileStore, TimingProfile, default_profiles_path


def test_builtin_profiles_are_sane() -> None:
    names = [p.name for p in BUILTIN_PROFILES]
    assert names == ["fast", "balanced", "patient"]
    for profile in BUILTIN_PROFILES:
        assert profile.timeout > 0
        assert profile.concurrency >= 1


def test_default_path_prefers_env_override(monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("STEGOLINOPYPY_PROFILES", str(tmp_path / "custom.json"))
    assert default_profiles_path() == tmp_path / "custom.json"
    monkeypatch.delenv("STEGOLINOPYPY_PROFILES")
    assert default_profiles_path().name == "profiles.json"
    assert default_profiles_path().parent.name == ".stegolinopy"


def test_save_and_reload_round_trip(tmp_path) -> None:
    path = tmp_path / "profiles.json"
    store = ProfileStore(path)
    assert [p.name for p in store.list_profiles()] == ["balanced", "fast", "patient"]

    store.save(TimingProfile("mine", 1.5, 32))
    assert path.exists(), "saving a user template must write the JSON file"
    payload = json.loads(path.read_text(encoding="utf-8"))
    assert payload == {"mine": [1.5, 32]}

    reloaded = ProfileStore(path)
    assert [p.name for p in reloaded.list_profiles()] == ["balanced", "fast", "mine", "patient"]
    assert reloaded.get("mine") == TimingProfile("mine", 1.5, 32)


def test_user_template_shadows_builtin_of_same_name(tmp_path) -> None:
    store = ProfileStore(tmp_path / "profiles.json")
    store.save(TimingProfile("fast", 9.0, 4))
    assert store.get("fast") == TimingProfile("fast", 9.0, 4)
    fast_entries = [p for p in store.list_profiles() if p.name == "fast"]
    assert len(fast_entries) == 1, "a user template must not duplicate its built-in"


def test_delete_only_removes_user_templates(tmp_path) -> None:
    store = ProfileStore(tmp_path / "profiles.json")
    store.save(TimingProfile("temp", 1.0, 8))
    assert store.delete("temp") is True
    assert store.get("temp") is None
    assert store.delete("temp") is False, "deleting twice reports no removal"
    assert store.delete("fast") is False, "built-ins are read-only"
    assert store.get("fast") == next(p for p in BUILTIN_PROFILES if p.name == "fast")


def test_delete_unshadowing_restores_the_builtin(tmp_path) -> None:
    store = ProfileStore(tmp_path / "profiles.json")
    store.save(TimingProfile("fast", 9.0, 4))
    store.delete("fast")
    assert store.get("fast") == next(p for p in BUILTIN_PROFILES if p.name == "fast")


def test_user_names_reports_ownership(tmp_path) -> None:
    store = ProfileStore(tmp_path / "profiles.json")
    assert store.user_names() == set()
    store.save(TimingProfile("mine", 1.0, 8))
    store.save(TimingProfile("fast", 9.0, 4))  # shadows the built-in of the same name
    assert store.user_names() == {"mine", "fast"}
    assert store.delete("fast") is True, "a shadow deletes like any user template"
    assert store.user_names() == {"mine"}


def test_save_validates_input(tmp_path) -> None:
    store = ProfileStore(tmp_path / "profiles.json")
    with pytest.raises(ValueError):
        store.save(TimingProfile("  ", 1.0, 8))
    with pytest.raises(ValueError):
        store.save(TimingProfile("x", 0, 8))
    with pytest.raises(ValueError):
        store.save(TimingProfile("x", 1.0, 0))
    assert store.list_profiles() and all(p.name in ("fast", "balanced", "patient")
                                          for p in store.list_profiles())


def test_corrupt_file_degrades_to_builtins(tmp_path) -> None:
    path = tmp_path / "profiles.json"
    path.write_text("{not json", encoding="utf-8")
    store = ProfileStore(path)
    assert [p.name for p in store.list_profiles()] == ["balanced", "fast", "patient"]

    path.write_text("[1, 2, 3]", encoding="utf-8")  # valid JSON, wrong shape
    store = ProfileStore(path)
    assert [p.name for p in store.list_profiles()] == ["balanced", "fast", "patient"]

    path.write_text(json.dumps({"good": [1.0, 2], "bad": "nope", "worse": [1]}), encoding="utf-8")
    store = ProfileStore(path)
    assert store.get("good") == TimingProfile("good", 1.0, 2)
    assert store.get("bad") is None
    assert store.get("worse") is None


def test_missing_file_is_not_an_error(tmp_path) -> None:
    store = ProfileStore(tmp_path / "does" / "not" / "exist.json")
    assert [p.name for p in store.list_profiles()] == ["balanced", "fast", "patient"]
    assert store.get("unknown") is None
    assert store.is_builtin("fast") is True
    assert store.is_builtin("unknown") is False


def test_path_property_reports_the_resolved_file(tmp_path) -> None:
    store = ProfileStore(tmp_path / "here.json")
    assert store.path == tmp_path / "here.json"

"""Tests for the i18n runtime (i18n.py) and the translation tables.
Last updated: 2026-12-27 18:12

What it is for:
    Verifies the translation layer behaves: EN/DE/FR tables are key-symmetric,
    tr() resolves keys with placeholder interpolation, unknown codes fall
    back to English, set_language() notifies observers, and every table
    value is a non-empty string.

Flow:
    Pure-python tests. The fixture resets the language to English between
    tests so table parity is not order-dependent.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from string import Formatter

import pytest

from stegolinopy.i18n import (
    SUPPORTED_LANGUAGES,
    add_language_observer,
    get_language,
    remove_language_observer,
    set_language,
    tr,
)
from stegolinopy.translations_de import TABLE as DE_TABLE
from stegolinopy.translations_en import TABLE as EN_TABLE
from stegolinopy.translations_fr import TABLE as FR_TABLE


@pytest.fixture(autouse=True)
def _reset_language():
    set_language("en")
    yield
    set_language("en")


def test_supported_languages_include_en_de_and_fr() -> None:
    assert set(SUPPORTED_LANGUAGES) >= {"en", "de", "fr"}


def test_all_language_tables_are_key_symmetric() -> None:
    assert set(EN_TABLE) == set(DE_TABLE), (
        f"EN-only keys: {sorted(set(EN_TABLE) - set(DE_TABLE))}; "
        f"DE-only keys: {sorted(set(DE_TABLE) - set(EN_TABLE))}"
    )
    assert set(EN_TABLE) == set(FR_TABLE), (
        f"EN-only keys: {sorted(set(EN_TABLE) - set(FR_TABLE))}; "
        f"FR-only keys: {sorted(set(FR_TABLE) - set(EN_TABLE))}"
    )


def test_all_language_tables_placeholder_symmetry() -> None:
    # Every translation must use exactly the same {name} placeholders as EN
    # (including format specs and conversions like {elapsed:.1f} / {spec!r}).
    def fields(template: str) -> set[tuple[str | None, str | None, str | None]]:
        # Only named placeholders count; literal-only segments (name=None) are
        # not format fields and must not influence the comparison.
        return {
            (name, spec, conv)
            for _, name, spec, conv in Formatter().parse(template)
            if name is not None
        }

    for name, table in (("de", DE_TABLE), ("fr", FR_TABLE)):
        for key, en_value in EN_TABLE.items():
            assert fields(table[key]) == fields(en_value), (
                f"placeholder mismatch for {name}:{key!r}: "
                f"EN {sorted(fields(en_value))} vs {name} {sorted(fields(table[key]))}"
            )


def test_table_values_are_non_empty_strings() -> None:
    for name, table in (("en", EN_TABLE), ("de", DE_TABLE), ("fr", FR_TABLE)):
        for key, value in table.items():
            assert isinstance(value, str) and value, f"translation {name}:{key!r} is empty"


def test_tr_returns_english_by_default() -> None:
    assert tr("start_scan") == EN_TABLE["start_scan"]


def test_tr_placeholder_interpolation() -> None:
    result = tr("step_n_of_total", index=3, total=12, lane="client", label="TCP SYN")
    assert "3" in result and "12" in result
    assert "client" in result and "TCP SYN" in result


def test_tr_missing_key_falls_back_to_key() -> None:
    assert tr("definitely.not.a.key") == "definitely.not.a.key"


def test_set_language_switches_and_falls_back_for_unknown() -> None:
    set_language("de")
    assert get_language() == "de"
    assert tr("start_scan") == DE_TABLE["start_scan"]
    set_language("fr")
    assert get_language() == "fr"
    assert tr("start_scan") == FR_TABLE["start_scan"]
    set_language("xx")  # unsupported -> English
    assert get_language() == "en"


def test_observers_fire_on_language_change() -> None:
    calls: list[str] = []
    observer = lambda: calls.append(get_language())  # noqa: E731
    add_language_observer(observer)
    try:
        set_language("de")
        assert calls == ["de"]
        set_language("en")
        assert calls == ["de", "en"]
        set_language("en")  # same as current -> no notification
        assert calls == ["de", "en"]
    finally:
        remove_language_observer(observer)
    set_language("de")
    assert calls == ["de", "en"]  # no further notifications after removal


def test_trailing_keys_used_in_gui_are_present() -> None:
    # A smoke sample of keys exercised by the GUI re-render paths.
    keys = [
        "window_title", "start_scan", "app_title", "finding", "tagline",
        "finding_combo_none", "no_findings_yet", "no_finding",
        "stats.module", "stats.bytes", "stats.frame_records",
        "flow.lane_no_step", "osi_layer_line", "more_targets",
    ]
    for key in keys:
        assert key in EN_TABLE, f"EN missing {key!r}"
        assert key in DE_TABLE, f"DE missing {key!r}"
        assert key in FR_TABLE, f"FR missing {key!r}"


def test_package_import_registers_languages() -> None:
    # importing stegolinopy must make all tables live (already true here)
    from stegolinopy.i18n import available_languages

    langs = available_languages()
    assert "en" in langs and "de" in langs and "fr" in langs

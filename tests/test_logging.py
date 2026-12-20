"""Tests for the console logging setup (logging_setup.py).
Last updated: 2026-12-20 09:45

What it is for:
    Verifies setup_logging() configures a console handler on the root
    logger, is idempotent (no duplicate handlers), honours
    STEGOLINOPYPY_LOG_LEVEL, and that stegolinopy loggers propagate to it.

Flow:
    Pure-python tests; the root logger is restored after each test so the
    rest of the suite is unaffected.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

import logging

import pytest

from stegolinopy.logging_setup import setup_logging


@pytest.fixture
def _restore_logging():
    root = logging.getLogger()
    saved_level = root.level
    saved_handlers = list(root.handlers)
    yield
    root.handlers = saved_handlers
    root.setLevel(saved_level)


def test_setup_logging_adds_console_handler(_restore_logging) -> None:
    setup_logging(logging.INFO)
    root = logging.getLogger()
    assert any(getattr(h, "_stegolinopy", False) for h in root.handlers)
    assert root.level == logging.INFO


def test_setup_logging_is_idempotent(_restore_logging) -> None:
    setup_logging(logging.INFO)
    setup_logging(logging.DEBUG)
    root = logging.getLogger()
    stegolinopy_handlers = [h for h in root.handlers if getattr(h, "_stegolinopy", False)]
    assert len(stegolinopy_handlers) == 1


def test_setup_logging_env_override(monkeypatch, _restore_logging) -> None:
    monkeypatch.setenv("STEGOLINOPYPY_LOG_LEVEL", "debug")
    setup_logging(logging.INFO)
    assert logging.getLogger().level == logging.DEBUG


def test_stegolinopy_logger_emits_to_console(caplog, _restore_logging) -> None:
    setup_logging(logging.INFO)
    logger = logging.getLogger("stegolinopy.test_module")
    with caplog.at_level(logging.INFO):
        logger.info("hello %s", "world")
    assert "hello world" in caplog.text

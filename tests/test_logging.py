"""Tests for the console logging setup (logging_setup.py).

What it is for:
    Verifies setup_logging() configures a console handler on the root
    logger, is idempotent (no duplicate handlers), honours
    NETPROBE_LOG_LEVEL, and that netprobe loggers propagate to it.

Flow:
    Pure-python tests; the root logger is restored after each test so the
    rest of the suite is unaffected.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : netprobe
# Repository     : https://github.com/mtsalamander/stegolinoPy
# ------------------------------------------------------------------------------

import logging

import pytest

from netprobe.logging_setup import setup_logging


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
    assert any(getattr(h, "_netprobe", False) for h in root.handlers)
    assert root.level == logging.INFO


def test_setup_logging_is_idempotent(_restore_logging) -> None:
    setup_logging(logging.INFO)
    setup_logging(logging.DEBUG)
    root = logging.getLogger()
    netprobe_handlers = [h for h in root.handlers if getattr(h, "_netprobe", False)]
    assert len(netprobe_handlers) == 1


def test_setup_logging_env_override(monkeypatch, _restore_logging) -> None:
    monkeypatch.setenv("NETPROBE_LOG_LEVEL", "debug")
    setup_logging(logging.INFO)
    assert logging.getLogger().level == logging.DEBUG


def test_netprobe_logger_emits_to_console(caplog, _restore_logging) -> None:
    setup_logging(logging.INFO)
    logger = logging.getLogger("netprobe.test_module")
    with caplog.at_level(logging.INFO):
        logger.info("hello %s", "world")
    assert "hello world" in caplog.text

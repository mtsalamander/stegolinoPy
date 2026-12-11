"""Byte-level protocol analysis: capture, parser, GUI views.

What it is for:
    The analysis layer: captures genuine wire bytes from live connections
    (capture.py), parses them into an inspectable protocol tree (parser.py),
    and displays them in the GUI (views.py).

Flow:
    A scan module (e.g. tlsprobe) routes its connection through
    capture.WireCapture; the recorded bytes ride along on the Finding;
    the GUI renders them via HexdumpView and LayerTreeView.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Last updated   : 2026-12-09
# Project        : netprobe
# Repository     : https://github.com/mtsalamander/stegolinoPy
# ------------------------------------------------------------------------------

from .parser import Field, Layer, hexdump, parse_bytes, parse_frames
from .views import HexdumpView, LayerTreeView, analyze

__all__ = ["Field", "Layer", "hexdump", "parse_bytes", "parse_frames", "HexdumpView", "LayerTreeView", "analyze"]
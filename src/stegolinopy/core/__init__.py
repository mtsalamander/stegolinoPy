"""Core contracts: models, module protocol.
Last updated: 2026-12-20 09:45

What it is for:
    The stable foundation every other layer builds on: the dataclasses that
    flow through the system (Target, Finding, ScanReport, ScanContext) and
    the ScanModule/ModuleRegistry contract that scan types implement.

Flow:
    Nothing imports from here directly in a cycle — models.py defines the
    data types, module.py defines the ABC registry contract, and engine/
    modules/analysis consume them.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from .models import Finding, ScanContext, ScanReport, Target
from .module import ScanModule

__all__ = ["Finding", "ScanContext", "ScanModule", "ScanReport", "Target"]

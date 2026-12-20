"""The module contract: ScanModule ABC and ModuleRegistry.
Last updated: 2026-12-20 09:45

What it is for:
    Defines how a scan type plugs into the system: ScanModule is the ABC a
    scan implements, ModuleRegistry is the explicit name->module map.

Flow:
    To add a scan type: subclass ScanModule, set a unique `name`, implement
    `async run(target, ctx) -> list[Finding]`, then register the instance
    in modules/__init__.default_registry(). The runner and GUI pick it up
    automatically.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import abc

from .models import Finding, ScanContext, Target


class ScanModule(abc.ABC):
    """Base class for all scan modules.

    To add a new requirement:
      1. Subclass ScanModule in src/stegolinopy/modules/
      2. Set `name` (unique) and implement `run`
      3. Register it in modules/__init__.py
    """

    name: str = ""

    # Modules that must outlive the per-target scan timeout (e.g. the CVE
    # module, whose NVD client throttles between requests) declare a floor
    # here; the runner uses max(module_timeout_floor, ctx.timeout) as the
    # per-module wait_for budget. 0 means "use ctx.timeout".
    timeout_floor: float = 0.0

    @abc.abstractmethod
    async def run(self, target: Target, ctx: ScanContext) -> list[Finding]:
        """Probe one target and return zero or more findings."""


class ModuleRegistry:
    """Explicit registry of scan modules. Simple and dependency-free."""

    def __init__(self) -> None:
        self._modules: dict[str, ScanModule] = {}

    def register(self, module: ScanModule) -> None:
        if not module.name:
            raise ValueError("module.name must be set")
        if module.name in self._modules:
            raise ValueError(f"duplicate module name: {module.name!r}")
        self._modules[module.name] = module

    def get(self, name: str) -> ScanModule:
        try:
            return self._modules[name]
        except KeyError:
            raise KeyError(f"unknown module: {name!r}") from None

    def names(self) -> list[str]:
        return sorted(self._modules)

    def all(self) -> list[ScanModule]:
        return [self._modules[n] for n in self.names()]

# SPDX-License-Identifier: Apache-2.0
"""Post-Quantum Cryptography readiness implementation for darnit."""

from __future__ import annotations

import importlib.metadata
from pathlib import Path


class PQCImplementation:
    """ComplianceImplementation providing PQ-01 cryptographic inventory and CycloneDX 1.6 CBOM export."""

    @property
    def name(self) -> str:
        return "pqc"

    @property
    def display_name(self) -> str:
        return "Post-Quantum Cryptography Readiness"

    @property
    def version(self) -> str:
        try:
            return importlib.metadata.version("darnit-pqc")
        except importlib.metadata.PackageNotFoundError:
            return "0.1.0"

    @property
    def spec_version(self) -> str:
        return "NIST IR 8547 / PQC v0.1"

    def get_framework_config_path(self) -> Path:
        from importlib.resources import files

        resource = files(__package__) / "pqc.toml"
        path = Path(str(resource))
        if not path.is_file():
            raise FileNotFoundError(f"pqc.toml not found in installed darnit_pqc package at {path}.")
        return path

    def register_handlers(self) -> None:
        """Register PQ-01 inventory sieve handler and CBOM MCP tool."""
        from darnit.core.handlers import get_handler_registry
        from darnit.sieve.handler_registry import get_sieve_handler_registry

        from . import handlers, tools

        sieve_registry = get_sieve_handler_registry()
        sieve_registry.set_plugin_context(self.name)
        try:
            sieve_registry.register(
                "pqc_inventory",
                phase="deterministic",
                handler_fn=handlers.pqc_inventory_handler,
                description="Build normalized crypto inventory from Opengrep rules and external CBOMs",
                ceiling={"pass", "fail"},
                settings={"min_coverage", "cbom_paths", "extra_excludes"},
            )
        finally:
            sieve_registry.set_plugin_context(None)

        tool_registry = get_handler_registry()
        tool_registry.set_plugin_context(self.name)
        try:
            tool_registry.register_handler("export_pqc_cbom", tools.export_pqc_cbom)
        finally:
            tool_registry.set_plugin_context(None)


__all__ = ["PQCImplementation"]

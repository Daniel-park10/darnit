# SPDX-License-Identifier: Apache-2.0
"""Post-quantum cryptography readiness plugin for darnit."""

from pathlib import Path

from .implementation import PQCImplementation


def register() -> PQCImplementation:
    """Entry point called by darnit implementation discovery."""
    return PQCImplementation()


def get_framework_path() -> Path:
    """Return the packaged path to ``pqc.toml``."""
    return register().get_framework_config_path()


__all__ = ["PQCImplementation", "get_framework_path", "register"]

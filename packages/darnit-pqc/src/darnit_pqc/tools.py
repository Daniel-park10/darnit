# SPDX-License-Identifier: Apache-2.0
"""MCP tools exposed by darnit-pqc (CycloneDX 1.6 CBOM generation & merging)."""

from __future__ import annotations

import json
from pathlib import Path

from darnit.core.repo_files import resolve_in_repository

from .cbom import build_cbom_1_6, merge_cbom, validate_cbom_1_6
from .inventory import build_crypto_inventory


def export_pqc_cbom(
    local_path: str = ".",
    owner: str | None = None,
    repo: str | None = None,
    output_path: str | None = None,
    merge_existing_path: str | None = None,
    cbom_paths: list[str] | None = None,
) -> str:
    """Generate a CycloneDX 1.6 JSON CBOM for ``local_path``, optionally merging and saving it."""
    root = Path(local_path).resolve()
    repo_name = f"{owner}/{repo}" if (owner and repo) else root.name
    inventory = build_crypto_inventory(root, cbom_paths=cbom_paths)
    cbom = build_cbom_1_6(inventory, repo_name=repo_name)

    if merge_existing_path:
        existing_file = Path(resolve_in_repository(str(root), merge_existing_path))
        existing_bom = json.loads(existing_file.read_text(encoding="utf-8-sig"))
        cbom = merge_cbom(existing_bom, cbom)

    errors = validate_cbom_1_6(cbom)
    if errors:
        raise ValueError(f"Generated CBOM failed CycloneDX 1.6 validation: {'; '.join(errors)}")

    rendered = json.dumps(cbom, indent=2) + "\n"
    if output_path:
        target = Path(resolve_in_repository(str(root), output_path))
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(rendered, encoding="utf-8")

    return rendered


__all__ = ["export_pqc_cbom"]

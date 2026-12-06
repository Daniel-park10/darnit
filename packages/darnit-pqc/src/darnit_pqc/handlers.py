# SPDX-License-Identifier: Apache-2.0
"""Sieve pass handlers for darnit-pqc (PQ-01)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from darnit.sieve.handler_registry import HandlerContext, HandlerResult, HandlerResultStatus

from .inventory import build_crypto_inventory


def pqc_inventory_handler(config: dict[str, Any], context: HandlerContext) -> HandlerResult:
    """PQ-01: Build cryptographic asset inventory and state coverage."""
    min_coverage = float(config.get("min_coverage", 0.8))
    cbom_paths = tuple(config.get("cbom_paths") or ())
    extra_excludes = tuple(config.get("extra_excludes") or ())

    inventory = build_crypto_inventory(
        Path(context.local_path),
        cbom_paths=cbom_paths or None,
        extra_excludes=extra_excludes,
    )
    cov = inventory.coverage

    evidence: dict[str, Any] = {
        "inventory": inventory.to_dict(),
        "asset_count": len(inventory.assets),
        "coverage": cov.to_dict(),
    }

    if not cov.sources or cov.coverage_ratio < min_coverage:
        unruled = sorted(set(cov.languages) - set(cov.covered_languages))
        if cov.opengrep_degraded_reason:
            detail = cov.opengrep_degraded_reason
        elif unruled:
            detail = f"unsupported source languages without Opengrep rules: {', '.join(unruled)}"
        else:
            detail = "insufficient source coverage"
        evidence["reason"] = "incomplete_evidence"
        return HandlerResult(
            status=HandlerResultStatus.WARN,
            message=(
                f"Cryptographic inventory incomplete ({cov.coverage_ratio:.0%} coverage, "
                f"{cov.files_scanned}/{cov.source_files_total} source files, "
                f"sources={list(cov.sources) or ['none']}): {detail}"
            ),
            evidence=evidence,
        )

    langs = ", ".join(cov.languages) if cov.languages else "none"
    sources = ", ".join(cov.sources)
    return HandlerResult(
        status=HandlerResultStatus.PASS,
        confidence=1.0,
        message=(
            f"Cryptographic inventory built: {len(inventory.assets)} asset(s) across "
            f"{cov.files_scanned}/{cov.source_files_total} source files "
            f"({cov.files_total} total; languages: {langs}; sources: {sources})"
        ),
        evidence=evidence,
    )


__all__ = ["pqc_inventory_handler"]

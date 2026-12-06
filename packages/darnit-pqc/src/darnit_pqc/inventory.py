# SPDX-License-Identifier: Apache-2.0
"""PQ-01 cryptographic inventory builder combining Opengrep rules and external CBOMs."""

from __future__ import annotations

import os
import re
from collections.abc import Iterable
from importlib.resources import as_file, files
from pathlib import Path
from typing import Any

from darnit.core.repo_files import within_repository

from . import opengrep as pqc_opengrep
from .catalog import coerce_cyclonedx_primitive, normalize_algorithm
from .cbom import CryptoAsset, CryptoInventory, InventoryCoverage, load_external_cbom

_DEFAULT_EXCLUDED_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".venv",
        "venv",
        "node_modules",
        "vendor",
        "dist",
        "build",
        "target",
    }
)

# Languages covered by bundled Opengrep rules in ``opengrep_rules/crypto_apis.yaml``.
_RULED_LANGUAGE_BY_EXT: dict[str, str] = {
    ".py": "python",
    ".go": "go",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".java": "java",
    ".rs": "rust",
    ".c": "c",
    ".h": "c",
    ".cc": "cpp",
    ".cpp": "cpp",
    ".cxx": "cpp",
    ".hpp": "cpp",
}

# Known source code extensions outside the current Opengrep ruleset (counted honestly
# in ``source_files_total`` so unruled codebases do not falsely report 100% coverage).
_UNRULED_LANGUAGE_BY_EXT: dict[str, str] = {
    ".cs": "csharp",
    ".rb": "ruby",
    ".php": "php",
    ".swift": "swift",
    ".kt": "kotlin",
    ".kts": "kotlin",
    ".scala": "scala",
    ".ex": "elixir",
    ".exs": "elixir",
    ".hs": "haskell",
    ".dart": "dart",
    ".zig": "zig",
    ".m": "objective-c",
    ".mm": "objective-cpp",
}

_DEFAULT_CBOM_CANDIDATES = (
    "cbom.json",
    ".well-known/cbom.json",
    "sbom/cbom.json",
    "docs/cbom.json",
)


def _walk_source_files(
    repo_root: Path,
    extra_excludes: Iterable[str] = (),
) -> tuple[int, list[tuple[str, str]], list[tuple[str, str]]]:
    """Walk ``repo_root`` and return ``(files_total, all_source_files, covered_source_files)``."""
    excluded = _DEFAULT_EXCLUDED_DIRS | {e.strip() for e in extra_excludes if e and str(e).strip()}
    total_files = 0
    all_source_files: list[tuple[str, str]] = []
    covered_files: list[tuple[str, str]] = []
    root_resolved = repo_root.resolve()

    for dirpath, dirnames, filenames in os.walk(root_resolved):
        dirnames[:] = sorted(d for d in dirnames if d not in excluded)
        for name in sorted(filenames):
            total_files += 1
            fpath = Path(dirpath) / name
            if not within_repository(root_resolved, fpath):
                continue
            ext = fpath.suffix.lower()
            rel = fpath.relative_to(root_resolved).as_posix()
            if ext in _RULED_LANGUAGE_BY_EXT:
                lang = _RULED_LANGUAGE_BY_EXT[ext]
                all_source_files.append((rel, lang))
                covered_files.append((rel, lang))
            elif ext in _UNRULED_LANGUAGE_BY_EXT:
                lang = _UNRULED_LANGUAGE_BY_EXT[ext]
                all_source_files.append((rel, lang))
    return total_files, all_source_files, covered_files


def _infer_algorithm_from_finding(finding: dict[str, Any]) -> tuple[str, str, bool, str]:
    extra = finding.get("extra") or {}
    metadata = extra.get("metadata") or {}
    raw_algo = str(metadata.get("algorithm") or "").strip()
    hybrid_or_pq = bool(metadata.get("hybrid_or_pq", False))
    snippet = str(extra.get("lines") or "").strip()
    clean_id = pqc_opengrep.clean_check_id(str(finding.get("check_id") or ""))

    # Refine generic rule metadata when the matched line names a concrete algorithm/curve.
    lowered = snippet.lower()
    for token in (
        "x25519mlkem768",
        "mlkem768x25519",
        "mlkem768-x25519",
        "secp256r1mlkem768",
        "secp384r1mlkem1024",
        "ml-kem-1024",
        "ml-kem-768",
        "ml-kem-512",
        "mlkem1024",
        "mlkem768",
        "ml-kem",
        "ml-dsa-87",
        "ml-dsa-65",
        "ml-dsa-44",
        "ml-dsa",
        "slh-dsa",
        "ed25519",
        "ed448",
        "eddsa",
        "x25519",
        "x448",
        "ecdsa",
        "ecdhe",
        "ecdh",
        "rsa",
        "dsa",
    ):
        if re.search(rf"(?<![a-z0-9]){re.escape(token)}(?![a-z0-9])", lowered):
            raw_algo = token
            if "ml" in token or "slh" in token:
                hybrid_or_pq = True
            break

    if not raw_algo:
        raw_algo = clean_id.rsplit(".", 1)[-1] or "unknown"
    return raw_algo, str(metadata.get("role") or ""), hybrid_or_pq, snippet


def _normalize_opengrep_findings(
    repo_root: Path,
    findings: list[dict[str, Any]],
) -> list[CryptoAsset]:
    assets: list[CryptoAsset] = []
    root_resolved = repo_root.resolve()
    for item in findings:
        raw_path = str(item.get("path") or "")
        fpath = Path(raw_path)
        if fpath.is_absolute():
            try:
                rel = fpath.resolve().relative_to(root_resolved).as_posix()
            except ValueError:
                rel = fpath.as_posix()
        else:
            rel = raw_path.replace("\\", "/")

        line = int(((item.get("start") or {}).get("line")) or 0)
        clean_id = pqc_opengrep.clean_check_id(str(item.get("check_id") or ""))
        raw_algo, role_hint, hybrid_or_pq, snippet = _infer_algorithm_from_finding(item)
        spec = normalize_algorithm(raw_algo)
        if spec.category == "pq_or_hybrid":
            hybrid_or_pq = True
        primitive = spec.primitive if spec.primitive != "unknown" else coerce_cyclonedx_primitive(role_hint)
        assets.append(
            CryptoAsset(
                algorithm=raw_algo,
                canonical_name=spec.canonical_name,
                category=spec.category,
                primitive=primitive,
                oid=spec.oid,
                file=rel,
                line=line,
                source="opengrep",
                rule_id=clean_id or None,
                has_hybrid_or_pq_path=hybrid_or_pq,
                nist_quantum_security_level=spec.nist_quantum_security_level,
                snippet=snippet[:200],
            )
        )
    return assets


def _find_cbom_paths(repo_root: Path, configured_paths: Iterable[str] | None) -> list[Path]:
    candidates = list(configured_paths) if configured_paths else list(_DEFAULT_CBOM_CANDIDATES)
    found: list[Path] = []
    root_resolved = repo_root.resolve()
    for rel in candidates:
        cand = root_resolved / str(rel)
        if cand.is_file() and within_repository(root_resolved, cand):
            found.append(cand)
    return found


def build_crypto_inventory(
    repo_root: Path,
    *,
    cbom_paths: Iterable[str] | None = None,
    extra_excludes: Iterable[str] = (),
) -> CryptoInventory:
    """Discover first-party cryptographic assets in ``repo_root`` via Opengrep and external CBOMs."""
    root_resolved = Path(repo_root).resolve()
    total_files, all_sources, covered_sources = _walk_source_files(
        root_resolved,
        extra_excludes=extra_excludes,
    )
    languages = tuple(sorted({lang for _, lang in all_sources}))
    covered_languages = tuple(sorted({lang for _, lang in covered_sources}))

    assets: list[CryptoAsset] = []
    sources: list[str] = []
    errors: list[str] = []
    external_cbom_rels: list[str] = []

    for cbom_file in _find_cbom_paths(root_resolved, cbom_paths):
        rel = cbom_file.relative_to(root_resolved).as_posix()
        parsed, parse_errs = load_external_cbom(cbom_file, rel)
        errors.extend(parse_errs)
        if not parse_errs:
            external_cbom_rels.append(rel)
            sources.append(f"cbom:{rel}")
            assets.extend(parsed)

    rules_ref = files("darnit_pqc").joinpath("opengrep_rules")
    with as_file(rules_ref) as rules_dir:
        og_result = pqc_opengrep.run_opengrep(target=root_resolved, rules_dir=rules_dir)

    opengrep_ok = bool(og_result.available and og_result.degraded_reason is None)
    if opengrep_ok:
        sources.append("opengrep")
        assets.extend(_normalize_opengrep_findings(root_resolved, og_result.findings))
    elif og_result.degraded_reason:
        errors.append(og_result.degraded_reason)

    files_scanned = len(covered_sources) if opengrep_ok else 0
    if external_cbom_rels:
        # An explicit/discovered external CBOM establishes whole-repo inventory coverage.
        coverage_ratio = 1.0
    elif opengrep_ok:
        coverage_ratio = len(covered_sources) / len(all_sources) if all_sources else 1.0
    else:
        coverage_ratio = 0.0

    seen_keys: set[tuple[str, str, int, str]] = set()
    unique_assets: list[CryptoAsset] = []
    for asset in sorted(assets, key=lambda a: (a.file, a.line, a.canonical_name, a.source)):
        key = (asset.canonical_name, asset.file, asset.line, asset.source)
        if key not in seen_keys:
            seen_keys.add(key)
            unique_assets.append(asset)

    coverage = InventoryCoverage(
        files_total=total_files,
        source_files_total=len(all_sources),
        files_scanned=files_scanned,
        languages=languages,
        covered_languages=covered_languages,
        sources=tuple(sources),
        coverage_ratio=coverage_ratio,
        opengrep_available=opengrep_ok,
        opengrep_degraded_reason=og_result.degraded_reason,
        external_cboms=tuple(external_cbom_rels),
    )
    return CryptoInventory(assets=tuple(unique_assets), coverage=coverage, errors=tuple(errors))


__all__ = ["build_crypto_inventory"]

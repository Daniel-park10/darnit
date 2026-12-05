"""PQ-01 cryptographic inventory builder combining Opengrep rules and external CBOMs."""

from __future__ import annotations

import os
from collections.abc import Iterable
from importlib.resources import as_file, files
from pathlib import Path
from typing import Any

from darnit.core import opengrep as core_opengrep
from darnit.core.repo_files import within_repository

from .cbom import CryptoAsset, CryptoInventory, InventoryCoverage, load_external_cbom
from .policy import normalize_algorithm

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

_LANGUAGE_BY_EXT: dict[str, str] = {
    ".py": "python",
    ".go": "go",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".rs": "rust",
    ".java": "java",
    ".kt": "kotlin",
    ".c": "c",
    ".h": "c",
    ".cc": "cpp",
    ".cpp": "cpp",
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
) -> tuple[int, list[tuple[str, str]]]:
    """Return ``(total_files_seen, [(rel_posix_path, language), ...])`` under ``repo_root``."""
    excluded = _DEFAULT_EXCLUDED_DIRS | {e.strip() for e in extra_excludes if e and str(e).strip()}
    total_files = 0
    scanned: list[tuple[str, str]] = []
    root_resolved = repo_root.resolve()

    for dirpath, dirnames, filenames in os.walk(root_resolved):
        dirnames[:] = sorted(d for d in dirnames if d not in excluded)
        for name in sorted(filenames):
            total_files += 1
            fpath = Path(dirpath) / name
            if not within_repository(root_resolved, fpath):
                continue
            lang = _LANGUAGE_BY_EXT.get(fpath.suffix.lower())
            if lang is not None:
                rel = fpath.relative_to(root_resolved).as_posix()
                scanned.append((rel, lang))
    return total_files, scanned


def _infer_algorithm_from_finding(finding: dict[str, Any]) -> tuple[str, str, bool, str]:
    extra = finding.get("extra") or {}
    metadata = extra.get("metadata") or {}
    raw_algo = str(metadata.get("algorithm") or "").strip()
    hybrid_or_pq = bool(metadata.get("hybrid_or_pq", False))
    snippet = str(extra.get("lines") or "").strip()
    rule_id = str(finding.get("check_id") or "")

    # Refine generic rule algorithm tags when the matched code snippet names a specific primitive.
    lowered = snippet.lower()
    for token in (
        "x25519mlkem768",
        "secp256r1mlkem768",
        "ml-kem-1024",
        "ml-kem-768",
        "mlkem768",
        "ml-dsa",
        "slh-dsa",
        "ed25519",
        "ed448",
        "x25519",
        "x448",
        "ecdsa",
        "ecdh",
        "dsa",
        "rsa",
    ):
        if token in lowered:
            raw_algo = token
            if "ml" in token or "slh" in token:
                hybrid_or_pq = True
            break

    if not raw_algo:
        raw_algo = rule_id.rsplit(".", 1)[-1] or "unknown"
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
        raw_algo, role_hint, hybrid_or_pq, snippet = _infer_algorithm_from_finding(item)
        canonical, oid, category, inferred_role = normalize_algorithm(raw_algo)
        if category == "pq_or_hybrid":
            hybrid_or_pq = True
        role = inferred_role if inferred_role != "unknown" else (role_hint or "unknown")
        assets.append(
            CryptoAsset(
                algorithm=raw_algo,
                canonical_name=canonical,
                category=category,
                role=role,
                oid=oid,
                file=rel,
                line=line,
                source="opengrep",
                rule_id=str(item.get("check_id") or "") or None,
                has_hybrid_or_pq_path=hybrid_or_pq,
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
    """Discover cryptographic assets in ``repo_root`` via Opengrep rules and external CBOMs."""
    root_resolved = Path(repo_root).resolve()
    total_files, scanned = _walk_source_files(root_resolved, extra_excludes=extra_excludes)
    languages = tuple(sorted({lang for _, lang in scanned}))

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
        og_result = core_opengrep.run_opengrep(target=root_resolved, rules_dir=rules_dir)

    if og_result.available and og_result.degraded_reason is None:
        sources.append("opengrep")
        assets.extend(_normalize_opengrep_findings(root_resolved, og_result.findings))
    elif og_result.degraded_reason:
        errors.append(og_result.degraded_reason)

    opengrep_ok = bool(og_result.available and og_result.degraded_reason is None)
    if scanned:
        if opengrep_ok or external_cbom_rels:
            coverage_ratio = 1.0
        else:
            coverage_ratio = 0.0
    else:
        coverage_ratio = 1.0 if (opengrep_ok or external_cbom_rels) else 0.0

    # Deterministic sort and deduplication across sources only when bom_ref + source match
    seen_keys: set[tuple[str, str, int, str]] = set()
    unique_assets: list[CryptoAsset] = []
    for asset in sorted(assets, key=lambda a: (a.file, a.line, a.canonical_name, a.source)):
        key = (asset.canonical_name, asset.file, asset.line, asset.source)
        if key not in seen_keys:
            seen_keys.add(key)
            unique_assets.append(asset)

    coverage = InventoryCoverage(
        files_total=total_files,
        files_scanned=len(scanned),
        languages=languages,
        sources=tuple(sources),
        coverage_ratio=coverage_ratio,
        opengrep_available=opengrep_ok,
        opengrep_degraded_reason=og_result.degraded_reason,
        external_cboms=tuple(external_cbom_rels),
    )
    return CryptoInventory(assets=tuple(unique_assets), coverage=coverage, errors=tuple(errors))

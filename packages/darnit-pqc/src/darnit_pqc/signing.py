"""PQ-03 release signing and attestation PQ-readiness assessment."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from darnit.core.repo_files import read_repository_text, within_repository

SigningState = Literal["none", "pq_required", "hybrid_classical_fallback", "upstream_blocked", "missing_pq_verifier"]

_SKIP_DIRS = frozenset({".git", "node_modules", ".venv", "venv", "dist", "build", "__pycache__"})
_WORKFLOW_DIRS = (".github/workflows", ".gitlab-ci.yml", ".goreleaser.yml", ".goreleaser.yaml")


@dataclass(frozen=True)
class SigningEvidence:
    """Structured outcome of PQ-03 release signing & verification analysis."""

    state: SigningState
    checked_files: tuple[str, ...]
    signals: tuple[dict[str, Any], ...]
    reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "state": self.state,
            "checked_files": list(self.checked_files),
            "signals": list(self.signals),
            "reason": self.reason,
        }


def _collect_signing_files(repo_root: Path) -> list[tuple[str, str]]:
    root = repo_root.resolve()
    files: list[tuple[str, str]] = []

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            if not within_repository(root, fpath):
                continue
            rel = fpath.relative_to(root).as_posix()
            lower = rel.lower()
            is_target = (
                lower.startswith(".github/workflows/") and lower.endswith((".yml", ".yaml"))
                or lower in (".goreleaser.yml", ".goreleaser.yaml", "security.md", "docs/release.md", "release.md")
                or lower.endswith((".sigstore", ".sigstore.json", ".intoto.jsonl"))
                or ("verify" in lower and lower.endswith((".yml", ".yaml", ".json", ".toml", ".sh")))
            )
            if not is_target:
                continue
            try:
                text = read_repository_text(root, fpath)
            except (OSError, UnicodeDecodeError):
                continue
            files.append((rel, text))
    return files


def assess_signing_chain(repo_root: Path) -> SigningEvidence:
    """Assess whether releases and attestations require a PQ or hybrid chain."""
    root = Path(repo_root).resolve()
    candidates = _collect_signing_files(root)
    checked = tuple(rel for rel, _ in candidates)
    signals: list[dict[str, Any]] = []

    has_pq_required = False
    has_hybrid_classical_fallback = False
    has_upstream_classical_signing = False
    has_explicit_pq_opt_out = False

    for rel, text in candidates:
        lower = text.lower()

        is_sigstore_or_cosign = bool(
            re.search(r"sigstore/cosign-installer|cosign\s+sign|attest-build-provenance|slsa-github-generator|\.sigstore", lower)
        )
        is_gpg = bool(re.search(r"gpg\s+--(?:detach-sign|verify)|actions/upload-release-asset.*\.asc", lower))

        if not (is_sigstore_or_cosign or is_gpg or "ml-dsa" in lower or "slh-dsa" in lower or "require_pq" in lower or "accept_classical" in lower):
            continue

        # Policy explicitly accepts classical fallback alongside PQ -> FAIL per #840.
        if re.search(r"(accept_classical|allow_classical_only|classical_fallback)\s*[:=]\s*true", lower):
            has_hybrid_classical_fallback = True
            signals.append({"file": rel, "kind": "hybrid_allows_classical_only"})
            continue

        # Explicit requirement for FIPS 204/205 PQ signature algorithm in verifier policy.
        pq_algo_present = bool(re.search(r"\b(ml-dsa(?:-\d+)?|slh-dsa(?:-\d+[fs]?)?|fips[-_ ]?20[45])\b", lower))
        pq_required = bool(
            pq_algo_present
            and re.search(r"(require_pq|required_algorithms|verify.*ml-dsa|cosign\s+verify.*--algorithm|--key-type\s+ml-dsa)", lower)
        )
        if pq_required:
            has_pq_required = True
            signals.append({"file": rel, "kind": "pq_verifier_required"})
            continue

        if re.search(r"require_pq\s*[:=]\s*false", lower):
            has_explicit_pq_opt_out = True
            signals.append({"file": rel, "kind": "pq_verification_disabled"})
            continue

        if is_sigstore_or_cosign or is_gpg:
            has_upstream_classical_signing = True
            tool = "sigstore/cosign" if is_sigstore_or_cosign else "gpg"
            signals.append({"file": rel, "kind": "classical_upstream_signing", "tool": tool})

    if has_hybrid_classical_fallback:
        return SigningEvidence(
            state="hybrid_classical_fallback",
            checked_files=checked,
            signals=tuple(signals),
        )
    if has_explicit_pq_opt_out:
        return SigningEvidence(
            state="missing_pq_verifier",
            checked_files=checked,
            signals=tuple(signals),
        )
    if has_pq_required:
        return SigningEvidence(
            state="pq_required",
            checked_files=checked,
            signals=tuple(signals),
        )
    if has_upstream_classical_signing:
        return SigningEvidence(
            state="upstream_blocked",
            checked_files=checked,
            signals=tuple(signals),
            reason="upstream_blocked",
        )
    return SigningEvidence(
        state="none",
        checked_files=checked,
        signals=(),
    )

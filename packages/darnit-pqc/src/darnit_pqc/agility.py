"""PQ-05 cryptographic agility (part a) and migration plan (part b) evidence helper."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from darnit.core.repo_files import read_repository_text, within_repository

_SKIP_DIRS = frozenset({".git", "node_modules", ".venv", "venv", "dist", "build", "__pycache__"})

_CONFIG_KEY_RE = re.compile(
    r"(?im)^\s*(?:algorithm|signing_algorithm|key_type|cipher_suite|kem|crypto_provider|pqc_policy)\b"
)
_ALGO_TOKENS = (
    "ml-dsa",
    "ml-kem",
    "slh-dsa",
    "x25519mlkem768",
    "ed25519",
    "ed448",
    "x25519",
    "x448",
    "ecdsa",
    "ecdh",
    "rsa",
    "dsa",
)
_PLAN_KEYWORDS = re.compile(
    r"(?i)(post[- ]quantum|pqc|nist\s+ir\s+8547|ml-kem|ml-dsa|migration\s+plan|crypto(?:graphic)?\s+agility)"
)


@dataclass(frozen=True)
class AgilityEvidence:
    """Combined part (a) code agility and part (b) plan doc discoveries."""

    part_a_pass_candidate: bool
    part_b_plan_docs: tuple[str, ...]
    config_hooks: tuple[str, ...]
    multi_algo_tests: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "part_a_pass_candidate": self.part_a_pass_candidate,
            "part_b_plan_docs": list(self.part_b_plan_docs),
            "config_hooks": list(self.config_hooks),
            "multi_algo_tests": list(self.multi_algo_tests),
        }


_MAX_INSPECT_BYTES = 262_144
_DOC_SUFFIXES = frozenset({".md", ".rst", ".txt"})
_CODE_AND_CONFIG_SUFFIXES = frozenset({".toml", ".yaml", ".yml", ".json", ".py", ".go", ".ts", ".js", ".rs", ".java"})


def assess_agility(repo_root: Path) -> AgilityEvidence:
    """Collect structural evidence for PQ-05 (algorithm agility + migration plan docs)."""
    root = Path(repo_root).resolve()
    config_hooks: list[str] = []
    multi_algo_tests: list[str] = []
    plan_docs: list[str] = []

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            suffix = fpath.suffix.lower()
            if suffix not in _DOC_SUFFIXES and suffix not in _CODE_AND_CONFIG_SUFFIXES:
                continue
            if not within_repository(root, fpath):
                continue
            try:
                if fpath.stat().st_size > _MAX_INSPECT_BYTES:
                    continue
                text = read_repository_text(root, fpath)
            except (OSError, UnicodeDecodeError):
                continue

            rel = fpath.relative_to(root).as_posix()
            lower_rel = rel.lower()
            if suffix in _DOC_SUFFIXES:
                if _PLAN_KEYWORDS.search(text):
                    plan_docs.append(rel)
                continue

            if _CONFIG_KEY_RE.search(text) and suffix in (".toml", ".yaml", ".yml", ".json", ".py", ".go", ".ts"):
                config_hooks.append(rel)

            if "test" in lower_rel and suffix in (".py", ".go", ".ts", ".js", ".rs", ".java"):
                distinct_algos = {tok for tok in _ALGO_TOKENS if tok in text.lower()}
                if len(distinct_algos) >= 2:
                    multi_algo_tests.append(rel)

    part_a = bool(config_hooks and multi_algo_tests)
    return AgilityEvidence(
        part_a_pass_candidate=part_a,
        part_b_plan_docs=tuple(sorted(set(plan_docs))),
        config_hooks=tuple(sorted(set(config_hooks))),
        multi_algo_tests=tuple(sorted(set(multi_algo_tests))),
    )

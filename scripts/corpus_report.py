#!/usr/bin/env python3
"""Adversarial corpus report for openssf-baseline (feature 041, framework-design.md section 5.5).

Kept for CI and muscle memory; it is ``darnit corpus`` with the Baseline's
corpus directory as the default. Any framework and corpus:

    uv run darnit corpus --framework NAME --corpus DIR [--format markdown|json]

Exit Codes:
    0 = No false PASS beyond the known list, and no stale known entries
    1 = A step allowed to conclude PASS produced an unlisted false PASS, or
        a known entry no longer occurs

Usage:
    uv run python scripts/corpus_report.py [--format markdown|json] [--output PATH]
"""

from __future__ import annotations

import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
BASELINE_CORPUS = PROJECT_ROOT / "tests" / "darnit_baseline" / "corpus"

if __name__ == "__main__":
    from darnit.cli import main

    args = sys.argv[1:]
    if "--framework" not in args:
        args = ["--framework", "openssf-baseline", *args]
    if "--corpus" not in args:
        args = ["--corpus", str(BASELINE_CORPUS), *args]
    sys.exit(main(["corpus", *args]))

#!/usr/bin/env python3
"""Where does darnit-core still name a specific standard or plugin?

Walks every Python module under packages/darnit/src/darnit and reports, per
module, the executable code that names the OpenSSF Baseline: string literals
(not docstrings, not comments) and identifiers. Docstrings and comments are
counted separately, because an example in a docstring does not change
behaviour but still tells a plugin author the core is Baseline-shaped.

Usage:
    uv run python scripts/check_core_neutrality.py [--json] [--max-code N]

Exit code 1 when --max-code is given and more modules than that have
Baseline references in executable code.
"""

from __future__ import annotations

import argparse
import ast
import io
import json
import re
import sys
import tokenize
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent / "packages" / "darnit" / "src" / "darnit"
PATTERN = re.compile(r"openssf[-_ ]?baseline|darnit[-_]baseline|x-openssf-baseline|\bOSPS[-_ ]|\.baseline\.toml|Baseline", re.I)


def _docstring_nodes(tree: ast.AST) -> set[int]:
    ids: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            body = getattr(node, "body", [])
            if body and isinstance(body[0], ast.Expr) and isinstance(getattr(body[0], "value", None), ast.Constant):
                if isinstance(body[0].value.value, str):
                    ids.add(id(body[0].value))
    return ids


def scan(path: Path) -> dict[str, list[str]]:
    source = path.read_text(encoding="utf-8")
    tree = ast.parse(source)
    docstrings = _docstring_nodes(tree)
    code: list[str] = []
    docs: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and PATTERN.search(node.value):
            (docs if id(node) in docstrings else code).append(f"{node.lineno}: str {node.value[:70]!r}")
        elif isinstance(node, ast.Name) and PATTERN.search(node.id):
            code.append(f"{node.lineno}: name {node.id}")
        elif isinstance(node, ast.Attribute) and PATTERN.search(node.attr):
            code.append(f"{node.lineno}: attr {node.attr}")
        elif isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and PATTERN.search(node.name):
            code.append(f"{node.lineno}: def {node.name}")
        elif isinstance(node, ast.alias) and PATTERN.search(node.name):
            code.append(f"{node.lineno}: import {node.name}")
    comments = [
        f"{tok.start[0]}: comment"
        for tok in tokenize.generate_tokens(io.StringIO(source).readline)
        if tok.type == tokenize.COMMENT and PATTERN.search(tok.string)
    ]
    return {"code": sorted(set(code)), "docs": docs + comments}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--max-code", type=int, help="fail when more modules than this name the Baseline in code")
    args = parser.parse_args()

    results = {}
    for path in sorted(ROOT.rglob("*.py")):
        found = scan(path)
        if found["code"] or found["docs"]:
            results[path.relative_to(ROOT).as_posix()] = found
    code_modules = {m: r["code"] for m, r in results.items() if r["code"]}
    doc_only = sorted(m for m, r in results.items() if not r["code"])

    if args.json:
        print(json.dumps({"code": code_modules, "docs_only": doc_only}, indent=2))
    else:
        print(f"Modules naming the Baseline in executable code: {len(code_modules)}")
        for module, hits in code_modules.items():
            print(f"  {module} ({len(hits)})")
            for hit in hits:
                print(f"      {hit}")
        print(f"Modules naming it only in docstrings or comments: {len(doc_only)}")
        for module in doc_only:
            print(f"  {module}")
    if args.max_code is not None and len(code_modules) > args.max_code:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

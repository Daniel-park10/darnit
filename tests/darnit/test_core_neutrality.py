"""darnit-core may name the OpenSSF Baseline in executable code only where it already does.

The list below only shrinks: a new module that names the Baseline fails this
test, and so does a listed module that no longer does (remove it from the
list). See scripts/check_core_neutrality.py.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "check_core_neutrality.py"

KNOWN = {
    "agent/graph.py",
    "cli.py",
    "config/__init__.py",
    "config/loader.py",
    "config/merger.py",
    "config/operator/migrate.py",
    "config/resolver.py",
    "config/schema.py",
    "server/tools/test_repository.py",
    "tools/audit.py",
}


def _scan() -> set[str]:
    spec = importlib.util.spec_from_file_location("check_core_neutrality", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return {
        path.relative_to(module.ROOT).as_posix()
        for path in sorted(module.ROOT.rglob("*.py"))
        if module.scan(path)["code"]
    }


def test_no_new_module_names_the_baseline() -> None:
    new = _scan() - KNOWN
    assert not new, f"core modules newly naming the Baseline in code: {sorted(new)}"


def test_known_list_only_shrinks() -> None:
    gone = KNOWN - _scan()
    assert not gone, f"these modules no longer name the Baseline; remove them from KNOWN: {sorted(gone)}"

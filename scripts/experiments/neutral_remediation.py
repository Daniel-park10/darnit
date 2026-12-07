"""Experiment: preview, apply and re-check a non-Baseline plugin's remediation with core only.

The MCP remediation tool lives in darnit-baseline and names openssf-baseline;
this checks whether the core engine underneath already works for another
framework (darnit-hello), with no Baseline code on the path.

    uv run python scripts/experiments/neutral_remediation.py
"""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "tests" / "darnit_hello" / "corpus" / "no-readme"


def main() -> int:
    scratch = Path(tempfile.mkdtemp(prefix="neutral-remediation-"))
    os.environ.update(
        HOME=str(scratch / "home"),
        XDG_CONFIG_HOME=str(scratch / "home" / ".config"),
        XDG_DATA_HOME=str(scratch / "home" / ".local" / "share"),
        XDG_CACHE_HOME=str(scratch / "home" / ".cache"),
    )
    repo = scratch / "repo"
    shutil.copytree(FIXTURE, repo, ignore=shutil.ignore_patterns("labels.toml"))

    from darnit.config import load_framework_config
    from darnit.core.discovery import get_implementation, register_implementation_handlers
    from darnit.remediation.executor import RemediationExecutor
    from darnit.testing.corpus import load_framework
    from darnit.tools.audit import run_sieve_audit

    impl = get_implementation("hello")
    register_implementation_handlers("hello")
    fw_path = Path(str(impl.get_framework_config_path()))
    config = load_framework_config(fw_path)
    control = config.controls["HELLO-01.01"]
    framework = load_framework("hello")

    def audit() -> str:
        results, _ = run_sieve_audit(
            "example", "repo", str(repo), "main", 1, controls=list(framework.controls), framework_name="hello"
        )
        return next(r for r in results if r["id"] == "HELLO-01.01")["status"]

    print("before:", audit())
    executor = RemediationExecutor(
        local_path=str(repo), owner="example", repo="repo", templates=config.templates or {}, framework_path=str(fw_path)
    )
    preview = executor.execute(control_id="HELLO-01.01", config=control.remediation, dry_run=True)
    print("preview:", preview.success, preview.message)
    print("  README written by preview:", (repo / "README.md").exists())
    applied = executor.execute(control_id="HELLO-01.01", config=control.remediation, dry_run=False)
    print("apply:", applied.success, applied.message)
    print("  README written by apply:", (repo / "README.md").exists())
    print("after:", audit())
    return 0


if __name__ == "__main__":
    sys.exit(main())

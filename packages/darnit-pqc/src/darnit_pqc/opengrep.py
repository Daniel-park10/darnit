# SPDX-License-Identifier: Apache-2.0
"""Self-contained Opengrep/Semgrep CLI runner for darnit-pqc."""

from __future__ import annotations

import json
import logging
import os
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

logger = logging.getLogger("darnit_pqc.opengrep")


@dataclass(frozen=True)
class OpengrepResult:
    """Result of invoking Opengrep or Semgrep on a target repository."""

    available: bool
    findings: list[dict[str, Any]] = field(default_factory=list)
    rule_errors: list[dict[str, Any]] = field(default_factory=list)
    degraded_reason: str | None = None
    binary_used: str | None = None
    version: str | None = None
    scan_duration_s: float | None = None


def detect_binary() -> tuple[str, str] | None:
    """Return ``(path, name)`` preferring ``opengrep`` over ``semgrep``."""
    for candidate in ("opengrep", "semgrep"):
        path = shutil.which(candidate)
        if path:
            return path, candidate
    return None


def _capture_version(binary: str) -> str | None:
    try:
        proc = subprocess.run(  # noqa: S603 - fixed binary + fixed flags
            [binary, "--version"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
            check=False,
        )
        if proc.returncode == 0:
            return proc.stdout.strip()
    except (subprocess.TimeoutExpired, OSError) as exc:
        logger.debug("failed to capture %s version: %s", binary, exc)
    return None


def clean_check_id(raw_id: str) -> str:
    """Strip installed package path prefixes from Opengrep ``check_id`` values."""
    if not raw_id:
        return ""
    marker = "darnit.pqc."
    idx = raw_id.find(marker)
    if idx >= 0:
        return raw_id[idx:]
    if "/" in raw_id:
        return raw_id.rsplit("/", 1)[-1]
    return raw_id


def run_opengrep(
    target: Path,
    rules_dir: Path,
    timeout_s: int = 120,
) -> OpengrepResult:
    """Run Opengrep/Semgrep against ``target`` using rules in ``rules_dir``.

    Never raises for expected environmental failures; records any failure in
    ``degraded_reason`` and always inspects ``data["errors"]`` even on exit 0.
    """
    detected = detect_binary()
    if detected is None:
        reason = "opengrep/semgrep binary not installed on PATH"
        logger.info("pqc opengrep degraded: %s", reason)
        return OpengrepResult(available=False, degraded_reason=reason)

    binary_path, binary_name = detected
    version = _capture_version(binary_path)

    if not rules_dir.is_dir():
        reason = f"rules directory not found: {rules_dir}"
        logger.warning("pqc opengrep degraded: %s", reason)
        return OpengrepResult(
            available=True,
            degraded_reason=reason,
            binary_used=binary_name,
            version=version,
        )

    argv = [
        binary_path,
        "scan",
        "--json",
        "--quiet",
        "--disable-version-check",
        "--timeout",
        "10",
        "--timeout-threshold",
        "3",
        "--config",
        str(rules_dir),
        str(target),
    ]
    env = {**os.environ, "SEMGREP_SEND_METRICS": "off"}

    start = time.perf_counter()
    try:
        proc = subprocess.run(  # noqa: S603 - fixed binary + fixed flags
            argv,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_s,
            env=env,
            check=False,
        )
    except subprocess.TimeoutExpired:
        reason = f"{binary_name} timed out after {timeout_s}s"
        logger.warning("pqc opengrep degraded: %s", reason)
        return OpengrepResult(
            available=True,
            degraded_reason=reason,
            binary_used=binary_name,
            version=version,
            scan_duration_s=time.perf_counter() - start,
        )
    except OSError as exc:
        reason = f"{binary_name} failed to start: {exc}"
        logger.warning("pqc opengrep degraded: %s", reason)
        return OpengrepResult(
            available=True,
            degraded_reason=reason,
            binary_used=binary_name,
            version=version,
        )

    duration = time.perf_counter() - start
    if proc.returncode not in (0, 1):
        stderr_snippet = (proc.stderr or "")[:500]
        reason = f"{binary_name} exit {proc.returncode}: {stderr_snippet}"
        logger.warning("pqc opengrep degraded: %s", reason)
        return OpengrepResult(
            available=True,
            degraded_reason=reason,
            binary_used=binary_name,
            version=version,
            scan_duration_s=duration,
        )

    try:
        data = json.loads(proc.stdout) if proc.stdout else {}
    except json.JSONDecodeError as exc:
        reason = f"malformed JSON from {binary_name}: {exc}"
        logger.warning("pqc opengrep degraded: %s", reason)
        return OpengrepResult(
            available=True,
            degraded_reason=reason,
            binary_used=binary_name,
            version=version,
            scan_duration_s=duration,
        )

    findings = data.get("results", []) or []
    rule_errors = data.get("errors", []) or []

    degraded_reason: str | None = None
    if rule_errors:
        degraded_reason = (
            f"{len(rule_errors)} opengrep rule-schema error(s); findings from unaffected rules were still returned"
        )
        for err in rule_errors:
            logger.warning(
                "pqc opengrep rule error type=%s msg=%s",
                err.get("type"),
                err.get("long_msg") or err.get("message"),
            )

    return OpengrepResult(
        available=True,
        findings=findings,
        rule_errors=rule_errors,
        degraded_reason=degraded_reason,
        binary_used=binary_name,
        version=version,
        scan_duration_s=duration,
    )


__all__ = ["OpengrepResult", "clean_check_id", "detect_binary", "run_opengrep"]

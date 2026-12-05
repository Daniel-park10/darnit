"""Rule-agnostic Opengrep / Semgrep CLI invocation with graceful degradation."""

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

logger = logging.getLogger("darnit.core.opengrep")


@dataclass(frozen=True)
class OpengrepResult:
    """Result of a single Opengrep/Semgrep invocation."""

    available: bool
    findings: list[dict[str, Any]] = field(default_factory=list)
    rule_errors: list[dict[str, Any]] = field(default_factory=list)
    degraded_reason: str | None = None
    binary_used: str | None = None
    version: str | None = None
    scan_duration_s: float | None = None


def detect_opengrep_binary() -> tuple[str, str] | None:
    """Return ``(path, name)`` for ``opengrep`` or ``semgrep``, or ``None``."""
    for candidate in ("opengrep", "semgrep"):
        path = shutil.which(candidate)
        if path:
            return path, candidate
    return None


def capture_opengrep_version(binary: str) -> str | None:
    try:
        proc = subprocess.run(  # noqa: S603 - fixed binary + fixed flag
            [binary, "--version"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if proc.returncode == 0:
            return proc.stdout.strip()
    except (subprocess.TimeoutExpired, OSError) as exc:
        logger.debug("failed to capture %s version: %s", binary, exc)
    return None


def run_opengrep(
    target: Path,
    rules_dir: Path,
    timeout_s: int = 120,
) -> OpengrepResult:
    """Run Opengrep/Semgrep against ``target`` with rules from ``rules_dir``.

    Never raises under normal failure conditions; missing binaries, missing
    rule directories, non-JSON output, timeouts, and rule errors are recorded
    on the returned :class:`OpengrepResult`.
    """
    detected = detect_opengrep_binary()
    if detected is None:
        reason = "opengrep/semgrep binary not installed on PATH"
        logger.info("opengrep degraded: %s", reason)
        return OpengrepResult(available=False, degraded_reason=reason)

    binary_path, binary_name = detected
    version = capture_opengrep_version(binary_path)

    if not rules_dir.is_dir():
        reason = f"rules directory not found: {rules_dir}"
        logger.warning("opengrep degraded: %s", reason)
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
        "--max-target-bytes",
        "1048576",
        "--config",
        str(rules_dir),
        str(target),
    ]
    env = {**os.environ, "SEMGREP_SEND_METRICS": "off"}
    started = time.monotonic()
    try:
        proc = subprocess.run(  # noqa: S603 - fixed argv vector
            argv,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            env=env,
            check=False,
        )
    except subprocess.TimeoutExpired:
        duration = round(time.monotonic() - started, 3)
        return OpengrepResult(
            available=True,
            degraded_reason=f"opengrep timed out after {timeout_s}s",
            binary_used=binary_name,
            version=version,
            scan_duration_s=duration,
        )
    except OSError as exc:
        duration = round(time.monotonic() - started, 3)
        return OpengrepResult(
            available=True,
            degraded_reason=f"opengrep execution error: {exc}",
            binary_used=binary_name,
            version=version,
            scan_duration_s=duration,
        )

    duration = round(time.monotonic() - started, 3)
    if not proc.stdout.strip():
        reason = proc.stderr.strip() or f"opengrep exited {proc.returncode} with empty output"
        return OpengrepResult(
            available=True,
            degraded_reason=reason,
            binary_used=binary_name,
            version=version,
            scan_duration_s=duration,
        )

    try:
        payload = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        return OpengrepResult(
            available=True,
            degraded_reason=f"opengrep produced invalid JSON: {exc}",
            binary_used=binary_name,
            version=version,
            scan_duration_s=duration,
        )

    findings = payload.get("results") or []
    rule_errors = payload.get("errors") or []
    degraded: str | None = None
    if proc.returncode not in (0, 1):
        degraded = proc.stderr.strip() or f"opengrep exited with status {proc.returncode}"
    elif rule_errors and not findings:
        degraded = f"opengrep reported {len(rule_errors)} rule error(s)"

    return OpengrepResult(
        available=True,
        findings=list(findings),
        rule_errors=list(rule_errors),
        degraded_reason=degraded,
        binary_used=binary_name,
        version=version,
        scan_duration_s=duration,
    )


__all__ = [
    "OpengrepResult",
    "capture_opengrep_version",
    "detect_opengrep_binary",
    "run_opengrep",
]

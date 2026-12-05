"""Sieve pass handlers for darnit-pqc controls (PQ-01 .. PQ-05)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from darnit.sieve.handler_registry import HandlerContext, HandlerResult, HandlerResultStatus

from .agility import assess_agility
from .inventory import CryptoInventory, build_crypto_inventory
from .policy import TransitionPolicy, evaluate_algorithm
from .signing import assess_signing_chain
from .transport import assess_transport, level_meets_minimum

_INVENTORY_STATE_KEY = "pqc.inventory"


def _get_or_build_inventory(config: dict[str, Any], context: HandlerContext) -> CryptoInventory:
    cbom_paths = tuple(config.get("cbom_paths") or ())
    extra_excludes = tuple(config.get("extra_excludes") or ())
    cache_key = (str(Path(context.local_path).resolve()), cbom_paths, extra_excludes)

    shared = context.execution_context.shared_state if context.execution_context is not None else None
    if shared is not None:
        cached = shared.get(_INVENTORY_STATE_KEY)
        if cached is not None and cached[0] == cache_key:
            return cached[1]

    inventory = build_crypto_inventory(
        Path(context.local_path),
        cbom_paths=cbom_paths or None,
        extra_excludes=extra_excludes,
    )
    if shared is not None:
        shared[_INVENTORY_STATE_KEY] = (cache_key, inventory)
    return inventory


def pqc_inventory_handler(config: dict[str, Any], context: HandlerContext) -> HandlerResult:
    """PQ-01: Build cryptographic asset inventory and verify coverage threshold."""
    min_coverage = float(config.get("min_coverage", 0.8))
    inventory = _get_or_build_inventory(config, context)
    cov = inventory.coverage

    evidence: dict[str, Any] = {
        "inventory": inventory.to_dict(),
        "asset_count": len(inventory.assets),
        "coverage": cov.to_dict(),
    }

    if not cov.sources or cov.coverage_ratio < min_coverage:
        reason_detail = cov.opengrep_degraded_reason or "insufficient source coverage"
        return HandlerResult(
            status=HandlerResultStatus.WARN,
            reason="incomplete_evidence",
            message=(
                f"Cryptographic inventory incomplete ({cov.coverage_ratio:.0%} coverage, "
                f"sources={list(cov.sources) or ['none']}): {reason_detail}"
            ),
            evidence=evidence,
        )

    langs = ", ".join(cov.languages) if cov.languages else "none"
    sources = ", ".join(cov.sources)
    return HandlerResult(
        status=HandlerResultStatus.PASS,
        confidence=1.0,
        message=(
            f"Cryptographic inventory built: {len(inventory.assets)} asset(s) across "
            f"{cov.files_scanned}/{cov.files_total} files (languages: {langs}; sources: {sources})"
        ),
        evidence=evidence,
    )


def pqc_vulnerable_algorithms_handler(config: dict[str, Any], context: HandlerContext) -> HandlerResult:
    """PQ-02: Judge discovered cryptographic call sites against transition policy."""
    min_coverage = float(config.get("min_coverage", 0.8))
    inventory = _get_or_build_inventory(config, context)
    cov = inventory.coverage

    # Missing evidence must never be read as N/A or readiness.
    if not cov.sources or cov.coverage_ratio < min_coverage:
        return HandlerResult(
            status=HandlerResultStatus.WARN,
            reason="incomplete_evidence",
            message="Cannot evaluate quantum-vulnerable algorithms: PQ-01 inventory has incomplete evidence",
            evidence={"coverage": cov.to_dict()},
        )

    relevant = [a for a in inventory.assets if a.category in ("vulnerable_asymmetric", "pq_or_hybrid")]
    if not relevant:
        return HandlerResult(
            status=HandlerResultStatus.NOT_APPLICABLE,
            confidence=1.0,
            message="No asymmetric or post-quantum cryptographic call sites discovered in scanned repository",
            evidence={
                "checked_files_scanned": cov.files_scanned,
                "sources": list(cov.sources),
            },
        )

    policy = TransitionPolicy.from_config(config)
    fails: list[dict[str, Any]] = []
    warns: list[dict[str, Any]] = []
    passes: list[dict[str, Any]] = []

    for asset in relevant:
        verdict, rationale = evaluate_algorithm(
            asset.canonical_name,
            policy,
            has_hybrid_or_pq_path=asset.has_hybrid_or_pq_path,
        )
        entry = {
            "algorithm": asset.canonical_name,
            "file": asset.file,
            "line": asset.line,
            "source": asset.source,
            "rationale": rationale,
        }
        if verdict == "fail":
            fails.append(entry)
        elif verdict == "warn":
            warns.append(entry)
        elif verdict == "pass":
            passes.append(entry)

    evidence = {
        "policy": policy.name,
        "target_date": policy.target_date.isoformat(),
        "assessment_date": policy.assessment_date.isoformat(),
        "failing_call_sites": fails,
        "warning_call_sites": warns,
        "compliant_call_sites": passes,
    }

    if fails:
        names = ", ".join(sorted({e["algorithm"] for e in fails}))
        return HandlerResult(
            status=HandlerResultStatus.FAIL,
            confidence=1.0,
            message=(
                f"{len(fails)} quantum-vulnerable call site(s) ({names}) violate {policy.name} "
                f"target date {policy.target_date.isoformat()}"
            ),
            evidence=evidence,
        )

    if warns:
        names = ", ".join(sorted({e["algorithm"] for e in warns}))
        return HandlerResult(
            status=HandlerResultStatus.WARN,
            confidence=1.0,
            message=(
                f"{len(warns)} quantum-vulnerable call site(s) ({names}) found; transition target date under "
                f"{policy.name} is {policy.target_date.isoformat()}"
            ),
            evidence=evidence,
        )

    return HandlerResult(
        status=HandlerResultStatus.PASS,
        confidence=1.0,
        message=f"All {len(passes)} asymmetric call site(s) use standardized PQ or hybrid algorithms ({policy.name})",
        evidence=evidence,
    )


def pqc_signing_chain_handler(config: dict[str, Any], context: HandlerContext) -> HandlerResult:
    """PQ-03: Evaluate release signing and verification chain for PQ readiness."""
    ev = assess_signing_chain(Path(context.local_path))
    evidence = ev.to_dict()

    if ev.state == "none":
        return HandlerResult(
            status=HandlerResultStatus.NOT_APPLICABLE,
            confidence=1.0,
            message="No release signing workflows or signature verification policies found",
            evidence=evidence,
        )
    if ev.state == "hybrid_classical_fallback":
        return HandlerResult(
            status=HandlerResultStatus.FAIL,
            confidence=1.0,
            message="Signature verification accepts classical-only fallback alongside PQ; hybrid verifier must require PQ signature",
            evidence=evidence,
        )
    if ev.state == "missing_pq_verifier":
        return HandlerResult(
            status=HandlerResultStatus.FAIL,
            confidence=1.0,
            message="Release verification policy explicitly disables post-quantum signature enforcement",
            evidence=evidence,
        )
    if ev.state == "pq_required":
        return HandlerResult(
            status=HandlerResultStatus.PASS,
            confidence=1.0,
            message="Release verification chain requires a standardized PQ signature algorithm",
            evidence=evidence,
        )
    return HandlerResult(
        status=HandlerResultStatus.WARN,
        reason="upstream_blocked",
        confidence=1.0,
        message="Release signing uses upstream classical toolchain/service without end-to-end PQ verification support",
        evidence=evidence,
    )


def pqc_transport_handler(config: dict[str, Any], context: HandlerContext) -> HandlerResult:
    """PQ-04: Evaluate TLS transport PQ/hybrid key-establishment readiness."""
    min_level = str(config.get("min_level") or "enabled")
    ev = assess_transport(Path(context.local_path))
    evidence = {**ev.to_dict(), "required_min_level": min_level}

    if not ev.tls_configured:
        return HandlerResult(
            status=HandlerResultStatus.NOT_APPLICABLE,
            confidence=1.0,
            message="Repository configures no TLS transport endpoints",
            evidence=evidence,
        )
    if level_meets_minimum(ev.level, min_level):
        return HandlerResult(
            status=HandlerResultStatus.PASS,
            confidence=1.0,
            message=f"TLS transport reaches PQ key-establishment level '{ev.level}' (minimum '{min_level}')",
            evidence=evidence,
        )
    return HandlerResult(
        status=HandlerResultStatus.FAIL,
        confidence=1.0,
        message=f"TLS transport level '{ev.level}' is below required '{min_level}'",
        evidence=evidence,
    )


def pqc_agility_code_handler(config: dict[str, Any], context: HandlerContext) -> HandlerResult:
    """PQ-05 (part a): Assess algorithm agility in configs and multi-algorithm tests."""
    ev = assess_agility(Path(context.local_path))
    evidence = {"agility": ev.to_dict()}

    if not ev.part_a_pass_candidate and ev.part_b_plan_docs:
        return HandlerResult(
            status=HandlerResultStatus.WARN,
            message=(
                "Migration plan documents found without runtime algorithm agility config/tests "
                "(part (a) incomplete)"
            ),
            evidence=evidence,
        )
    if ev.part_a_pass_candidate and not ev.part_b_plan_docs:
        return HandlerResult(
            status=HandlerResultStatus.WARN,
            message=(
                "Runtime algorithm agility signals found without a written PQC migration plan "
                "(part (b) missing)"
            ),
            evidence=evidence,
        )
    return HandlerResult(
        status=HandlerResultStatus.INCONCLUSIVE,
        message=(
            "Code agility analysis complete; forward to LLM/manual review for migration plan confirmation"
        ),
        evidence=evidence,
    )

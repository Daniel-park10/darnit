"""End-to-end corpus and cross-scenario audit tests for darnit-pqc."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from darnit.config.control_loader import load_controls_from_framework
from darnit.config.operator.loader import LoadedOperatorConfig
from darnit.config.operator.schema import OperatorConfig
from darnit.core import opengrep as core_opengrep
from darnit.sieve.models import CheckContext, LLMConsultationResponse, PassOutcome
from darnit.sieve.orchestrator import SieveOrchestrator
from darnit.tools.audit import _load_framework as load_fw
from darnit.tools.audit import format_results_markdown, run_sieve_audit


def _fake_opengrep_findings(findings: list[dict]):
    def _runner(target: Path, rules_dir: Path, timeout_s: int = 120):
        return core_opengrep.OpengrepResult(
            available=True,
            findings=findings,
            rule_errors=[],
            degraded_reason=None,
            binary_used="opengrep",
            version="1.6.0",
        )

    return _runner


def _unavailable_opengrep(target: Path, rules_dir: Path, timeout_s: int = 120):
    return core_opengrep.OpengrepResult(
        available=False,
        degraded_reason="opengrep/semgrep binary not installed on PATH",
    )


def _by_id(results: list[dict]) -> dict[str, dict]:
    return {r["id"]: r for r in results}


@pytest.mark.integration
def test_missing_opengrep_and_no_cbom_produces_incomplete_evidence_never_na(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "missing-tools"
    repo.mkdir()
    (repo / "app.py").write_text("import cryptography\n", encoding="utf-8")
    monkeypatch.setattr(core_opengrep, "run_opengrep", _unavailable_opengrep)

    results, summary = run_sieve_audit(
        owner="o", repo="r", local_path=str(repo), default_branch="main", framework_name="pqc"
    )
    by_id = _by_id(results)

    assert by_id["PQ-01"]["status"] == "WARN"
    assert by_id["PQ-01"].get("reason") == "incomplete_evidence"
    assert by_id["PQ-02"]["status"] == "WARN"
    assert by_id["PQ-02"].get("reason") == "incomplete_evidence"
    assert by_id["PQ-04"]["status"] == "N/A"
    assert by_id["PQ-03"]["status"] == "N/A"
    assert summary["WARN"] >= 2

    md = format_results_markdown("o", "r", results, summary, {1: False, 2: False, 3: False}, 3, framework_name="pqc")
    assert "`[incomplete_evidence]`" in md


@pytest.mark.integration
def test_classical_repo_findings_policy_dates_and_upstream_blocked_signing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "classical-app"
    (repo / ".github" / "workflows").mkdir(parents=True)
    (repo / ".github" / "workflows" / "release.yml").write_text(
        "jobs:\n  release:\n    steps:\n      - uses: sigstore/cosign-installer@v4\n      - run: cosign sign\n",
        encoding="utf-8",
    )
    (repo / "nginx.conf").write_text("ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519:prime256v1;\n", encoding="utf-8")
    (repo / "signer.py").write_text("rsa.generate_private_key(public_exponent=65537, key_size=2048)\n", encoding="utf-8")

    monkeypatch.setattr(
        core_opengrep,
        "run_opengrep",
        _fake_opengrep_findings(
            [
                {
                    "check_id": "darnit.pqc.python.rsa",
                    "path": str(repo / "signer.py"),
                    "start": {"line": 1},
                    "extra": {"lines": "rsa.generate_private_key(...)", "metadata": {"algorithm": "RSA", "role": "public-key", "hybrid_or_pq": False}},
                },
                {
                    "check_id": "darnit.pqc.python.ed25519-x25519",
                    "path": str(repo / "signer.py"),
                    "start": {"line": 2},
                    "extra": {"lines": "x25519.X25519PrivateKey.generate()", "metadata": {"algorithm": "X25519", "role": "key-establishment", "hybrid_or_pq": False}},
                },
            ]
        ),
    )

    # Default (2026 assessment vs 2030 target): PQ-02 is WARN, PQ-04 is FAIL, PQ-03 is WARN(upstream_blocked)
    results, _ = run_sieve_audit(owner="o", repo="r", local_path=str(repo), default_branch="main", framework_name="pqc")
    by_id = _by_id(results)
    assert by_id["PQ-01"]["status"] == "PASS"
    assert by_id["PQ-01"]["evidence"]["asset_count"] == 2
    assert by_id["PQ-02"]["status"] == "WARN"
    assert by_id["PQ-04"]["status"] == "FAIL"
    assert by_id["PQ-03"]["status"] == "WARN"
    assert by_id["PQ-03"].get("reason") == "upstream_blocked"

    # Compare 2030 vs 2035 target date under assessment_date=2032-06-01 via operator overrides
    op_2030 = LoadedOperatorConfig(
        config=OperatorConfig.model_validate(
            {
                "schema_version": 1,
                "controls": {
                    "PQ-02": {
                        "passes": [
                            {
                                "handler": "pqc_vulnerable_algorithms",
                                "target_date": "2030-12-31",
                                "assessment_date": "2032-06-01",
                            }
                        ]
                    }
                },
            }
        ),
        source="test",
        digest=None,
        permission_check="ok",
        strict=False,
    )
    res_2030, _ = run_sieve_audit(
        owner="o", repo="r", local_path=str(repo), default_branch="main", framework_name="pqc", operator_config=op_2030
    )
    assert _by_id(res_2030)["PQ-02"]["status"] == "FAIL"

    op_2035 = LoadedOperatorConfig(
        config=OperatorConfig.model_validate(
            {
                "schema_version": 1,
                "controls": {
                    "PQ-02": {
                        "passes": [
                            {
                                "handler": "pqc_vulnerable_algorithms",
                                "target_date": "2035-12-31",
                                "assessment_date": "2032-06-01",
                            }
                        ]
                    }
                },
            }
        ),
        source="test",
        digest=None,
        permission_check="ok",
        strict=False,
    )
    res_2035, _ = run_sieve_audit(
        owner="o", repo="r", local_path=str(repo), default_branch="main", framework_name="pqc", operator_config=op_2035
    )
    assert _by_id(res_2035)["PQ-02"]["status"] == "WARN"


@pytest.mark.integration
def test_pqc_ready_repo_and_pending_confirmation_flow(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "pqc-ready"
    (repo / ".github" / "workflows").mkdir(parents=True)
    (repo / "tests").mkdir()
    (repo / "cbom.json").write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "serialNumber": "urn:uuid:33333333-3333-3333-3333-333333333333",
                "version": 1,
                "components": [
                    {
                        "type": "cryptographic-asset",
                        "name": "ML-KEM-768",
                        "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "kem"}},
                        "evidence": {"occurrences": [{"location": "kem.go", "line": 10}]},
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    (repo / "go.mod").write_text("module example.com/pqc\n\ngo 1.24.0\n", encoding="utf-8")
    (repo / "server.go").write_text('package main\nimport "crypto/tls"\nvar cfg = &tls.Config{}\n', encoding="utf-8")
    (repo / ".github" / "workflows" / "verify-release.yml").write_text(
        "steps:\n  - run: cosign verify-blob --algorithm ml-dsa-65 release.tar.gz\n  # require_pq: true\n",
        encoding="utf-8",
    )
    (repo / "config.toml").write_text('signing_algorithm = "ML-DSA-65"\nkem = "X25519MLKEM768"\n', encoding="utf-8")
    (repo / "tests" / "test_algo_agility.py").write_text(
        'def test_algos():\n    for a in ("ml-dsa", "ml-kem", "ed25519"):\n        pass\n',
        encoding="utf-8",
    )
    (repo / "SECURITY.md").write_text("# Security\n\nOur post-quantum migration plan targets NIST IR 8547 ML-KEM.\n", encoding="utf-8")

    monkeypatch.setattr(core_opengrep, "run_opengrep", _fake_opengrep_findings([]))
    results, _ = run_sieve_audit(owner="o", repo="r", local_path=str(repo), default_branch="main", framework_name="pqc")
    by_id = _by_id(results)

    assert by_id["PQ-01"]["status"] == "PASS"
    assert by_id["PQ-02"]["status"] == "PASS"
    assert by_id["PQ-03"]["status"] == "PASS"
    assert by_id["PQ-04"]["status"] == "PASS"
    assert by_id["PQ-04"]["evidence"]["level"] == "enabled"
    assert by_id["PQ-05"]["status"] == "PENDING"
    assert by_id["PQ-05"]["pending"]["kind"] == "llm_judgment"

    # Positive LLM judgment converts PQ-05 into PENDING confirmation (PASS candidate), never auto-PASS
    fw = load_fw("pqc")
    pq05 = next(c for c in load_controls_from_framework(fw) if c.control_id == "PQ-05")
    orch = SieveOrchestrator(stop_on_llm=True)
    ctx = CheckContext(owner="o", repo="r", local_path=str(repo), default_branch="main", control_id="PQ-05")
    first = orch.verify(pq05, ctx)
    consultation = first.evidence["llm_consultation"]
    resp = LLMConsultationResponse(
        status=PassOutcome.PASS,
        confidence=0.95,
        reasoning="Both configurable algorithms and PQC migration plan verified.",
        evidence_cited=["post-quantum migration plan targets NIST IR 8547"],
        model="reviewer",
        model_version="1",
    )
    cand = orch.verify_with_llm_response(pq05, ctx, resp, consultation=consultation)
    assert cand.status == "PENDING"
    assert cand.pending == {"kind": "confirmation"}


@pytest.mark.integration
def test_edge_cases_no_crypto_hybrid_fallback_and_go_curve_downgrade(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Edge 1: Plain repo -> N/A for PQ-02, PQ-03, PQ-04
    plain = tmp_path / "plain"
    plain.mkdir()
    (plain / "hello.py").write_text("print('hello')\n", encoding="utf-8")
    monkeypatch.setattr(core_opengrep, "run_opengrep", _fake_opengrep_findings([]))
    plain_res, _ = run_sieve_audit(
        owner="o", repo="r", local_path=str(plain), default_branch="main", framework_name="pqc"
    )
    p_map = _by_id(plain_res)
    assert p_map["PQ-01"]["status"] == "PASS"
    assert p_map["PQ-02"]["status"] == "N/A"
    assert p_map["PQ-03"]["status"] == "N/A"
    assert p_map["PQ-04"]["status"] == "N/A"

    # Edge 2: Go 1.24 with CurvePreferences overriding away PQ + verifier accepting classical fallback
    downgraded = tmp_path / "downgraded"
    (downgraded / ".github" / "workflows").mkdir(parents=True)
    (downgraded / "go.mod").write_text("module x\n\ngo 1.24\n", encoding="utf-8")
    (downgraded / "tls.go").write_text(
        'package main\nimport "crypto/tls"\nvar c = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}\n',
        encoding="utf-8",
    )
    (downgraded / ".github" / "workflows" / "release.yml").write_text(
        "# ML-DSA with classical fallback enabled\naccept_classical = true\n",
        encoding="utf-8",
    )
    d_res, _ = run_sieve_audit(
        owner="o", repo="r", local_path=str(downgraded), default_branch="main", framework_name="pqc"
    )
    d_map = _by_id(d_res)
    assert d_map["PQ-04"]["status"] == "FAIL"
    assert d_map["PQ-04"]["evidence"]["level"] == "classical_only"
    assert d_map["PQ-03"]["status"] == "FAIL"

    # Edge 3: Plan without agility -> WARN; agility without plan -> WARN
    plan_only = tmp_path / "plan-only"
    plan_only.mkdir()
    (plan_only / "SECURITY.md").write_text("Our post-quantum migration plan will move to ML-KEM.", encoding="utf-8")
    po_res, _ = run_sieve_audit(
        owner="o", repo="r", local_path=str(plan_only), default_branch="main", framework_name="pqc"
    )
    assert _by_id(po_res)["PQ-05"]["status"] == "WARN"

    agility_only = tmp_path / "agility-only"
    (agility_only / "tests").mkdir(parents=True)
    (agility_only / "config.toml").write_text('kem = "x25519"\n', encoding="utf-8")
    (agility_only / "tests" / "test_kems.py").write_text('algos = ["x25519", "ml-kem"]\n', encoding="utf-8")
    ao_res, _ = run_sieve_audit(
        owner="o", repo="r", local_path=str(agility_only), default_branch="main", framework_name="pqc"
    )
    assert _by_id(ao_res)["PQ-05"]["status"] == "WARN"

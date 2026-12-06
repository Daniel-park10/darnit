# SPDX-License-Identifier: Apache-2.0
"""Tests for PQ-01 inventory handler, Opengrep runner, and real Opengrep scans."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest
from darnit_pqc import opengrep as pqc_opengrep
from darnit_pqc.inventory import build_crypto_inventory

from darnit.tools.audit import run_sieve_audit


def _unavailable_opengrep(target: Path, rules_dir: Path, timeout_s: int = 120):
    return pqc_opengrep.OpengrepResult(
        available=False,
        degraded_reason="opengrep/semgrep binary not installed on PATH",
    )


def _fake_opengrep_findings(findings: list[dict]):
    def _runner(target: Path, rules_dir: Path, timeout_s: int = 120):
        return pqc_opengrep.OpengrepResult(
            available=True,
            findings=findings,
            rule_errors=[],
            degraded_reason=None,
            binary_used="opengrep",
            version="2.1.0",
        )

    return _runner


@pytest.mark.unit
def test_opengrep_runner_handles_missing_errors_timeout_and_check_id(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(pqc_opengrep.shutil, "which", lambda name: None)
    missing = pqc_opengrep.run_opengrep(tmp_path, tmp_path)
    assert missing.available is False
    assert "not installed" in (missing.degraded_reason or "")

    assert (
        pqc_opengrep.clean_check_id("home.user..venv.darnit_pqc.opengrep_rules.darnit.pqc.python.rsa")
        == "darnit.pqc.python.rsa"
    )

    monkeypatch.setattr(pqc_opengrep.shutil, "which", lambda name: "/usr/bin/opengrep" if name == "opengrep" else None)

    def _timeout_run(*args, **kwargs):
        cmd = args[0]
        if "--version" in cmd:
            return subprocess.CompletedProcess(cmd, 0, stdout="2.1.0\n", stderr="")
        raise subprocess.TimeoutExpired(cmd, timeout=10)

    monkeypatch.setattr(pqc_opengrep.subprocess, "run", _timeout_run)
    timed_out = pqc_opengrep.run_opengrep(tmp_path, tmp_path, timeout_s=10)
    assert timed_out.available is True
    assert "timed out" in (timed_out.degraded_reason or "")

    def _rule_err_run(*args, **kwargs):
        cmd = args[0]
        if "--version" in cmd:
            return subprocess.CompletedProcess(cmd, 0, stdout="2.1.0\n", stderr="")
        return subprocess.CompletedProcess(
            cmd, 0, stdout='{"results": [], "errors": [{"type": "RuleError", "message": "bad"}]}', stderr=""
        )

    monkeypatch.setattr(pqc_opengrep.subprocess, "run", _rule_err_run)
    errored = pqc_opengrep.run_opengrep(tmp_path, tmp_path)
    assert errored.available is True
    assert len(errored.rule_errors) == 1
    assert "rule-schema error" in (errored.degraded_reason or "")


@pytest.mark.integration
def test_missing_tools_returns_warn_with_incomplete_evidence_in_evidence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "missing-tools"
    repo.mkdir()
    (repo / "app.py").write_text("import cryptography\n", encoding="utf-8")
    monkeypatch.setattr(pqc_opengrep, "run_opengrep", _unavailable_opengrep)

    results, summary = run_sieve_audit(
        owner="o", repo="r", local_path=str(repo), default_branch="main", framework_name="pqc"
    )
    assert len(results) == 1
    pq01 = results[0]
    assert pq01["id"] == "PQ-01"
    assert pq01["status"] == "WARN"
    assert pq01["evidence"]["reason"] == "incomplete_evidence"
    assert pq01["evidence"]["coverage"]["sources"] == []
    assert summary["WARN"] == 1


@pytest.mark.integration
def test_unruled_languages_report_incomplete_evidence_honestly(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = tmp_path / "ruby-app"
    repo.mkdir()
    (repo / "crypto.rb").write_text("OpenSSL::PKey::RSA.new(2048)\n", encoding="utf-8")
    monkeypatch.setattr(pqc_opengrep, "run_opengrep", _fake_opengrep_findings([]))

    results, _ = run_sieve_audit(owner="o", repo="r", local_path=str(repo), default_branch="main", framework_name="pqc")
    pq01 = results[0]
    assert pq01["status"] == "WARN"
    assert pq01["evidence"]["reason"] == "incomplete_evidence"
    assert pq01["evidence"]["coverage"]["languages"] == ["ruby"]
    assert pq01["evidence"]["coverage"]["covered_languages"] == []
    assert pq01["evidence"]["coverage"]["coverage_ratio"] == 0.0


@pytest.mark.unit
def test_snippet_refinement_avoids_false_substring_match(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = tmp_path / "snippet-test"
    repo.mkdir()
    (repo / "signer.js").write_text('crypto.createSign(parseAlgorithm("SHA256"))\n', encoding="utf-8")
    monkeypatch.setattr(
        pqc_opengrep,
        "run_opengrep",
        _fake_opengrep_findings(
            [
                {
                    "check_id": "tmp.opengrep_rules.darnit.pqc.java.jca",
                    "path": str(repo / "Sign.java"),
                    "start": {"line": 4},
                    "extra": {
                        "lines": "Signature.getInstance(parseAlgorithm())",
                        "metadata": {"algorithm": "ECDSA", "role": "signature", "hybrid_or_pq": False},
                    },
                }
            ]
        ),
    )
    inv = build_crypto_inventory(repo)
    assert len(inv.assets) == 1
    # Must NOT match "rsa" inside "parseAlgorithm"
    assert inv.assets[0].canonical_name == "ECDSA"
    assert inv.assets[0].rule_id == "darnit.pqc.java.jca"


@pytest.mark.skipif(pqc_opengrep.detect_binary() is None, reason="opengrep/semgrep binary not installed")
@pytest.mark.integration
def test_real_opengrep_scans_multilang_crypto_fixture(tmp_path: Path) -> None:
    repo = tmp_path / "polyglot-crypto"
    repo.mkdir()
    (repo / "py_crypto.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import rsa, ec, ed25519\n"
        "k1 = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
        "k2 = ec.generate_private_key(ec.SECP256R1())\n"
        "k3 = ed25519.Ed25519PrivateKey.generate()\n"
        "k4 = oqs.KeyEncapsulation('ML-KEM-768')\n",
        encoding="utf-8",
    )
    (repo / "go_crypto.go").write_text(
        "package main\n"
        'import ("crypto/rsa"; "crypto/mlkem"; "crypto/rand")\n'
        "func main() {\n"
        "  _, _ = rsa.GenerateKey(rand.Reader, 2048)\n"
        "  _, _ = mlkem.GenerateKey768()\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "node_crypto.js").write_text(
        'const crypto = require("crypto");\ncrypto.generateKeyPairSync("x25519");\n',
        encoding="utf-8",
    )
    (repo / "Sign.java").write_text(
        "import java.security.*;\n"
        'class Sign { void run() throws Exception { Signature.getInstance("SHA256withECDSA"); } }\n',
        encoding="utf-8",
    )
    (repo / "tls.c").write_text(
        '#include <openssl/evp.h>\nvoid f() { EVP_PKEY_Q_keygen(NULL, NULL, "ML-KEM-768"); }\n',
        encoding="utf-8",
    )

    results, _ = run_sieve_audit(owner="o", repo="r", local_path=str(repo), default_branch="main", framework_name="pqc")
    pq01 = results[0]
    assert pq01["status"] == "PASS"
    cov = pq01["evidence"]["coverage"]
    assert cov["opengrep_available"] is True
    assert cov["opengrep_degraded_reason"] is None
    assert cov["files_scanned"] == 5
    assert cov["coverage_ratio"] == 1.0
    names = {a["canonical_name"] for a in pq01["evidence"]["inventory"]["assets"]}
    assert {"RSA", "ECDSA", "Ed25519", "ML-KEM-768", "X25519"}.issubset(names)

"""Tests for NIST IR 8547 transition policy evaluation and date cutoffs."""

from __future__ import annotations

from datetime import date

import pytest
from darnit_pqc.policy import TransitionPolicy, evaluate_algorithm, normalize_algorithm


@pytest.mark.unit
@pytest.mark.parametrize(
    ("raw", "expected_name", "expected_cat"),
    [
        ("rsa", "RSA", "vulnerable_asymmetric"),
        ("RSA-PSS", "RSA-PSS", "vulnerable_asymmetric"),
        ("dsa", "DSA", "vulnerable_asymmetric"),
        ("ECDSA", "ECDSA", "vulnerable_asymmetric"),
        ("ECDH", "ECDH", "vulnerable_asymmetric"),
        ("Ed25519", "Ed25519", "vulnerable_asymmetric"),
        ("x25519", "X25519", "vulnerable_asymmetric"),
        ("ML-KEM-768", "ML-KEM-768", "pq_or_hybrid"),
        ("X25519MLKEM768", "X25519MLKEM768", "pq_or_hybrid"),
        ("ML-DSA-65", "ML-DSA-65", "pq_or_hybrid"),
        ("SLH-DSA", "SLH-DSA", "pq_or_hybrid"),
        ("AES-256-GCM", "AES-256-GCM", "symmetric_or_hash"),
        ("SHA-256", "SHA-256", "symmetric_or_hash"),
    ],
)
def test_algorithm_normalization(raw: str, expected_name: str, expected_cat: str) -> None:
    canonical, _, category, _ = normalize_algorithm(raw)
    assert canonical == expected_name
    assert category == expected_cat


@pytest.mark.unit
def test_same_evidence_differs_for_2030_vs_2035_target_dates() -> None:
    policy_2030 = TransitionPolicy.from_config({"target_date": "2030-12-31", "assessment_date": "2032-01-15"})
    policy_2035 = TransitionPolicy.from_config({"target_date": "2035-12-31", "assessment_date": "2032-01-15"})

    assert policy_2030.target_date == date(2030, 12, 31)
    assert policy_2035.target_date == date(2035, 12, 31)

    for algo in ("RSA", "DSA", "ECDSA", "ECDH", "EdDSA", "X25519"):
        v_2030, _ = evaluate_algorithm(algo, policy_2030)
        v_2035, _ = evaluate_algorithm(algo, policy_2035)
        assert v_2030 == "fail"
        assert v_2035 == "warn"


@pytest.mark.unit
def test_hybrid_path_allows_pass_when_enabled() -> None:
    policy = TransitionPolicy.from_config({"target_date": "2030-12-31", "assessment_date": "2036-01-01"})
    verdict, _ = evaluate_algorithm("X25519", policy, has_hybrid_or_pq_path=True)
    assert verdict == "pass"

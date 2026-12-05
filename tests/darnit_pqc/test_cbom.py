"""Tests for CycloneDX 1.6 CBOM generation, validation, merging, and MCP export tool."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from darnit_pqc.cbom import (
    CryptoAsset,
    CryptoInventory,
    InventoryCoverage,
    build_cbom_1_6,
    load_external_cbom,
    merge_cbom,
    validate_cbom_1_6,
)
from darnit_pqc.tools import export_pqc_cbom


@pytest.mark.unit
def test_build_validate_and_merge_cbom_1_6() -> None:
    inventory = CryptoInventory(
        assets=(
            CryptoAsset(
                algorithm="RSA",
                canonical_name="RSA",
                category="vulnerable_asymmetric",
                role="public-key",
                oid="1.2.840.113549.1.1.1",
                file="src/auth.py",
                line=12,
                source="opengrep",
                rule_id="darnit.pqc.python.rsa",
            ),
            CryptoAsset(
                algorithm="ML-KEM-768",
                canonical_name="ML-KEM-768",
                category="pq_or_hybrid",
                role="kem",
                oid="2.16.840.1.101.3.4.4.2",
                file="src/kem.go",
                line=8,
                source="opengrep",
                has_hybrid_or_pq_path=True,
            ),
        ),
        coverage=InventoryCoverage(
            files_total=5,
            files_scanned=2,
            languages=("go", "python"),
            sources=("opengrep",),
            coverage_ratio=1.0,
            opengrep_available=True,
        ),
    )

    cbom = build_cbom_1_6(inventory, repo_name="example/repo")
    assert validate_cbom_1_6(cbom) == []
    assert cbom["specVersion"] == "1.6"
    assert cbom["bomFormat"] == "CycloneDX"
    assert len(cbom["components"]) == 2
    assert all(c["type"] == "cryptographic-asset" for c in cbom["components"])

    software_bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:11111111-1111-1111-1111-111111111111",
        "version": 1,
        "metadata": {"component": {"type": "application", "name": "example/repo"}},
        "components": [{"type": "library", "bom-ref": "pkg:pypi/requests@2.32.0", "name": "requests"}],
    }
    merged = merge_cbom(software_bom, cbom)
    assert validate_cbom_1_6(merged) == []
    assert merged["version"] == 2
    assert merged["components"][0]["name"] == "requests"
    assert len(merged["components"]) == 3

    # Merging again deduplicates identical cryptographic-asset bom-refs
    merged_twice = merge_cbom(merged, cbom)
    assert len(merged_twice["components"]) == 3


@pytest.mark.unit
def test_export_pqc_cbom_roundtrip_and_path_containment(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    seed_cbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:22222222-2222-2222-2222-222222222222",
        "version": 1,
        "components": [
            {
                "type": "cryptographic-asset",
                "bom-ref": "asset-ed25519",
                "name": "Ed25519",
                "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "signature"}},
                "evidence": {"occurrences": [{"location": "signer.py", "line": 44}]},
            }
        ],
    }
    (repo / "cbom.json").write_text(json.dumps(seed_cbom), encoding="utf-8")

    assets, errs = load_external_cbom(repo / "cbom.json", "cbom.json")
    assert errs == []
    assert len(assets) == 1
    assert assets[0].canonical_name == "Ed25519"
    assert assets[0].source == "cbom:cbom.json"

    out_text = export_pqc_cbom(
        local_path=str(repo),
        owner="example",
        repo="repo",
        output_path="out/generated-cbom.json",
    )
    out_doc = json.loads(out_text)
    assert validate_cbom_1_6(out_doc) == []
    assert (repo / "out" / "generated-cbom.json").is_file()

    with pytest.raises(Exception):
        export_pqc_cbom(local_path=str(repo), output_path="../escape.json")

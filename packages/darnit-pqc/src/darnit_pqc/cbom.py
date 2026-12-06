# SPDX-License-Identifier: Apache-2.0
"""Normalized PQC asset inventory models and CycloneDX 1.6 CBOM helpers."""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .catalog import (
    VALID_CYCLONEDX_PRIMITIVES,
    CycloneDXPrimitive,
    coerce_cyclonedx_primitive,
    normalize_algorithm,
)

CYCLONEDX_SCHEMA_URL = "http://cyclonedx.org/schema/bom-1.6.schema.json"
CYCLONEDX_SPEC_VERSION = "1.6"


@dataclass(frozen=True)
class CryptoAsset:
    """Normalized cryptographic asset entry with provenance back to its source."""

    algorithm: str
    canonical_name: str
    category: str
    primitive: CycloneDXPrimitive
    oid: str | None
    file: str
    line: int
    source: str
    rule_id: str | None = None
    has_hybrid_or_pq_path: bool = False
    nist_quantum_security_level: int | None = None
    snippet: str = ""

    def bom_ref(self) -> str:
        """Stable deterministic identifier for CycloneDX component deduplication."""
        payload = f"{self.canonical_name}|{self.file}|{self.line}|{self.source}"
        digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]
        return f"pqc-asset-{digest}"

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["bom_ref"] = self.bom_ref()
        return data


@dataclass(frozen=True)
class InventoryCoverage:
    """Coverage telemetry recorded alongside the inventory for PQ-01."""

    files_total: int
    source_files_total: int
    files_scanned: int
    languages: tuple[str, ...]
    covered_languages: tuple[str, ...]
    sources: tuple[str, ...]
    coverage_ratio: float
    opengrep_available: bool
    opengrep_degraded_reason: str | None = None
    external_cboms: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "files_total": self.files_total,
            "source_files_total": self.source_files_total,
            "files_scanned": self.files_scanned,
            "languages": list(self.languages),
            "covered_languages": list(self.covered_languages),
            "sources": list(self.sources),
            "coverage_ratio": self.coverage_ratio,
            "opengrep_available": self.opengrep_available,
            "opengrep_degraded_reason": self.opengrep_degraded_reason,
            "external_cboms": list(self.external_cboms),
        }


@dataclass(frozen=True)
class CryptoInventory:
    """Aggregated cryptographic asset inventory and coverage metadata."""

    assets: tuple[CryptoAsset, ...]
    coverage: InventoryCoverage
    errors: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        return {
            "assets": [a.to_dict() for a in self.assets],
            "coverage": self.coverage.to_dict(),
            "errors": list(self.errors),
        }


def load_external_cbom(path: Path, rel_label: str) -> tuple[list[CryptoAsset], list[str]]:
    """Parse ``cryptographic-asset`` components from a CycloneDX CBOM JSON file."""
    try:
        payload = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return [], [f"Failed to parse external CBOM {rel_label}: {exc}"]

    if not isinstance(payload, dict) or payload.get("bomFormat") != "CycloneDX":
        return [], [f"{rel_label} is not a CycloneDX JSON document"]

    assets: list[CryptoAsset] = []
    for comp in payload.get("components") or []:
        if not isinstance(comp, dict) or comp.get("type") != "cryptographic-asset":
            continue
        raw_name = str(comp.get("name") or "").strip()
        if not raw_name:
            continue

        crypto_props = comp.get("cryptoProperties") or {}
        algo_props = crypto_props.get("algorithmProperties") or {}
        raw_primitive = str(algo_props.get("primitive") or "").strip()
        oid = crypto_props.get("oid")
        spec = normalize_algorithm(raw_name)
        primitive = spec.primitive if spec.primitive != "unknown" else coerce_cyclonedx_primitive(raw_primitive)
        sec_level = algo_props.get("nistQuantumSecurityLevel")
        if sec_level is None:
            sec_level = spec.nist_quantum_security_level

        occurrences = (comp.get("evidence") or {}).get("occurrences") or []
        if not occurrences:
            occurrences = [{"location": rel_label, "line": 0}]
        for occ in occurrences:
            if not isinstance(occ, dict):
                continue
            loc = str(occ.get("location") or rel_label)
            line = int(occ.get("line") or 0)
            assets.append(
                CryptoAsset(
                    algorithm=raw_name,
                    canonical_name=spec.canonical_name,
                    category=spec.category,
                    primitive=primitive,
                    oid=str(oid) if oid else spec.oid,
                    file=loc,
                    line=line,
                    source=f"cbom:{rel_label}",
                    rule_id=comp.get("bom-ref"),
                    has_hybrid_or_pq_path=(spec.category == "pq_or_hybrid"),
                    nist_quantum_security_level=(int(sec_level) if isinstance(sec_level, int) else None),
                )
            )
    return assets, []


def _asset_to_component(asset: CryptoAsset) -> dict[str, Any]:
    algo_props: dict[str, Any] = {
        "primitive": coerce_cyclonedx_primitive(asset.primitive),
    }
    if asset.nist_quantum_security_level is not None:
        algo_props["nistQuantumSecurityLevel"] = asset.nist_quantum_security_level
    elif asset.category == "pq_or_hybrid":
        algo_props["nistQuantumSecurityLevel"] = 1

    crypto_props: dict[str, Any] = {
        "assetType": "algorithm",
        "algorithmProperties": algo_props,
    }
    if asset.oid:
        crypto_props["oid"] = asset.oid

    occurrence: dict[str, Any] = {"location": asset.file}
    if asset.line > 0:
        occurrence["line"] = asset.line

    props = [
        {"name": "darnit:pqc:source", "value": asset.source},
        {"name": "darnit:pqc:category", "value": asset.category},
    ]
    if asset.rule_id:
        props.append({"name": "darnit:pqc:rule_id", "value": asset.rule_id})
    if asset.has_hybrid_or_pq_path:
        props.append({"name": "darnit:pqc:hybrid_or_pq_path", "value": "true"})

    return {
        "type": "cryptographic-asset",
        "bom-ref": asset.bom_ref(),
        "name": asset.canonical_name,
        "cryptoProperties": crypto_props,
        "evidence": {"occurrences": [occurrence]},
        "properties": props,
    }


def build_cbom_1_6(
    inventory: CryptoInventory,
    *,
    repo_name: str,
    version: int = 1,
) -> dict[str, Any]:
    """Serialize a :class:`CryptoInventory` as a CycloneDX 1.6 CBOM dictionary."""
    cov = inventory.coverage
    serial_seed = hashlib.sha256(f"{repo_name}:{cov.files_scanned}:{len(inventory.assets)}".encode()).digest()
    serial = f"urn:uuid:{uuid.UUID(bytes=serial_seed[:16])}"
    components = [_asset_to_component(asset) for asset in inventory.assets]

    return {
        "$schema": CYCLONEDX_SCHEMA_URL,
        "bomFormat": "CycloneDX",
        "specVersion": CYCLONEDX_SPEC_VERSION,
        "serialNumber": serial,
        "version": version,
        "metadata": {
            "timestamp": datetime.now(tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "darnit-pqc",
                        "version": "0.1.0",
                    }
                ]
            },
            "component": {
                "type": "application",
                "name": repo_name,
            },
            "properties": [
                {"name": "darnit:pqc:coverage:files_total", "value": str(cov.files_total)},
                {"name": "darnit:pqc:coverage:source_files_total", "value": str(cov.source_files_total)},
                {"name": "darnit:pqc:coverage:files_scanned", "value": str(cov.files_scanned)},
                {"name": "darnit:pqc:coverage:ratio", "value": f"{cov.coverage_ratio:.4f}"},
                {"name": "darnit:pqc:coverage:languages", "value": ",".join(cov.languages)},
                {"name": "darnit:pqc:coverage:covered_languages", "value": ",".join(cov.covered_languages)},
                {"name": "darnit:pqc:coverage:sources", "value": ",".join(cov.sources)},
            ],
        },
        "components": components,
    }


def merge_cbom(existing_bom: dict[str, Any], new_cbom: dict[str, Any]) -> dict[str, Any]:
    """Merge generated ``cryptographic-asset`` components into an existing CycloneDX BOM."""
    merged: dict[str, Any] = json.loads(json.dumps(existing_bom))
    merged.setdefault("$schema", CYCLONEDX_SCHEMA_URL)
    merged["bomFormat"] = "CycloneDX"
    merged["specVersion"] = CYCLONEDX_SPEC_VERSION
    if "version" in merged and isinstance(merged["version"], int):
        merged["version"] += 1
    else:
        merged["version"] = 1

    existing_components = list(merged.get("components") or [])
    by_key: dict[tuple[str, str], int] = {}
    for idx, comp in enumerate(existing_components):
        if isinstance(comp, dict) and comp.get("type") == "cryptographic-asset":
            ref = str(comp.get("bom-ref") or "")
            name = str(comp.get("name") or "")
            by_key[(ref, name)] = idx

    for comp in new_cbom.get("components") or []:
        key = (str(comp.get("bom-ref") or ""), str(comp.get("name") or ""))
        if key in by_key:
            existing_components[by_key[key]] = comp
        else:
            existing_components.append(comp)
            by_key[key] = len(existing_components) - 1

    merged["components"] = existing_components
    metadata = dict(merged.get("metadata") or {})
    props = [
        p
        for p in (metadata.get("properties") or [])
        if not (isinstance(p, dict) and str(p.get("name", "")).startswith("darnit:pqc:coverage:"))
    ]
    props.extend((new_cbom.get("metadata") or {}).get("properties") or [])
    metadata["properties"] = props
    merged["metadata"] = metadata
    return merged


def validate_cbom_1_6(bom: dict[str, Any]) -> list[str]:
    """Validate essential CycloneDX 1.6 CBOM structural requirements."""
    errors: list[str] = []
    if bom.get("bomFormat") != "CycloneDX":
        errors.append("bomFormat must equal 'CycloneDX'")
    if bom.get("specVersion") != "1.6":
        errors.append(f"specVersion must equal '1.6', got {bom.get('specVersion')!r}")
    if not str(bom.get("serialNumber") or "").startswith("urn:uuid:"):
        errors.append("serialNumber must be a urn:uuid URN")
    if not isinstance(bom.get("version"), int) or bom["version"] < 1:
        errors.append("version must be a positive integer")
    components = bom.get("components")
    if not isinstance(components, list):
        errors.append("components must be a list")
        return errors

    for idx, comp in enumerate(components):
        if not isinstance(comp, dict):
            errors.append(f"component[{idx}] must be an object")
            continue
        if comp.get("type") == "cryptographic-asset":
            if not comp.get("name"):
                errors.append(f"component[{idx}] missing name")
            crypto = comp.get("cryptoProperties")
            if not isinstance(crypto, dict) or not crypto.get("assetType"):
                errors.append(f"component[{idx}] cryptographic-asset missing cryptoProperties.assetType")
                continue
            algo_props = crypto.get("algorithmProperties")
            if isinstance(algo_props, dict) and "primitive" in algo_props:
                prim = algo_props["primitive"]
                if prim not in VALID_CYCLONEDX_PRIMITIVES:
                    errors.append(f"component[{idx}] invalid primitive {prim!r}")
    return errors


__all__ = [
    "CYCLONEDX_SCHEMA_URL",
    "CYCLONEDX_SPEC_VERSION",
    "CryptoAsset",
    "CryptoInventory",
    "InventoryCoverage",
    "build_cbom_1_6",
    "load_external_cbom",
    "merge_cbom",
    "validate_cbom_1_6",
]

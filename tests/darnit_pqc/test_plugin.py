"""Tests for darnit-pqc plugin discovery, handler registration, and TOML contract."""

from __future__ import annotations

from importlib.metadata import entry_points

import pytest
from darnit_pqc import PQCImplementation, get_framework_path, register

from darnit.config.control_loader import load_controls_from_framework
from darnit.config.merger import load_framework_by_name
from darnit.config.operator.loader import LoadedOperatorConfig
from darnit.config.operator.schema import OperatorConfig
from darnit.core.discovery import (
    discover_implementations,
    register_implementation_handlers,
    set_allowed_plugins,
)
from darnit.core.plugin import ComplianceImplementation
from darnit.sieve.handler_registry import get_sieve_handler_registry
from darnit.tools.audit import run_sieve_audit


@pytest.mark.unit
def test_protocol_conformance_and_entry_points() -> None:
    impl = register()
    assert isinstance(impl, PQCImplementation)
    assert isinstance(impl, ComplianceImplementation)
    assert impl.name == "pqc"
    assert get_framework_path().is_file()

    impl_eps = [ep for ep in entry_points(group="darnit.implementations") if ep.name == "pqc"]
    fw_eps = [ep for ep in entry_points(group="darnit.frameworks") if ep.name == "pqc"]
    assert len(impl_eps) == 1
    assert len(fw_eps) == 1


@pytest.mark.unit
def test_registers_all_pqc_handlers_and_validates_toml() -> None:
    assert register_implementation_handlers("pqc") is True
    sieve_reg = get_sieve_handler_registry()
    for name in (
        "pqc_inventory",
        "pqc_vulnerable_algorithms",
        "pqc_signing_chain",
        "pqc_transport",
        "pqc_agility_code",
    ):
        assert sieve_reg.get(name) is not None, name

    fw = load_framework_by_name("pqc")
    assert fw.metadata.name == "pqc"
    controls = load_controls_from_framework(fw)
    assert [c.control_id for c in controls] == ["PQ-01", "PQ-02", "PQ-04", "PQ-05", "PQ-03"]


@pytest.mark.unit
def test_operator_allow_list_blocks_pqc_when_excluded(tmp_path) -> None:
    discover_implementations()
    set_allowed_plugins(["hello"])
    try:
        operator = OperatorConfig.model_validate({"schema_version": 1, "plugins": {"allowed": ["hello"]}})
        loaded = LoadedOperatorConfig(
            config=operator, source="test", digest=None, permission_check="ok", strict=False
        )
        with pytest.raises(ValueError, match="pqc"):
            run_sieve_audit(
                owner="o",
                repo="r",
                local_path=str(tmp_path),
                default_branch="main",
                framework_name="pqc",
                operator_config=loaded,
            )
    finally:
        set_allowed_plugins(None)

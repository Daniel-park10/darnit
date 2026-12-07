"""Comprehensive tests for #414 extractor, #415 taxonomy, and #416 Layer 1/2 heuristics."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
from darnit_amber.extractor import extract_signals
from darnit_amber.handlers import (
    repro_bit_for_bit_handler,
    repro_deps_pinned_handler,
    repro_execution_determinism_handler,
    repro_workflow_lineage_handler,
)
from darnit_amber.taxonomy import ReproLayer, Tightness, resolve_repro_target

from darnit.sieve.handler_registry import HandlerContext, HandlerResultStatus


def _write(root: Path, files: dict[str, str]) -> Path:
    for rel, content in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    return root


def _ctx(root: Path, project_context: dict | None = None) -> HandlerContext:
    return HandlerContext(
        local_path=str(root),
        owner="org",
        repo="repo",
        default_branch="main",
        control_id="RE-02.03",
        project_context=project_context or {},
        gathered_evidence={},
        dependency_results={},
    )


def _nb(cells: list[dict], *, metadata: dict | None = None) -> str:
    return json.dumps(
        {
            "cells": cells,
            "metadata": metadata or {},
            "nbformat": 4,
            "nbformat_minor": 5,
        }
    )


def _code_cell(src: str, *, execution_count: int | None = 1) -> dict:
    return {
        "cell_type": "code",
        "execution_count": execution_count,
        "metadata": {},
        "outputs": [],
        "source": src,
    }


def _md_cell(src: str) -> dict:
    return {"cell_type": "markdown", "metadata": {}, "source": src}


class TestStandaloneArchitecture:
    """#414: extractor and taxonomy stay free of darnit core runtime coupling."""

    def test_extractor_and_taxonomy_have_no_darnit_core_imports(self) -> None:
        from darnit_amber import extractor, taxonomy

        for mod in (extractor, taxonomy):
            source = Path(mod.__file__).read_text(encoding="utf-8")
            assert "from darnit." not in source
            assert "import darnit" not in source


class TestTaxonomyResolution:
    """#415: (layer, tightness) target resolution and applicability."""

    def test_defaults_when_unconfigured(self) -> None:
        target = resolve_repro_target()
        assert ReproLayer.BUILD in target.layers
        assert ReproLayer.EXECUTION in target.layers
        assert target.tightness is Tightness.WITHIN_TOLERANCE
        assert target.source == "default"

    def test_project_context_and_step_config_precedence(self) -> None:
        target = resolve_repro_target(
            {"reproducibility": {"layers": ["layer2"], "tightness": "within-tolerance"}},
            {"tightness": "bit-for-bit"},
        )
        assert target.layers == frozenset({ReproLayer.EXECUTION})
        assert target.tightness is Tightness.BIT_FOR_BIT
        assert target.source == "step_config"
        assert target.applies_to(ReproLayer.EXECUTION, Tightness.BIT_FOR_BIT)
        assert not target.applies_to(ReproLayer.BUILD, Tightness.RUNS_TO_COMPLETION)


class TestLayer1EcosystemAndBuildFlags:
    """#416 Layer 1 gaps: R, Julia, Rust toolchain, Binder, Makefile repro flags."""

    def test_r_renv_lock_and_julia_manifest_detected(self, tmp_path: Path) -> None:
        repo = _write(
            tmp_path,
            {
                "renv.lock": json.dumps({"R": {"Version": "4.3.2"}, "Packages": {"dplyr": {"Version": "1.1.4"}}}),
                "Manifest.toml": 'julia_version = "1.10.2"\n[deps]\n',
                "Project.toml": '[deps]\nDataFrames = "a93c6f00-e57d-5684-b7b6-d8193f3e46c0"\n',
            },
        )
        report = extract_signals(repo)
        ids = {s.signal_id for s in report.signals}
        assert "l1.lockfile.renv" in ids
        assert "l1.lockfile.julia_manifest" in ids
        assert "l1.manifest.julia_unpinned" not in ids

        res = repro_deps_pinned_handler({}, _ctx(repo))
        assert res.status is HandlerResultStatus.PASS

    def test_julia_project_without_manifest_fails_deps_pinned(self, tmp_path: Path) -> None:
        repo = _write(
            tmp_path,
            {"Project.toml": '[deps]\nDataFrames = "a93c6f00-e57d-5684-b7b6-d8193f3e46c0"\n'},
        )
        res = repro_deps_pinned_handler({}, _ctx(repo))
        assert res.status is HandlerResultStatus.FAIL
        assert "Project.toml" in res.message

    def test_rust_toolchain_floating_vs_pinned(self, tmp_path: Path) -> None:
        floating = _write(tmp_path / "f", {"rust-toolchain.toml": '[toolchain]\nchannel = "stable"\n'})
        pinned = _write(tmp_path / "p", {"rust-toolchain.toml": '[toolchain]\nchannel = "1.78.0"\n'})
        assert "l1.toolchain.rust_floating" in {s.signal_id for s in extract_signals(floating).signals}
        assert "l1.toolchain.rust_pinned" in {s.signal_id for s in extract_signals(pinned).signals}

    def test_makefile_repro_flags_surfaced_without_crashing_clean_comments(self, tmp_path: Path) -> None:
        repo = _write(
            tmp_path,
            {
                "Makefile": (
                    "# comment: gcc -march=native should not flag\n"
                    "CFLAGS := -O2 -ffile-prefix-map=$(PWD)=. -Wl,--build-id=none\n"
                    "export SOURCE_DATE_EPOCH ?= 1700000000\n"
                )
            },
        )
        report = extract_signals(repo)
        ids = {s.signal_id for s in report.signals}
        assert "l1.build.prefix_map" in ids
        assert "l1.build.build_id_none" in ids
        assert "l1.build.source_date_epoch" in ids
        assert "l1.build.march_native" not in ids

        res = repro_bit_for_bit_handler({}, _ctx(repo))
        assert res.status is HandlerResultStatus.INCONCLUSIVE
        assert any("-ffile-prefix-map" in sig for sig in res.evidence["reproducibility_signals"])


class TestLayer2ExecutionAndNotebooks:
    """#416 Layer 2 AST/Notebook RNG, determinism flags, workflows, and edge cases."""

    def test_seeded_python_ast_with_comments_stays_inconclusive(self, tmp_path: Path) -> None:
        repo = _write(
            tmp_path,
            {
                "train.py": (
                    "import numpy as np\n"
                    "import torch\n"
                    "# torch.use_deterministic_algorithms(False)\n"
                    "# random.seed(time.time())\n"
                    "rng = np.random.default_rng(42)\n"
                    "torch.manual_seed(42)\n"
                    "x = rng.normal(0, 1)\n"
                )
            },
        )
        res = repro_execution_determinism_handler({}, _ctx(repo))
        assert res.status is HandlerResultStatus.INCONCLUSIVE
        assert len(res.evidence["positive_signals"]) == 2
        assert res.evidence["negative_signals"] == []

    def test_empty_default_rng_or_clock_seed_fails(self, tmp_path: Path) -> None:
        repo = _write(
            tmp_path,
            {
                "train.py": (
                    "import numpy as np\nimport random, time\nrng = np.random.default_rng()\nrandom.seed(time.time())\n"
                )
            },
        )
        res = repro_execution_determinism_handler({}, _ctx(repo))
        assert res.status is HandlerResultStatus.FAIL
        ids = {s["signal_id"] for s in res.evidence["negative_signals"]}
        assert ids == {"l2.rng.broken_seed"}

    def test_repo_wide_unseeded_stochastic_vs_test_exemption(self, tmp_path: Path) -> None:
        test_only = _write(
            tmp_path / "tests_only",
            {"tests/test_sim.py": "import numpy as np\nx = np.random.randn(5)\n"},
        )
        assert repro_execution_determinism_handler({}, _ctx(test_only)).status is HandlerResultStatus.INCONCLUSIVE

        unseeded_src = _write(
            tmp_path / "src_repo",
            {"sim.py": "import numpy as np\nx = np.random.randn(100)\n"},
        )
        res = repro_execution_determinism_handler({}, _ctx(unseeded_src))
        assert res.status is HandlerResultStatus.FAIL
        assert res.evidence["negative_signals"][0]["signal_id"] == "l2.rng.no_repo_seeding"

    def test_tightness_gates_cudnn_benchmark_and_dataloader(self, tmp_path: Path) -> None:
        repo = _write(
            tmp_path,
            {
                "train.py": (
                    "import torch\n"
                    "from torch.utils.data import DataLoader\n"
                    "torch.manual_seed(42)\n"
                    "torch.backends.cudnn.benchmark = True\n"
                    "loader = DataLoader([], shuffle=True)\n"
                )
            },
        )
        # Default within-tolerance defers bit-for-bit strict hazards cleanly
        tol = repro_execution_determinism_handler({}, _ctx(repo))
        assert tol.status is HandlerResultStatus.INCONCLUSIVE
        assert len(tol.evidence["deferred_tightness_signals"]) == 2

        # Exact bit-for-bit target fails on cudnn.benchmark=True & DataLoader(shuffle=True)
        b4b = repro_execution_determinism_handler({}, _ctx(repo, {"reproducibility": {"tightness": "bit-for-bit"}}))
        assert b4b.status is HandlerResultStatus.FAIL
        assert {s["signal_id"] for s in b4b.evidence["negative_signals"]} == {
            "l2.determinism.cudnn_benchmark_on",
            "l2.determinism.dataloader_unseeded",
        }

    def test_jupyter_markdown_ignored_and_out_of_order_cells_flagged(self, tmp_path: Path) -> None:
        nb_content = _nb(
            [
                _md_cell(
                    "Do NOT run `random.seed(time.time())` or download `/Users/alice/secret` or `raw.githubusercontent.com/o/r/main/d.csv`"
                ),
                _code_cell("%matplotlib inline\nimport torch\ntorch.manual_seed(7)\n", execution_count=3),
                _code_cell("x = 1 + 1\n", execution_count=1),
            ],
            metadata={"papermill": {"version": "2.4.0"}},
        )
        repo = _write(tmp_path, {"analysis.ipynb": nb_content})
        report = extract_signals(repo)
        ids = {s.signal_id for s in report.signals}
        assert "l2.workflow.papermill_notebook" in ids
        assert "l2.rng.seeded" in ids
        assert "l2.notebook.out_of_order" in ids
        # Markdown prose must not produce false positives
        assert "l2.rng.broken_seed" not in ids
        assert "l2.env.hardcoded_home_path" not in ids
        assert "l2.data.unpinned_url" not in ids


class TestWorkflowLineageAndSecurityBoundaries:
    """Workflow detection, DOI vs mutable URL, and symlink escape protection."""

    def test_snakemake_dvc_zenodo_and_citation_evidence(self, tmp_path: Path) -> None:
        repo = _write(
            tmp_path,
            {
                "workflow/Snakefile": 'container: "docker://ubuntu@sha256:' + "b" * 64 + '"\n',
                "dvc.yaml": "stages:\n  prep:\n    cmd: python prep.py\n",
                "dvc.lock": "schema: '2.0'\n",
                "CITATION.cff": "cff-version: 1.2.0\n",
                "fetch.py": 'DOI = "https://zenodo.org/records/1234567"\n',
            },
        )
        res = repro_workflow_lineage_handler({}, _ctx(repo))
        assert res.status is HandlerResultStatus.INCONCLUSIVE
        pos_ids = {s["signal_id"] for s in res.evidence["positive_signals"]}
        assert {
            "l2.workflow.snakemake",
            "l2.workflow.dvc_locked",
            "l3.provenance.citation_cff",
            "l2.data.archived_doi",
        } <= pos_ids

    def test_mutable_branch_url_and_unpinned_binder_apt_fail(self, tmp_path: Path) -> None:
        repo = _write(
            tmp_path,
            {
                "binder/apt.txt": "libgdal-dev\n",
                "load_data.py": 'import pandas as pd\ndf = pd.read_csv("https://raw.githubusercontent.com/org/data/main/train.csv")\n',
            },
        )
        res = repro_workflow_lineage_handler({}, _ctx(repo))
        assert res.status is HandlerResultStatus.FAIL
        neg_ids = {s["signal_id"] for s in res.evidence["negative_signals"]}
        assert neg_ids == {"l1.env.apt_unpinned", "l2.data.unpinned_url"}

    def test_symlink_outside_repo_is_ignored(self, tmp_path: Path) -> None:
        outside = tmp_path / "outside"
        outside.mkdir()
        (outside / "secret.py").write_text("import random\nrandom.seed()\n", encoding="utf-8")
        repo = tmp_path / "repo"
        repo.mkdir()
        try:
            (repo / "leak.py").symlink_to(outside / "secret.py")
        except OSError as exc:
            if getattr(exc, "winerror", None) == 1314 or sys.platform == "win32":
                pytest.skip("symlinks require privileges on Windows")
            raise
        report = extract_signals(repo)
        assert all(s.file != "leak.py" for s in report.signals)


class TestRealWorldEdgeCasesFromBenchmarks:
    """Regressions uncovered while benchmarking against nanoGPT, nf-core/demo, age, and targets."""

    def test_cran_r_package_description_does_not_fail_deps_pinned(self, tmp_path: Path) -> None:
        repo = _write(
            tmp_path,
            {"DESCRIPTION": "Package: targets\nVersion: 1.0.0\nImports:\n    igraph\n"},
        )
        res = repro_deps_pinned_handler({}, _ctx(repo))
        assert res.status is HandlerResultStatus.INCONCLUSIVE
        assert res.evidence["library_manifests_found"] == ["DESCRIPTION (R CRAN package)"]
        sig_ids = {s.signal_id for s in extract_signals(repo).signals}
        assert "l1.manifest.r_package_no_lock" in sig_ids

    def test_r_test_files_do_not_produce_positive_production_seeding(self, tmp_path: Path) -> None:
        repo = _write(
            tmp_path,
            {"tests/testthat/test-sim.R": "set.seed(123)\nx <- rnorm(10)\n"},
        )
        sigs = extract_signals(repo).signals
        assert all(s.signal_id != "l2.rng.seeded" for s in sigs)

    def test_ci_workflow_go_trimpath_surfaced_in_bit_for_bit(self, tmp_path: Path) -> None:
        repo = _write(
            tmp_path,
            {".github/workflows/build.yml": "steps:\n  - run: go build -trimpath ./...\n"},
        )
        res = repro_bit_for_bit_handler({}, _ctx(repo))
        assert res.status is HandlerResultStatus.INCONCLUSIVE
        assert "build.yml: -trimpath" in res.evidence["reproducibility_signals"]

    def test_multi_file_nextflow_deduped_per_engine(self, tmp_path: Path) -> None:
        repo = _write(
            tmp_path,
            {
                "main.nf": "workflow {}\n",
                "nextflow.config": "docker.enabled = true\n",
                "subworkflows/local/qc.nf": "process QC {}\n",
            },
        )
        wf_sigs = [s for s in extract_signals(repo).signals if s.signal_id == "l2.workflow.nextflow"]
        assert len(wf_sigs) == 1
        assert wf_sigs[0].metadata["file_count"] == 3
        assert wf_sigs[0].metadata["isolated"] is True


class TestProductionHardeningEdgeCases:
    """Production edge cases: library vs experiment, docstrings, clocks, globs, Binder."""

    def test_pure_library_with_stochastic_helper_does_not_false_fail(self, tmp_path: Path) -> None:
        repo = _write(
            tmp_path,
            {
                "pyproject.toml": '[build-system]\nrequires = ["hatchling"]\n',
                "src/pkg/sampling.py": "import numpy as np\ndef draw(n: int):\n    return np.random.randn(n)\n",
            },
        )
        res = repro_execution_determinism_handler({}, _ctx(repo))
        assert res.status is HandlerResultStatus.INCONCLUSIVE
        assert any(s["signal_id"] == "l2.rng.library_unseeded_note" for s in res.evidence["neutral_signals"])

    def test_docstrings_are_excluded_from_url_and_path_hazards(self, tmp_path: Path) -> None:
        repo = _write(
            tmp_path,
            {
                "helper.py": (
                    '"""Example:\n'
                    "Load /Users/alice/local.csv or https://raw.githubusercontent.com/o/r/main/d.csv\n"
                    '"""\n'
                    "def add(a: int, b: int) -> int:\n    return a + b\n"
                )
            },
        )
        ids = {s.signal_id for s in extract_signals(repo).signals}
        assert "l2.env.hardcoded_home_path" not in ids
        assert "l2.data.unpinned_url" not in ids

    def test_clock_in_output_path_and_unsorted_glob_gated_by_bit_for_bit(self, tmp_path: Path) -> None:
        repo = _write(
            tmp_path,
            {
                "run_exp.py": (
                    "import glob, os, time\n"
                    "from datetime import datetime\n"
                    "t0 = time.time()\n"
                    "elapsed = time.time() - t0\n"
                    'files = glob.glob("data/*.csv")\n'
                    'sorted_ok = sorted(os.listdir("data"))\n'
                    'out = open(f"out_{datetime.now()}.txt", "w")\n'
                )
            },
        )
        # Under default within-tolerance, bit-for-bit hazards defer cleanly
        tol = repro_execution_determinism_handler({}, _ctx(repo))
        assert tol.status is HandlerResultStatus.INCONCLUSIVE
        assert len(tol.evidence["deferred_tightness_signals"]) == 2

        b4b = repro_execution_determinism_handler({}, _ctx(repo, {"reproducibility": {"tightness": "bit-for-bit"}}))
        assert b4b.status is HandlerResultStatus.FAIL
        assert {s["signal_id"] for s in b4b.evidence["negative_signals"]} == {
            "l2.nondeterminism.clock_in_output_path",
            "l2.nondeterminism.unsorted_glob",
        }

    def test_julia_versioned_manifest_and_block_comments_and_dotbinder(self, tmp_path: Path) -> None:
        from darnit_amber.handlers import repro_build_env_declared_handler

        repo = _write(
            tmp_path,
            {
                "Manifest-v1.10.toml": 'julia_version = "1.10.2"\n[deps]\n',
                "Project.toml": '[deps]\nJSON = "682c06a0-de6a-54ab-a142-c8b1cf79cde6"\n',
                ".binder/Dockerfile": f"FROM python@sha256:{'a' * 64}\n",
                "sim.jl": "#= Random.seed!(1) =#\n# comment\nx = 1 + 1\n",
            },
        )
        assert repro_deps_pinned_handler({}, _ctx(repo)).status is HandlerResultStatus.PASS
        assert repro_build_env_declared_handler({}, _ctx(repo)).status is HandlerResultStatus.PASS
        ids = {s.signal_id for s in extract_signals(repo).signals}
        assert "l1.lockfile.julia_manifest" in ids
        assert "l2.rng.seeded" not in ids

"""The framework-neutral corpus toolkit: CLI exit codes, report shapes, step observers."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from darnit.cli import main
from darnit.sieve.orchestrator import StepEvent, observe_steps

pytestmark = pytest.mark.skipif(os.name != "posix", reason="corpus runs need a POSIX shell")

HELLO_CORPUS = Path(__file__).resolve().parents[2] / "darnit_hello" / "corpus"

PROMOTED_TOML = """
[metadata]
name = "promoted-presence"
display_name = "Promoted presence"
version = "0.0.1"
spec_version = "t"

[controls."PP-01"]
name = "ReadmePresent"
description = "Presence promoted to PASS"
level = 1
domain = "PP"

[[controls."PP-01".passes]]
handler = "file_exists"
files = ["README.md"]
promotion = { outcome = "pass", corpus = "sha256:old", note = "test" }
"""


def _fixture(root: Path, name: str, expected: str, readme: str | None) -> None:
    d = root / name
    d.mkdir(parents=True)
    (d / "labels.toml").write_text(
        f'[fixture]\ndescription = "{name}"\n\n[labels."PP-01"]\nexpected = "{expected}"\nwhy = "test"\n',
        encoding="utf-8",
    )
    if readme is not None:
        (d / "README.md").write_text(readme, encoding="utf-8")
    else:
        (d / "x.txt").write_text("x\n", encoding="utf-8")


def test_cli_passes_on_hello_corpus(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    out = tmp_path / "report.json"
    code = main(["corpus", "--framework", "hello", "--corpus", str(HELLO_CORPUS), "--format", "json", "--output", str(out)])
    assert code == 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["gate"]["passed"] is True
    assert data["frameworks"] == ["hello"]
    assert set(data["fixtures"]) == {"no-readme", "placeholder-readme", "readme-documented"}


def test_cli_fails_on_false_pass_by_promoted_step(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    framework = tmp_path / "fw.toml"
    framework.write_text(PROMOTED_TOML, encoding="utf-8")
    corpus = tmp_path / "corpus"
    _fixture(corpus, "good", "PASS", "# Project\n\nIt does things.\n")
    _fixture(corpus, "placeholder", "NOT_PASS", "TODO\n")

    code = main(["corpus", "--framework-file", str(framework), "--corpus", str(corpus)])
    captured = capsys.readouterr()
    assert code == 1
    assert "false PASS: promoted-presence PP-01 pass[0] (file_exists)" in captured.err
    assert "'placeholder'" in captured.err
    # The stale promotion record is reported, not silently accepted.
    assert "re-record after review" in captured.out


def test_known_false_pass_in_corpus_root_is_honoured(tmp_path: Path) -> None:
    framework = tmp_path / "fw.toml"
    framework.write_text(PROMOTED_TOML, encoding="utf-8")
    corpus = tmp_path / "corpus"
    _fixture(corpus, "placeholder", "NOT_PASS", "TODO\n")
    (corpus / "known_false_pass.toml").write_text(
        '[[known]]\nframework = "promoted-presence"\nfixture = "placeholder"\ncontrol = "PP-01"\n'
        'step = 0\nhandler = "file_exists"\ntask = "T1"\nwhy = "tolerated for the test"\n',
        encoding="utf-8",
    )
    assert main(["corpus", "--framework-file", str(framework), "--corpus", str(corpus)]) == 0


def test_labels_for_another_framework_do_not_pass(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Measuring hello against a corpus labelled for another framework measures nothing (#843)."""
    framework = tmp_path / "fw.toml"
    framework.write_text(PROMOTED_TOML, encoding="utf-8")
    out = tmp_path / "r.json"
    code = main(
        ["corpus", "--framework-file", str(framework), "--corpus", str(HELLO_CORPUS), "--format", "json", "--output", str(out)]
    )
    data = json.loads(out.read_text(encoding="utf-8"))
    assert code == 1
    assert data["gate"]["passed"] is False
    assert "no labelled control was measured" in data["gate"]["measurement_problems"]
    assert "measurement problem: 3 labels for controls the framework does not define" in capsys.readouterr().err


def test_cli_leaves_the_darnit_log_level_as_it_found_it(tmp_path: Path) -> None:
    import logging

    logger = logging.getLogger("darnit")
    before = logger.level
    main(["corpus", "--framework", "hello", "--corpus", str(HELLO_CORPUS), "--output", str(tmp_path / "r.md")])
    assert logger.level == before


def test_corpus_version_ignores_crlf_checkouts(tmp_path: Path) -> None:
    """A Windows checkout (core.autocrlf=true) must not change the corpus version."""
    from darnit.testing.corpus import corpus_version

    lf, crlf = tmp_path / "lf", tmp_path / "crlf"
    _fixture(lf, "placeholder", "NOT_PASS", "TODO\nmore\n")
    _fixture(crlf, "placeholder", "NOT_PASS", "TODO\nmore\n")
    for f in (crlf / "placeholder").iterdir():
        f.write_bytes(f.read_bytes().replace(b"\n", b"\r\n"))
    assert corpus_version(lf) == corpus_version(crlf)
    # A real content change still changes it.
    (crlf / "placeholder" / "README.md").write_text("TODO, changed\n", encoding="utf-8")
    assert corpus_version(lf) != corpus_version(crlf)


def test_level_filter_that_skips_labelled_controls_fails_the_gate(tmp_path: Path) -> None:
    framework = tmp_path / "fw.toml"
    framework.write_text(PROMOTED_TOML.replace("level = 1", "level = 2"), encoding="utf-8")
    corpus = tmp_path / "corpus"
    _fixture(corpus, "good", "PASS", "# Project\n\nIt does things.\n")
    out = tmp_path / "r.json"
    code = main(
        ["corpus", "--framework-file", str(framework), "--corpus", str(corpus), "--level", "1",
         "--format", "json", "--output", str(out)]
    )
    data = json.loads(out.read_text(encoding="utf-8"))
    assert code == 1
    assert data["not_run"] == ["good:PP-01"]


def test_two_runs_in_one_process_give_the_same_report() -> None:
    from darnit.testing.corpus import load_framework, run_corpus

    first = run_corpus(load_framework("hello"), HELLO_CORPUS).to_dict()
    second = run_corpus(load_framework("hello"), HELLO_CORPUS).to_dict()
    assert first == second


def test_non_posix_platform_is_a_clear_usage_error(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    from darnit.testing import corpus as corpus_module

    monkeypatch.setattr(corpus_module, "_is_posix", lambda: False)
    assert main(["corpus", "--framework", "hello", "--corpus", str(HELLO_CORPUS)]) == 2
    assert "use WSL or a container" in capsys.readouterr().err


def test_cli_missing_corpus_is_a_usage_error(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["corpus", "--framework", "hello", "--corpus", str(tmp_path / "nope")]) == 2
    assert "corpus directory not found" in capsys.readouterr().err


def test_cli_unknown_framework_is_a_usage_error(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["corpus", "--framework", "no-such-framework", "--corpus", str(HELLO_CORPUS)]) == 2


def test_failing_observer_does_not_change_the_audit(tmp_path: Path) -> None:
    from darnit.testing.corpus import load_fixtures, load_framework, run_fixture

    framework = load_framework("hello")
    fixture = next(f for f in load_fixtures(HELLO_CORPUS) if f.name == "no-readme")
    seen: list[StepEvent] = []

    def broken(event: StepEvent) -> None:
        seen.append(event)
        raise RuntimeError("observer bug")

    with observe_steps(broken):
        run = run_fixture(fixture, framework)
    assert run.results["HELLO-01.01"]["status"] == "FAIL"
    assert seen and seen[0].handler == "file_exists" and seen[0].concluded

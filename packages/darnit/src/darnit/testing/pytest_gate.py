"""The corpus gate as one call for a plugin's own pytest suite.

    from darnit.testing.pytest_gate import assert_corpus_gate

    def test_no_false_pass():
        assert_corpus_gate("my-framework", Path(__file__).parent / "corpus")

Fails on a false PASS by a step allowed to conclude PASS that is not listed
in the corpus's ``known_false_pass.toml``, on a listed entry that no longer
occurs, on a FAIL for a fixture labelled PASS, and on labels for controls the
framework does not define. Skips on a platform without a POSIX shell.
"""

from __future__ import annotations

import os
from pathlib import Path

from .corpus import CorpusReport, Framework, gate, load_framework, load_known_false_pass, run_corpus


def assert_corpus_gate(framework: str | Framework, corpus: Path) -> CorpusReport:
    import pytest

    if os.name != "posix":
        pytest.skip("corpus runs need a POSIX shell (Linux, macOS, WSL or a container)")
    fw = load_framework(framework) if isinstance(framework, str) else framework
    report = run_corpus(fw, corpus)
    unexpected, stale = gate(report, load_known_false_pass(corpus))
    problems = [f"false PASS: {v.describe()}" for v in unexpected]
    problems += [f"known entry no longer occurs: {k.control_id} on '{k.fixture}'" for k in stale]
    problems += [
        f"FAIL on a fixture labelled PASS: {c.control_id} on '{c.fixture}'"
        for c in report.controls
        if c.expected == "PASS" and c.status == "FAIL"
    ]
    problems += report.measurement_problems()
    assert not problems, "corpus gate failed:\n" + "\n".join(problems)
    return report

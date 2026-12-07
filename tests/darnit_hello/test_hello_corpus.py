"""darnit-hello measured with the shared corpus toolkit, as a third-party plugin would be.

Only the public API is used: ``darnit.testing`` and ``assert_corpus_gate``.
"""

from __future__ import annotations

from pathlib import Path

from darnit.testing.pytest_gate import assert_corpus_gate

CORPUS = Path(__file__).resolve().parent / "corpus"


def test_hello_corpus_gate() -> None:
    report = assert_corpus_gate("hello", CORPUS)

    by_fixture = {c.fixture: c for c in report.controls}
    assert by_fixture["no-readme"].status == "FAIL"
    assert by_fixture["no-readme"].verdict == "correct"
    # A present README is evidence only (no `existence = true`), so nothing concludes PASS.
    assert by_fixture["readme-documented"].verdict == "undetermined"
    assert by_fixture["placeholder-readme"].verdict == "undetermined"


def test_presence_step_is_not_eligible_for_promotion() -> None:
    """The placeholder README shows why file presence must not be promoted to PASS."""
    report = assert_corpus_gate("hello", CORPUS)
    presence = next(s for s in report.steps if s.control_id == "HELLO-01.01" and s.handler == "file_exists")
    assert presence.true_pass == 1
    assert presence.false_pass == 1
    assert not presence.eligible_for_promotion

"""The OpenSSF Baseline corpus, measured by the framework-neutral runner.

The runner lives in ``darnit.testing.corpus`` so any plugin can use it. This
module keeps the old import path for the Baseline and Amber gates and
defaults the corpus root to this directory.
"""

from __future__ import annotations

from pathlib import Path

from darnit.testing import corpus as _corpus
from darnit.testing.corpus import (  # noqa: F401  (re-exported for the gates and self-tests)
    BRANCH,
    EXPECTED_VALUES,
    LABELS_FILE,
    OWNER,
    ControlOutcome,
    CorpusError,
    CorpusReport,
    Fixture,
    FixtureRun,
    Framework,
    KnownFalsePass,
    Label,
    StepObservation,
    StepRow,
    StepSummary,
    Violation,
    framework_from_toml,
    gate,
    judge_control,
    judge_step,
    load_fixture,
    load_framework,
    measure,
    run_fixture,
)

CORPUS_ROOT = Path(__file__).resolve().parent
KNOWN_FALSE_PASS_FILE = CORPUS_ROOT / _corpus.KNOWN_FALSE_PASS_FILE


def fixture_dirs(root: Path = CORPUS_ROOT) -> list[Path]:
    return _corpus.fixture_dirs(root)


def load_fixtures(root: Path = CORPUS_ROOT) -> list[Fixture]:
    return _corpus.load_fixtures(root)


def corpus_version(root: Path = CORPUS_ROOT) -> str:
    return _corpus.corpus_version(root)


def load_known_false_pass(path: Path = KNOWN_FALSE_PASS_FILE) -> list[KnownFalsePass]:
    return _corpus.load_known_false_pass(path)


def run_corpus(framework: Framework, root: Path = CORPUS_ROOT) -> CorpusReport:
    return _corpus.run_corpus(framework, root)

"""Testing tools any darnit plugin can use (framework-neutral).

``darnit.testing.corpus`` measures a framework's steps against a corpus of
human-labelled fixtures and gates on false PASS results; ``darnit corpus``
is its command-line front end, and ``darnit.testing.pytest_gate`` gives a
plugin's own test suite the same gate as one call.
"""

from .corpus import (
    CorpusError,
    CorpusReport,
    Fixture,
    Framework,
    KnownFalsePass,
    Violation,
    corpus_version,
    fixture_dirs,
    framework_from_toml,
    gate,
    load_fixture,
    load_fixtures,
    load_framework,
    load_known_false_pass,
    run_corpus,
)

__all__ = [
    "CorpusError",
    "CorpusReport",
    "Fixture",
    "Framework",
    "KnownFalsePass",
    "Violation",
    "corpus_version",
    "fixture_dirs",
    "framework_from_toml",
    "gate",
    "load_fixture",
    "load_fixtures",
    "load_framework",
    "load_known_false_pass",
    "run_corpus",
]

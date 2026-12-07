"""Markdown and JSON views of a corpus report, and the gate result."""

from __future__ import annotations

import json
from typing import Any

from .corpus import CorpusReport, KnownFalsePass, Violation


def _cell(value: object) -> str:
    return str(value).replace("|", "\\|")


def _table(headers: list[str], rows: list[list[object]]) -> list[str]:
    lines = ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
    lines.extend("| " + " | ".join(_cell(v) for v in row) + " |" for row in rows)
    return lines


def step_label(step_index: int | None, handler: str) -> str:
    return "inferred_from" if step_index is None else f"pass[{step_index}] {handler}"


def gate_passed(report: CorpusReport, unexpected: list[Violation], stale: list[KnownFalsePass]) -> bool:
    return not unexpected and not stale and not report.measurement_problems()


def render_json(report: CorpusReport, unexpected: list[Violation], stale: list[KnownFalsePass]) -> str:
    data: dict[str, Any] = report.to_dict()
    data["gate"] = {
        "measurement_problems": report.measurement_problems(),
        "unexpected": [v.describe() for v in unexpected],
        "stale": [f"{k.framework} {k.control_id} {step_label(k.step_index, k.handler)} on '{k.fixture}'" for k in stale],
        "stale_promotions": [
            f"{s.control_id} {step_label(s.step_index, s.handler)} recorded corpus {s.promotion_corpus}"
            for s in report.stale_promotions()
        ],
        "passed": gate_passed(report, unexpected, stale),
    }
    return json.dumps(data, indent=2, sort_keys=True) + "\n"


def render_markdown(report: CorpusReport, unexpected: list[Violation], stale: list[KnownFalsePass]) -> str:
    labels: dict[str, int] = {}
    for meta in report.fixtures.values():
        for expected, count in meta["labels"].items():
            labels[expected] = labels.get(expected, 0) + count
    verdicts: dict[str, int] = {}
    for control in report.controls:
        verdicts[control.verdict] = verdicts.get(control.verdict, 0) + 1
    known = [v for v in report.violations if v not in unexpected]
    measured = sum(s.measured for s in report.steps)

    out = [
        "# Corpus report",
        "",
        f"- Corpus version: `{report.corpus_version}`",
        f"- Frameworks: {', '.join(report.frameworks)}",
        f"- Fixtures: {len(report.fixtures)}; labels: {sum(labels.values())} ("
        + ", ".join(f"{k} {v}" for k, v in sorted(labels.items()))
        + ")",
        f"- Steps measured: {measured} of {len(report.steps)} declared",
        f"- Controls with no label in any fixture: {len(report.unlabelled_controls)}",
        "",
        "## Gate",
        "",
        f"- False PASS by a step allowed to conclude PASS: {len(report.violations)} "
        f"({len(known)} known, {len(unexpected)} unexpected)",
        f"- Stale known entries: {len(stale)}",
        f"- Measurement problems: {len(report.measurement_problems())}",
        f"- Result: {'PASS' if gate_passed(report, unexpected, stale) else 'FAIL'}",
        "",
    ]
    for problem in report.measurement_problems():
        out.append(f"- {problem}")
    if report.measurement_problems():
        out.append("")
    if report.violations:
        out += _table(
            ["Fixture", "Control", "Step", "Expected", "Known"],
            [
                [v.fixture, v.control_id, step_label(v.step_index, v.handler), v.expected, "no" if v in unexpected else "yes"]
                for v in report.violations
            ],
        )
        out.append("")
    if stale:
        out += _table(
            ["Fixture", "Control", "Step", "Task"],
            [[k.fixture, k.control_id, step_label(k.step_index, k.handler), k.task] for k in stale],
        )
        out.append("")

    out += [
        "## Control results against labels",
        "",
        "`undetermined` means no step concluded (WARN with nothing concluded, PENDING, or ERROR).",
        "",
    ]
    out += _table(["Verdict", "Controls"], [[k, v] for k, v in sorted(verdicts.items())])
    out += ["", "## Steps by outcome", ""]
    out += _table(
        ["Control", "Step", "May conclude PASS", "Outcome", "Observed", "Concluded", "Correct", "Incorrect", "False PASS"],
        [
            [
                r.control_id,
                step_label(r.step_index, r.handler),
                "yes" if r.may_conclude_pass else "no",
                r.outcome,
                r.observed,
                r.concluded,
                r.correct,
                r.incorrect,
                r.false_pass,
            ]
            for r in report.rows
        ],
    )
    eligible = [s for s in report.steps if s.eligible_for_promotion]
    out += [
        "",
        "## Eligible for a PASS promotion",
        "",
        "Steps that may not yet conclude PASS, produced at least one correct PASS, and no false PASS.",
        "Eligibility is necessary, not sufficient: it is only as strong as the fixtures that exercise the step.",
        "",
    ]
    out += _table(
        ["Control", "Step", "Correct PASS"],
        [[s.control_id, step_label(s.step_index, s.handler), s.true_pass] for s in eligible],
    )
    promoted = [s for s in report.steps if s.promotion_corpus]
    if promoted:
        out += ["", "## Recorded promotions", ""]
        out += _table(
            ["Control", "Step", "Recorded corpus", "False PASS now", "Current"],
            [
                [
                    s.control_id,
                    step_label(s.step_index, s.handler),
                    s.promotion_corpus,
                    s.false_pass,
                    "yes" if s.promotion_corpus == report.corpus_version else "no (re-record after review)",
                ]
                for s in promoted
            ],
        )
    out += ["", "## Per-fixture results", ""]
    out += _table(
        ["Fixture", "Control", "Expected", "Result", "Concluded by", "Verdict"],
        [
            [
                c.fixture,
                c.control_id,
                c.expected,
                c.status,
                "none" if c.concluded_by in (None, "none") else step_label(c.step_index, c.concluded_by),
                c.verdict,
            ]
            for c in report.controls
        ],
    )
    return "\n".join(out) + "\n"

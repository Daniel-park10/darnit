#!/bin/bash
# Run the corpus toolkit over every corpus used to check the approach.
set -u
run() { # framework corpus name
  echo "==================== $3 ($1)"
  uv run darnit corpus --framework "$1" --corpus "$2" --format json --output "/tmp/$3.json" 2>/tmp/$3.err
  echo "exit $?"
  grep -E "false PASS|measurement problem|stale" "/tmp/$3.err" | head -10
  uv run python local-experiments/show_report.py "/tmp/$3.json"
}
run openssf-baseline tests/darnit_baseline/corpus baseline-corpus >/tmp/baseline-summary.txt; head -3 /tmp/baseline-summary.txt; grep '^gate' /tmp/baseline-summary.txt
run amber tests/darnit_amber/corpus amber-corpus
run hello tests/darnit_hello/corpus hello-corpus
run community-spec local-experiments/csl-corpus csl-corpus
run openssf-baseline local-experiments/real-corpus real-corpus

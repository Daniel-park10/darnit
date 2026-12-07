#!/bin/bash
# Maintainer-style checks of the build's riskier edges. Run in the CI container.
set -u
echo "=== 1. CRLF: does a CRLF checkout of the Baseline corpus behave the same, not only hash the same?"
rm -rf /tmp/crlf && cp -r tests/darnit_baseline/corpus /tmp/crlf
find /tmp/crlf -type f ! -name '*.py' -exec sed -i 's/$/\r/' {} +
uv run darnit corpus --framework openssf-baseline --corpus tests/darnit_baseline/corpus --format json --output /tmp/lf.json 2>/dev/null; echo "lf exit $?"
uv run darnit corpus --framework openssf-baseline --corpus /tmp/crlf --format json --output /tmp/crlf.json 2>/dev/null; echo "crlf exit $?"
uv run python - <<'PY'
import json
a, b = json.load(open("/tmp/lf.json")), json.load(open("/tmp/crlf.json"))
print("same version:", a["corpus_version"] == b["corpus_version"])
diff = [(x["fixture"], x["control_id"], x["status"], y["status"]) for x, y in zip(a["controls"], b["controls"]) if x["status"] != y["status"]]
print("controls whose result changed with CRLF:", len(diff))
for d in diff[:15]:
    print("  ", d)
PY

echo "=== 2. #742 scenario: operator custom control at level 4 (Mike's review case)"
mkdir -p /tmp/op /tmp/repo && echo "# x" > /tmp/repo/README.md
cat > /tmp/op/config.toml <<'TOML'
schema_version = 1
[custom_controls."CUSTOM-01"]
name = "Custom"
description = "custom"
level = 4
[[custom_controls."CUSTOM-01".passes]]
handler = "file_exists"
files = ["MISSING.md"]
TOML
chmod 600 /tmp/op/config.toml
HOME=/tmp/h1 uv run darnit audit /tmp/repo -f openssf-baseline --operator-config /tmp/op/config.toml -o json >/tmp/a.json 2>/tmp/a.err; echo "exit $?"
grep -v '^INFO' /tmp/a.err | tail -5
sed -i 's/level = 4/level = 0/' /tmp/op/config.toml
HOME=/tmp/h1 uv run darnit audit /tmp/repo -f openssf-baseline --operator-config /tmp/op/config.toml -o json >/tmp/a.json 2>/tmp/a.err; echo "level 0 exit $?"
grep -v '^INFO' /tmp/a.err | tail -3

echo "=== 3. --tags domain=VM selects the same controls as before"
HOME=/tmp/h2 uv run darnit plan /tmp/repo -f openssf-baseline --tags domain=VM 2>/dev/null | grep -oE 'OSPS-[A-Z]{2}-[0-9.]+' | sort -u | tr '\n' ' '; echo
HOME=/tmp/h2 uv run darnit plan /tmp/repo -f hello --tags domain=HELLO 2>/dev/null | grep -oE 'HELLO-[0-9.]+' | sort -u | tr '\n' ' '; echo

echo "=== 4. corpus_report.py stdout is a clean Markdown report (CI writes it to the job summary)"
uv run python scripts/corpus_report.py --format markdown 2>/dev/null | head -3

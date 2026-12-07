import json
import sys

with open(sys.argv[1], encoding="utf-8") as handle:
    d = json.load(handle)
for c in d["controls"]:
    print(f"{c['fixture']:24} {c['control_id']:14} expected={c['expected']:9} got={c['status']:8} by={str(c['concluded_by']):22} {c['verdict']}")
print("gate:", json.dumps(d["gate"]))
for s in d["steps"]:
    if s["measured"]:
        print(f"step {s['control_id']} pass[{s['step_index']}] {s['handler']:22} may_pass={s['may_conclude_pass']} true_pass={s['true_pass']} false_pass={s['false_pass']} eligible={s['eligible_for_promotion']}")

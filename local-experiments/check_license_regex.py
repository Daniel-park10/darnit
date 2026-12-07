"""Which license texts does OSPS-LE-03.01's regex step accept (min_matches = 2)?"""
import re
import sys
from pathlib import Path

PATTERN = re.compile(
    r'(?i)(licensed under|permission is hereby granted|redistribute|subject to the terms|provided "as is"|without warranty)'
)
for path in sys.argv[1:]:
    text = Path(path).read_text(encoding="utf-8", errors="replace")
    found = PATTERN.findall(text)
    print(f"{path}: {len(found)} matches {sorted({m.lower() for m in found})} -> {'PASS' if len(found) >= 2 else 'no conclusion'}")

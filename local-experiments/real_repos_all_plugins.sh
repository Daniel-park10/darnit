#!/bin/bash
# Run from the approach checkout inside the CI container (run-linux.ps1).
# Audits flask, requests and wtf-frontend at pinned commits with every
# framework, on upstream main and on this checkout, the way the maintainers do:
# a copy with no remote, a throwaway HOME, no token. Then compares the two.
set -u
W=$HOME/e2e; mkdir -p "$W/src" "$W/out"
fetch() { git clone -q "$2" "$W/src/$1" && git -C "$W/src/$1" checkout -q "$3"; }
fetch flask https://github.com/pallets/flask.git 49943b5a
fetch requests https://github.com/psf/requests.git 3c7baaa0
fetch wtf-frontend https://github.com/whiskeytastingfoundation/wtf-frontend.git 939e838
git clone -q https://github.com/darnitdevorg/darnit.git "$HOME/main" && (cd "$HOME/main" && uv sync --all-extras --quiet)
echo "main at $(git -C "$HOME/main" log --oneline -1)"
for tree in main darnit; do
  for fw in openssf-baseline amber gittuf community-spec hello; do
    for r in flask requests wtf-frontend; do
      C=$(mktemp -d); cp -a "$W/src/$r/." "$C/"; git -C "$C" remote remove origin 2>/dev/null
      H=$(mktemp -d)
      (cd "$HOME/$tree" && env -u GITHUB_TOKEN -u GH_TOKEN HOME="$H" uv run darnit audit "$C" -f "$fw" -o json > "$W/out/$tree-$fw-$r.json" 2>/dev/null)
      echo "$tree $fw $r exit=$? files_changed=$(git -C "$C" status --porcelain | wc -l)"
      rm -rf "$C" "$H"
    done
  done
done
(cd "$HOME/darnit" && uv run python - "$W/out") <<'PY'
import json, sys, collections
out = sys.argv[1]
def load(p):
    try:
        d = json.load(open(p))
    except Exception:
        return None
    return {r["id"]: r.get("status") for r in (d.get("results") or d.get("controls") or [])}
print(f"{'framework':18} {'repo':13} {'statuses on main':52} same")
for fw in ["openssf-baseline", "amber", "gittuf", "community-spec", "hello"]:
    for r in ["flask", "requests", "wtf-frontend"]:
        a = load(f"{out}/main-{fw}-{r}.json"); b = load(f"{out}/darnit-{fw}-{r}.json")
        if a is None or b is None:
            print(f"{fw:18} {r:13} could not parse"); continue
        print(f"{fw:18} {r:13} {str(dict(sorted(collections.Counter(a.values()).items()))):52} {a == b}")
PY

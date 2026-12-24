#!/usr/bin/env bash
# Tests hack/drift-gate.sh in a throwaway git repository: every event, findings or a failed fetch, and what a pull request touches.
# A "mutant" copy of the script with the touched-rule removed must give the wrong answer for the case that needs it.
set -u
here="$(cd "$(dirname "$0")" && pwd)"; gate="$here/drift-gate.sh"; fail=0
fx="$(mktemp -d)"; t="$fx/repo"; mkdir "$t"; trap 'rm -rf "$fx"' EXIT   # the fixtures live beside the repository, never in it
cd "$t" && git init -q . && git config user.email t@t && git config user.name t
mkdir -p helm/nightly-review drift .github/workflows
printf 'destinations:\n  a: { repo: org/a, pathPrefix: docs }\n# a comment\n' > helm/nightly-review/values.yaml
echo base > README.md; echo x > drift/x.go; echo y > .github/workflows/drift.yaml
git add -A && git commit -q -m base && base=$(git rev-parse HEAD)
printf '  - groups-page (published from the default registry) has no destination: add it\n' > "$fx/findings.txt"
sed -i.bak '1i config.destinations.components has drifted from krateo-platformops/installer chart/files/component-pins.yaml:' "$fx/findings.txt"; rm -f "$fx/findings.txt.bak"
printf 'Error: GET https://api.github.com: 502\n' > "$fx/fetchfail.txt"
mkpr() { git checkout -q "$base" 2>/dev/null; git checkout -q -B pr "$base"; "$@"; git add -A; git commit -q -m pr --allow-empty; }
check() { # name, expected exit, command...
  local name="$1" want="$2"; shift 2; "$@" >"$fx/gate.out" 2>&1; local got=$?
  if [ "$got" = "$want" ]; then echo "PASS  $name (exit $got)"; else echo "FAIL  $name (wanted $want, got $got)"; cat "$fx/gate.out"; fail=1; fi; }
has() { grep -qF -- "$1" "$fx/gate.out" && echo "PASS  $2" || { echo "FAIL  $2 (wanted: $1)"; fail=1; }; }
check "agrees: pass" 0 bash "$gate" pull_request 0 "$base" "$fx/findings.txt"
mkpr sh -c 'echo more >> README.md'
check "PR that touches neither: findings are a warning" 0 bash "$gate" pull_request 1 "$base" "$fx/findings.txt"
has "::warning title=drift::" "the warning is printed"
mkpr sh -c "sed -i.bak 's/# a comment/# another comment/' helm/nightly-review/values.yaml; rm -f helm/nightly-review/values.yaml.bak"
check "PR that changes only a comment in values.yaml: warning" 0 bash "$gate" pull_request 1 "$base" "$fx/findings.txt"
mkpr sh -c "echo '  b: { repo: org/b, pathPrefix: docs }' >> helm/nightly-review/values.yaml"
check "PR that adds an entry: hard" 1 bash "$gate" pull_request 1 "$base" "$fx/findings.txt"
has "touches the destinations or the check" "the reason is named"
mkpr sh -c "sed -i.bak 's/org\/a/org\/z/' helm/nightly-review/values.yaml; rm -f helm/nightly-review/values.yaml.bak"
check "PR that changes an entry's repository: hard" 1 bash "$gate" pull_request 1 "$base" "$fx/findings.txt"
mkpr sh -c 'echo z >> drift/x.go'
check "PR that touches drift/: hard" 1 bash "$gate" pull_request 1 "$base" "$fx/findings.txt"
mkpr sh -c 'echo z >> .github/workflows/drift.yaml'
check "PR that touches the workflow: hard" 1 bash "$gate" pull_request 1 "$base" "$fx/findings.txt"
mkpr sh -c 'echo more >> README.md'
check "PR, failed fetch (no findings text): hard" 1 bash "$gate" pull_request 1 "$base" "$fx/fetchfail.txt"
for ev in push schedule workflow_dispatch; do check "$ev with findings: hard" 1 bash "$gate" $ev 1 "" "$fx/findings.txt"; done
check "push, agrees" 0 bash "$gate" push 0 "" "$fx/findings.txt"
# mutants: each must turn one case wrong
mut() { sed "$1" "$gate" > "$fx/mut.sh"; }
mut 's/touched=yes; fi$/touched=no; fi/'
mkpr sh -c "echo '  b: { repo: org/b, pathPrefix: docs }' >> helm/nightly-review/values.yaml"
bash "$fx/mut.sh" pull_request 1 "$base" "$fx/findings.txt" >/dev/null 2>&1 && echo "PASS  mutant (touch never counts): an added entry passes, so the real case is guarded" || { echo "FAIL  mutant 1 still fails the PR"; fail=1; }
mut 's/findings=yes; *$/findings=yes/; s/grep -q "has drifted from" "$out" 2>\/dev\/null \&\& findings=yes/findings=yes/'
mkpr sh -c 'echo more >> README.md'
bash "$fx/mut.sh" pull_request 1 "$base" "$fx/fetchfail.txt" >/dev/null 2>&1 && echo "PASS  mutant (a failed fetch read as findings): it passes, so the real case is guarded" || { echo "FAIL  mutant 2 still fails"; fail=1; }
[ $fail = 0 ] && echo "ALL GREEN" || echo "RED"; exit $fail

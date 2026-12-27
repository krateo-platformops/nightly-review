#!/usr/bin/env bash
# Tests hack/drift-gate.sh in a throwaway git repository (every row of the table in its head, both columns) and hack/drift-issue.sh
# against a made-up GitHub API. Each rule is also taken out of a copy, and then the case it is there for must go wrong.
set -u
here="$(cd "$(dirname "$0")" && pwd)"; gate="$here/drift-gate.sh"; issue="$here/drift-issue.sh"; flow="$here/../.github/workflows/drift.yaml"; fail=0
fx="$(mktemp -d)"; t="$fx/repo"; mkdir "$t"; trap 'rm -rf "$fx"' EXIT   # the fixtures live beside the repository, never in it
unset GITHUB_STEP_SUMMARY GITHUB_OUTPUT
cd "$t" && git init -q . && git config user.email t@t && git config user.name t
mkdir -p helm/nightly-review drift hack .github/workflows
printf 'destinations:\n  a: { repo: org/a, pathPrefix: docs }\n# a comment\n' > helm/nightly-review/values.yaml
echo base > README.md; echo x > drift/x.go; echo y > .github/workflows/drift.yaml; echo z > hack/drift-issue.sh
git add -A && git commit -q -m base && base=$(git rev-parse HEAD)
printf 'config.destinations.components has drifted from krateo-platformops/installer chart/files/component-pins.yaml:\n          - groups-page (published from the default registry) has no destination: add it\n' > "$fx/findings"
printf 'Error: GET https://api.github.com: 502\n' > "$fx/not-run"
ok() { echo "PASS  $1"; }
bad() { echo "FAIL  $1"; fail=1; }
change() { git checkout -q -B change "$base"; bash -c "$1"; git add -A; git commit -q -m change --allow-empty; }
NEITHER='echo more >> README.md'
COMMENT='printf "%s\n" "destinations:" "  a: { repo: org/a, pathPrefix: docs }" "# another comment" > helm/nightly-review/values.yaml'
ENTRY='echo "  b: { repo: org/b, pathPrefix: docs }" >> helm/nightly-review/values.yaml'
REPO='printf "%s\n" "destinations:" "  a: { repo: org/z, pathPrefix: docs }" "# a comment" > helm/nightly-review/values.yaml'
run() { # GATE EVENT RC BASE OUTPUT -> "exit action kind"
  : > "$fx/out"; GITHUB_OUTPUT="$fx/out" bash "$1" "$2" "$3" "$4" "$fx/$5" > "$fx/said" 2>&1; local rc=$?
  echo "$rc $(sed -n 's/^action=//p' "$fx/out") $(sed -n 's/^kind=//p' "$fx/out")" | sed 's/ *$//'; }
row() { # NAME WANT EVENT RC BASE OUTPUT
  local got; got=$(run "$gate" "$3" "$4" "$5" "$6"); [ "$got" = "$2" ] && ok "$1 ($got)" || { bad "$1: wanted '$2', got '$got'"; cat "$fx/said"; }; }

echo "== the gate"
change "$NEITHER"
row "pull request, agrees" "0" pull_request 0 "$base" findings
row "push, agrees: the issue may close" "0 close agrees" push 0 "$base" findings
row "daily run, agrees: the issue may close" "0 close agrees" schedule 0 "" findings
row "pull request that touches neither, findings: a warning" "0" pull_request 1 "$base" findings
grep -qF "::warning title=drift::" "$fx/said" && ok "the warning is printed" || bad "no warning"
row "pull request that touches neither, could not run: red" "1" pull_request 1 "$base" not-run
row "push that touches neither, findings: issue" "0 open findings" push 1 "$base" findings
grep -q "groups-page" "$fx/out" && bad "the finding is handed on to the issue" || ok "the finding stays in the run"
row "push that touches neither, could not run: issue" "0 open not-run" push 1 "$base" not-run
for ev in schedule workflow_dispatch; do
  row "$ev, findings: issue" "0 open findings" $ev 1 "" findings
  row "$ev, could not run: issue" "0 open not-run" $ev 1 "" not-run
done
for ev in pull_request push; do
  for what in ENTRY REPO DRIFT FLOW ISSUE; do
    case $what in DRIFT) c='echo z >> drift/x.go';; FLOW) c='echo z >> .github/workflows/drift.yaml';; ISSUE) c='echo z >> hack/drift-issue.sh';; *) c=${!what};; esac
    change "$c"
    row "$ev that touches it ($what), findings: red" "1" $ev 1 "$base" findings
    row "$ev that touches it ($what), could not run: red" "1" $ev 1 "$base" not-run
  done
  change "$NEITHER"
  row "$ev without a base: red" "1" $ev 1 "" findings
  row "$ev whose base cannot be read: red" "1" $ev 1 0000000000000000000000000000000000000000 findings
done
change "$COMMENT"
row "pull request that changes only a comment of the values: a warning" "0" pull_request 1 "$base" findings
row "push that changes only a comment of the values: issue" "0 open findings" push 1 "$base" findings

echo "== the gate, one rule taken out each"
wrong() { # NAME SED CHANGE RIGHT EVENT RC BASE OUTPUT
  sed "$2" "$gate" > "$fx/mutant.sh"; cmp -s "$gate" "$fx/mutant.sh" && { bad "$1: nothing was taken out"; return; }
  change "$3"; local got; got=$(run "$fx/mutant.sh" "$5" "$6" "$7" "$8"); [ "$got" != "$4" ] && ok "$1: noticed ('$got' instead of '$4')" || bad "$1: not noticed"; }
wrong "a changed entry never counts" "/repo:'/s/.*/  return 1/" "$ENTRY" "1" push 1 "$base" findings
wrong "a changed check never counts" '/<<<"\$names"/d' 'echo z >> drift/x.go' "1" pull_request 1 "$base" findings
wrong "an unreadable base does not count" 's/|| return 0/|| return 1/' "$NEITHER" "1" push 1 0000000000000000000000000000000000000000 findings
wrong "a failed fetch is read as findings" 's/^kind=not-run;.*/kind=findings/' "$NEITHER" "1" pull_request 1 "$base" not-run
wrong "nothing is recorded" 's/^record open .*/:/' "$NEITHER" "0 open not-run" schedule 1 "" not-run

echo "== the issue"
mkdir "$fx/bin"; cat > "$fx/bin/gh" <<'PY'
#!/usr/bin/env python3
# A made-up `gh api` for issues. STATE: a JSON list of issues. REFUSE: a method that is answered with an error.
import json, os, sys
a = sys.argv[2:]; method = a[a.index("-X") + 1]; path = next(x for x in a if x.startswith("repos/"))
f = dict(a[i + 1].split("=", 1) for i, x in enumerate(a) if x == "-f")
if os.environ.get("REFUSE") == method:
    sys.exit("gh: Resource not accessible by integration (HTTP 403)")
db = json.load(open(os.environ["STATE"]))
if method == "GET":
    print(json.dumps([i for i in db if i["state"] == f["state"] and i["user"]["login"] == f["creator"]]))
elif method == "POST":
    i = {"number": len(db) + 1, "state": "open", "title": f["title"], "body": f["body"], "user": {"login": "github-actions[bot]"}}
    db.append(i); print(json.dumps(i))
else:
    i = next(i for i in db if i["number"] == int(path.rsplit("/", 1)[1])); i.update({k: v for k, v in f.items() if k in ("body", "state")}); print(json.dumps(i))
json.dump(db, open(os.environ["STATE"], "w"))
PY
chmod +x "$fx/bin/gh"; export STATE="$fx/state.json"
say() { env PATH="$fx/bin:$PATH" REPO=o/r RUN_URL=https://example.invalid/1 ACTION="$1" KIND="$2" FINDINGS="${3:-}" LINES="${3:-}" REFUSE="${4:-}" bash "${5:-$issue}" > "$fx/said" 2>&1; }
db() { jq -r "$1" "$STATE"; }
want() { [ "$2" = "$3" ] && ok "$1" || { bad "$1: wanted '$3', got '$2'"; cat "$fx/said"; }; }
OPEN='[.[] | select(.state == "open" and .user.login == "github-actions[bot]" and (.title | startswith("Destinations")))] | length'
echo '[{"number":1,"state":"open","title":"Destinations and the installer'"'"'s pins differ","body":"by a person","user":{"login":"someone"}},{"number":2,"state":"open","title":"Something else","body":"x","user":{"login":"github-actions[bot]"}}]' > "$STATE"
say close agrees; want "nothing to close: green" "$?" 0
say open findings "  - one-component"; want "the first finding: green" "$?" 0; want "one issue is opened" "$(db "$OPEN")" 1
want "it names the step and the run" "$(db '.[2].body | contains("Destinations agree with the installer") and contains("https://example.invalid/1") and contains("found a difference")')" true
want "and carries nothing the comparison found" "$(db '.[2].body | contains("one-component")')" false
say open findings "  - two"; want "the next day: still one issue" "$(db "$OPEN")" 1
say open not-run; want "could not run: the same issue says so" "$(db '(length | tostring) + " " + (.[2].body | contains("could not run") | tostring)')" "3 true"
want "no mention in the text" "$(db '[.[2].body | contains("@")] | any')" false
jq '. + [.[2] + {number: 4}]' "$STATE" > "$fx/two" && mv "$fx/two" "$STATE"
say open findings "  - two"; want "two of them by accident: one is left" "$(db "$OPEN")" 1
say close agrees; want "agrees again: green" "$?" 0; want "the issue is closed" "$(db "$OPEN")" 0
want "a person's issue of the same title and another issue stay as they were" "$(db '[.[0:2][] | .state + " " + .body] | join(", ")')" "open by a person, open x"
say open findings "  - three"; want "a new difference opens a new issue" "$(db "$OPEN")" 1
for m in GET PATCH; do say open findings "  - x" $m; [ $? != 0 ] && ok "the issue cannot be written ($m refused): red" || bad "$m refused and still green"; done
say close agrees "" PATCH; [ $? != 0 ] && ok "it cannot be closed: red" || bad "closing refused and still green"
echo '[]' > "$STATE"; say open not-run "" POST; [ $? != 0 ] && ok "it cannot be opened: red" || bad "opening refused and still green"
say "" ""; [ $? != 0 ] && ok "the gate handed nothing on: red" || bad "nothing handed on and still green"
sed 's/^set -euo pipefail/set -u/; s/^found=.*/found=[]/; s/ | jq -er .number)/ || true)/' "$issue" > "$fx/mutant.sh"
say open not-run "" POST "$fx/mutant.sh"; [ $? = 0 ] && ok "a copy that swallows the refusal is green, so the case above is guarded" || bad "the copy is still red"
grep -q 'continue-on-error' "$flow" && bad "the workflow swallows a failure" || ok "the workflow swallows no failure"
[ "$(grep -c 'issues: write' "$flow")" = 1 ] && ok "one job may write issues" || bad "not exactly one job may write issues"
[ $fail = 0 ] && echo "ALL GREEN" || echo "RED"; exit $fail

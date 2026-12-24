#!/usr/bin/env bash
# Decides what the result of the live drift comparison (config.destinations.components against the installer's pins) means.
#   drift-gate.sh EVENT LIVE_RC BASE OUTPUT_FILE
# EVENT: the GitHub event name. LIVE_RC: the exit code of the live comparison. BASE: the pull request's base commit (only read for
# pull_request). OUTPUT_FILE: what the comparison printed.
# Exit 0 = the job may pass, 1 = it fails.
#  - the comparison agreed: pass.
#  - on a pull request, FINDINGS (the installer pins something the map does not know) that the pull request did not cause: a warning
#    and a line in the job summary, exit 0. The installer moved, not this change; the daily run and every push to main fail hard.
#  - the pull request itself touches the map's entries (a changed line with `repo:` in helm/nightly-review/values.yaml), the drift
#    package or this check: fail.
#  - anything else (a failed fetch, a push, a schedule, a dispatch): fail. A fetch that failed is never read as "installer moved".
set -u
event="${1:?event}"; rc="${2:?live rc}"; base="${3:-}"; out="${4:-/dev/null}"
summary() { [ -n "${GITHUB_STEP_SUMMARY:-}" ] && printf '%s\n' "$1" >> "$GITHUB_STEP_SUMMARY"; return 0; }
if [ "$rc" = 0 ]; then echo "drift: config.destinations.components agrees with the installer's pins"; exit 0; fi
findings=no; grep -q "has drifted from" "$out" 2>/dev/null && findings=yes
if [ "$event" = pull_request ] && [ "$findings" = yes ] && [ -n "$base" ]; then
  touched=no
  if git diff --name-only "$base"...HEAD | grep -qE '^(drift/|\.github/workflows/drift\.yaml$|hack/drift-gate\.sh$|hack/test-drift-gate\.sh$)'; then touched=yes; fi
  if git diff -U0 "$base"...HEAD -- helm/nightly-review/values.yaml | grep -qE '^[+-][^+-].*[[:space:]]repo:'; then touched=yes; fi
  if [ "$touched" = no ]; then
    echo "::warning title=drift::the installer pins components that config.destinations.components does not know; this pull request does not touch them (main and the daily run fail until they are added)"
    summary "### drift: warning only"
    summary "The installer pins components that config.destinations.components has no destination or reviewed reason for. This pull request touches neither the map nor the check, so it is not held back; main, the daily run and a manual run fail until the map is fixed."
    summary '```'; summary "$(grep -E '^\s+- ' "$out" | head -20)"; summary '```'
    exit 0
  fi
  echo "drift: this pull request touches the destinations or the check, so the comparison stays hard"
fi
echo "::error title=drift::config.destinations.components has drifted from the installer's pins, or the comparison could not run"
exit 1

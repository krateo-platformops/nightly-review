#!/usr/bin/env bash
# Decides what the result of the live drift comparison (config.destinations.components against the installer's pins) means.
#   drift-gate.sh EVENT LIVE_RC BASE OUTPUT_FILE
# EVENT: the GitHub event name. LIVE_RC: the exit code of the live comparison. BASE: the commit before the change (the pull
# request's base, or the commit main was on before a push). OUTPUT_FILE: what the comparison printed.
#
#                                                        FINDINGS               THE COMPARISON COULD NOT RUN
#   pull request or push that touches the map or check   fail                   fail
#   any other pull request                               pass, a warning        fail
#   any other push, the daily run, a manual run          pass, action=open      pass, action=open
#
# FINDINGS: the installer pins something the map does not know. The installer moved, not this change, so it is recorded in an
# issue instead of holding back main. action=open and action=close (the comparison agreed; not on a pull request) are written to
# GITHUB_OUTPUT with the text for the issue; the workflow's second job writes it, and FAILS when it cannot: a comparison that did
# not run never stays invisible.
# Touching: a changed line with `repo:` in helm/nightly-review/values.yaml, the drift package, or this check's own files. When
# the change cannot be read, it counts as touching.
# Exit 0 = the job may pass, 1 = it fails.
set -u
event="${1:?event}"; rc="${2:?live rc}"; base="${3:-}"; out="${4:-/dev/null}"
summary() { [ -n "${GITHUB_STEP_SUMMARY:-}" ] && printf '%s\n' "$1" >> "$GITHUB_STEP_SUMMARY"; return 0; }
lines() { grep -E '^[[:space:]]+- ' "$out" | sed 's/^[[:space:]]*/  /' | tr -d '`' | cut -c1-300 | head -20; }
record() { # ACTION KIND: for the job that writes the issue
  [ -n "${GITHUB_OUTPUT:-}" ] || return 0
  local end="end_$$_${RANDOM}${RANDOM}"
  { echo "action=$1"; echo "kind=$2"; echo "lines<<$end"; [ "$2" = findings ] && lines; echo "$end"; } >> "$GITHUB_OUTPUT"
}
touches() {
  local names map
  names=$(git diff --name-only "$base"...HEAD 2>/dev/null) || return 0
  map=$(git diff -U0 "$base"...HEAD -- helm/nightly-review/values.yaml 2>/dev/null) || return 0
  grep -qE '^(drift/|\.github/workflows/drift\.yaml$|hack/(test-)?drift-(gate|issue)\.sh$)' <<<"$names" && return 0
  grep -qE '^[+-][^+-].*[[:space:]]repo:' <<<"$map"
}
if [ "$rc" = 0 ]; then
  echo "drift: config.destinations.components agrees with the installer's pins"
  [ "$event" = pull_request ] || record close agrees
  exit 0
fi
kind=not-run; grep -q "has drifted from" "$out" 2>/dev/null && kind=findings
case "$event" in
  pull_request|push)
    if [ -z "$base" ] || touches; then
      echo "drift: this change touches the destinations or the check, or cannot be read, so the comparison stays hard"
      echo "::error title=drift::config.destinations.components has drifted from the installer's pins, or the comparison could not run"
      exit 1
    fi;;
esac
if [ "$event" = pull_request ]; then
  if [ "$kind" = findings ]; then
    echo "::warning title=drift::the installer pins components that config.destinations.components does not know; this pull request does not touch them (the daily run records them in an issue)"
    summary "### drift: warning only"
    summary "The installer pins components that config.destinations.components has no destination or reviewed reason for. This pull request touches neither the map nor the check, so it is not held back; the daily run records them in an issue."
    summary '```'; summary "$(lines)"; summary '```'
    exit 0
  fi
  echo "::error title=drift::the comparison with the installer's pins could not run"
  exit 1
fi
echo "::warning title=drift::$([ "$kind" = findings ] && echo "config.destinations.components has drifted from the installer's pins" || echo "the comparison with the installer's pins could not run"); the next job records it in an issue"
record open "$kind"
exit 0

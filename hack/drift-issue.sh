#!/usr/bin/env bash
# Keeps ONE issue about the drift comparison: opened or updated while the map and the installer's pins differ or the comparison
# cannot run, closed when they agree again.
#   ACTION=open|close KIND=findings|not-run|agrees FINDINGS=... RUN_URL=... REPO=owner/name drift-issue.sh
# Any answer of the API that is not a success makes this fail, and with it the run: what it could not record must be seen there.
# The issue is found by its title AND its author, so an issue somebody else opens under this title is left alone.
set -euo pipefail
TITLE="Destinations and the installer's pins differ"
AUTHOR="github-actions[bot]"
: "${ACTION:?}" "${KIND:?}" "${REPO:?}" "${RUN_URL:?}"
# the oldest first; more than one can exist only if two runs opened it at the same moment
found=$(gh api -X GET "repos/$REPO/issues" -f state=open -f creator="$AUTHOR" -f sort=created -f direction=asc -f per_page=100)
numbers=$(jq -r --arg t "$TITLE" --arg a "$AUTHOR" '.[] | select(.title == $t and .user.login == $a and .pull_request == null) | .number' <<<"$found")
close() { # NUMBER
  gh api -X PATCH "repos/$REPO/issues/$1" -f state=closed -f state_reason=completed >/dev/null; echo "drift: issue $1 closed"; }
case "$ACTION" in
  close)
    for n in $numbers; do close "$n"; done
    [ -n "$numbers" ] || echo "drift: no open issue";;
  open)
    if [ "$KIND" = findings ]; then
      body="The installer pins components for which \`config.destinations.components\` has no fitting destination, and \`drift/unmapped-components.yaml\` no reviewed reason:

\`\`\`
${FINDINGS:-}
\`\`\`

Add the destination or the reason."
    else
      body="The comparison of \`config.destinations.components\` with the installer's pins could not run, so it is not known whether they agree. The run says why."
    fi
    body="$body

Last run: $RUN_URL
This issue is updated by the \`drift\` workflow and closed by it when the comparison agrees."
    first=$(head -n1 <<<"$numbers")
    if [ -z "$first" ]; then
      n=$(gh api -X POST "repos/$REPO/issues" -f title="$TITLE" -f body="$body" | jq -er .number); echo "drift: issue $n opened"
    else
      gh api -X PATCH "repos/$REPO/issues/$first" -f body="$body" >/dev/null; echo "drift: issue $first updated"
      for n in $(tail -n +2 <<<"$numbers"); do close "$n"; done
    fi;;
  *) echo "::error title=drift::unknown action $ACTION"; exit 1;;
esac

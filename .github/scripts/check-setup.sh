#!/usr/bin/env bash
# Stops the action when the calling workflow is set up unsafely (M8).
# review: must be pull_request with the PR's BASE branch checked out (never the PR's code), or
#         workflow_run (archreview-forks.yml) with the default branch checked out.
# index:  must run on the default branch (push / schedule / manual), the only place caches are saved.
# setup:  the one-time review of main: started by hand (workflow_dispatch) on the default branch.
# Env: MODE EVENT REF DEFAULT_BRANCH BASE_REF PR_HEAD_SHA MERGE_SHA WORKSPACE
set -uo pipefail
fail() { echo "::error::$1"; exit 1; }

head=$(git -C "$WORKSPACE" rev-parse HEAD 2>/dev/null) || fail "No checkout found: add actions/checkout before this action."

case "$MODE" in
  review)
    if [ "$EVENT" = "workflow_run" ]; then
      [ "$head" != "${PR_HEAD_SHA:-}" ] || fail "The checkout is the fork PR's code ($head). archreview-forks.yml checks out the default branch: actions/checkout with no ref."
      [ "$head" = "${MERGE_SHA:-}" ] && [ -n "$DEFAULT_BRANCH" ] && [ "$REF" = "refs/heads/$DEFAULT_BRANCH" ] \
        || fail "archreview-forks.yml must check out the default branch (actions/checkout with no ref), got $REF at ${head:0:7}."
      echo "Setup OK: mode review (fork PR) on workflow_run at ${head:0:7}"
      exit 0
    fi
    [ "$EVENT" = "pull_request" ] || fail "mode: review runs on pull_request (got $EVENT). Use the template workflow."
    fix='Never check out the PR'"'"'s code: use actions/checkout with ref: ${{ github.base_ref }}.'
    if [ "$head" = "${PR_HEAD_SHA:-}" ] || [ "$head" = "${MERGE_SHA:-}" ]; then
      fail "The checkout is the PR's code ($head). $fix"
    fi
    branch=$(git -C "$WORKSPACE" rev-parse --abbrev-ref HEAD)
    [ -n "${BASE_REF:-}" ] && [ "$branch" = "$BASE_REF" ] || fail "The checkout is '$branch', not the PR's base branch (${BASE_REF:-unknown}). $fix"
    ;;
  index)
    case "$EVENT" in
      push|schedule|workflow_dispatch) ;;
      *) fail "mode: index runs on push, schedule or workflow_dispatch (got $EVENT)." ;;
    esac
    if [ -n "$DEFAULT_BRANCH" ] && [ "$REF" != "refs/heads/$DEFAULT_BRANCH" ]; then
      fail "mode: index must run on the default branch ($DEFAULT_BRANCH), not $REF."
    fi
    ;;
  setup)
    [ "$EVENT" = "workflow_dispatch" ] || fail "mode: setup is started by hand (workflow_dispatch), got $EVENT."
    if [ -n "$DEFAULT_BRANCH" ] && [ "$REF" != "refs/heads/$DEFAULT_BRANCH" ]; then
      fail "mode: setup must run on the default branch ($DEFAULT_BRANCH), not $REF."
    fi
    ;;
  *) fail "mode must be 'review', 'index' or 'setup' (got '$MODE')." ;;
esac
echo "Setup OK: mode $MODE on $EVENT at ${head:0:7}"

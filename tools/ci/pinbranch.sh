#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 opnsense-api-go contributors
# SPDX-License-Identifier: BSD-2-Clause
# Moves pinned files (a spec commit, a data release, embedded data) on
# main through a branch whose CI passed, without a person: the one
# implementation behind spec-update.yml here and the provider's data job
# (which takes it from this module, as tools/ci/catalog.sh).
#
#   tools/ci/pinbranch.sh cleanup    delete merged branches PIN_PREFIX/...
#   tools/ci/pinbranch.sh propose    propose PIN_KEY, or carry its branch on
#   tools/ci/pinbranch.sh current    main holds the newest state: close
#                                    every open proposal (one left behind
#                                    when main got the pins another way
#                                    can no longer land and would stay open)
#
# Run in a checkout of main with the job token in GH_TOKEN (contents,
# pull-requests and actions: write). Environment:
#   PIN_PREFIX    branch prefix, e.g. spec-pin
#   PIN_KEY       the new state, part of the branch name
#   PIN_FILES     the files the branch may change, space separated
#   PIN_TITLE     commit message and pull request title
#   PIN_APPLY     shell command that writes the new files into the work tree
#   PIN_WORKFLOW  the workflow whose run on the branch decides (ci.yml)
#   PIN_CODEQL    1: start codeql.yml for the pull request (a pull request
#                 opened by the job token starts no workflow itself)
#   PIN_BASE      optional: the commit of main the new files were computed
#                 on; when main changed any of PIN_FILES since, nothing is
#                 proposed (the next run computes them afresh), so a change
#                 made on main in between is not overwritten
#
# propose: the branch is PIN_PREFIX/PIN_KEY-<main>. A branch of the prefix
# made on another main or for another key is closed and deleted. Without
# the branch: commit PIN_FILES as the workflow bot, push the branch, start
# PIN_WORKFLOW on it, open a pull request with auto-merge (rebase). With
# it, PIN_WORKFLOW's newest run there decides: running, wait; none, start
# it; passed, merge it if it is one commit on main that changes PIN_FILES
# only (auto-merge may not have fired); failed once, run its failed jobs
# again (a VM or a mirror can fail by chance); failed twice, delete the
# branch, so the next run proposes it afresh, and fail.
set -euo pipefail

: "${GITHUB_REPOSITORY:?}" "${PIN_PREFIX:?}"
summary() { echo "$1" | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"; }
bot=(-c user.name='github-actions[bot]' -c user.email='41898282+github-actions[bot]@users.noreply.github.com')

cleanup() {
  # GitHub's "delete head branches" does not act on a merge by GitHub
  # Actions (client PR #3, 2026-11-25)
  local merged
  for merged in $(gh pr list -R "$GITHUB_REPOSITORY" --base main --state merged --limit 20 --json headRefName \
    -q ".[] | select(.headRefName | startswith(\"$PIN_PREFIX/\")) | .headRefName"); do
    if git ls-remote --exit-code --heads origin "$merged" >/dev/null; then
      gh api -X DELETE "repos/$GITHUB_REPOSITORY/git/refs/heads/$merged" >/dev/null
      echo "deleted merged $merged"
    fi
  done
}

open_pr() { # the pull request of $branch, opened if missing
  local url
  url=$(gh pr list -R "$GITHUB_REPOSITORY" --head "$branch" --base main --state open --json url -q '.[0].url // empty')
  [ -n "$url" ] || url=$(gh pr create -R "$GITHUB_REPOSITORY" --base main --head "$branch" --title "$PIN_TITLE" \
    --body "Opened by the pin job. $PIN_WORKFLOW runs on this branch; auto-merge merges it when \"ci passed\" is green.")
  echo "$url"
}

retire() { # every branch PIN_PREFIX/... but $1, and its pull request
  local old
  for old in $(git ls-remote --heads origin "$PIN_PREFIX/*" | sed 's|.*refs/heads/||'); do
    [ "$old" != "${1:-}" ] || continue
    if [ -n "$(gh pr list -R "$GITHUB_REPOSITORY" --head "$old" --state open --json number -q '.[0].number // empty')" ]; then
      gh pr close "$old" -R "$GITHUB_REPOSITORY" --delete-branch --comment "superseded; $2"
    else
      gh api -X DELETE "repos/$GITHUB_REPOSITORY/git/refs/heads/$old" >/dev/null
    fi
    echo "removed $old"
  done
}

propose() {
  : "${PIN_KEY:?}" "${PIN_FILES:?}" "${PIN_TITLE:?}" "${PIN_APPLY:?}" "${PIN_WORKFLOW:?}"
  local base id state attempt sha tip cmp files f url
  base=$(git rev-parse HEAD)
  branch="$PIN_PREFIX/$PIN_KEY-${base:0:12}"
  # a branch made on another main, or for another state, no longer lands
  # what was tested: close it, this run proposes afresh
  retire "$branch" "the pin job proposes $branch"
  if ! git ls-remote --exit-code origin "refs/heads/$branch" >/dev/null; then
    if [ -n "${PIN_BASE:-}" ] && [ "$PIN_BASE" != "$base" ]; then
      [[ "$PIN_BASE" =~ ^[0-9a-f]{40}$ ]] || { echo "::error::PIN_BASE is not a commit: $PIN_BASE"; return 1; }
      local moved
      moved=$(gh api "repos/$GITHUB_REPOSITORY/compare/$PIN_BASE...$base" --jq '.files[].filename' |
        grep -xF -f <(tr ' ' '\n' <<<"$PIN_FILES") || true)
      if [ -n "$moved" ]; then
        summary "main changed $(tr '\n' ' ' <<<"$moved")since the new files were computed on ${PIN_BASE:0:12}; nothing proposed, the next run computes them afresh"
        return 0
      fi
    fi
    bash -c "$PIN_APPLY"
    read -ra files <<<"$PIN_FILES"
    git add -- "${files[@]}"
    if git diff --cached --quiet; then
      summary "nothing to pin: $PIN_FILES unchanged"
      return 0
    fi
    git "${bot[@]}" commit -q -m "$PIN_TITLE" -- "${files[@]}"
    git push -q origin "HEAD:refs/heads/$branch"
    gh workflow run "$PIN_WORKFLOW" -R "$GITHUB_REPOSITORY" --ref "$branch"
    url=$(open_pr)
    gh pr merge "$url" -R "$GITHUB_REPOSITORY" --auto --rebase
    [ "${PIN_CODEQL:-0}" != 1 ] || gh workflow run codeql.yml -R "$GITHUB_REPOSITORY" --ref main -f pr="${url##*/}"
    summary "proposed $branch ($url, auto-merge on); $PIN_WORKFLOW started"
    return 0
  fi
  read -r id state attempt sha < <(gh run list -R "$GITHUB_REPOSITORY" -w "$PIN_WORKFLOW" -b "$branch" -e workflow_dispatch -L 1 \
    --json databaseId,status,conclusion,attempt,headSha \
    -q '.[0] | if . == null then "- none 0 -" elif .status != "completed" then "\(.databaseId) running \(.attempt) -" else "\(.databaseId) \(.conclusion) \(.attempt) \(.headSha)" end')
  case "$state" in
    running) summary "$PIN_WORKFLOW on $branch is running" ;;
    none)
      gh workflow run "$PIN_WORKFLOW" -R "$GITHUB_REPOSITORY" --ref "$branch"
      summary "started $PIN_WORKFLOW on $branch" ;;
    success)
      tip=$(git ls-remote origin "refs/heads/$branch" | cut -f1)
      [ "$tip" = "$sha" ] || { echo "::error::$branch is at ${tip:0:12}, but $PIN_WORKFLOW passed on ${sha:0:12}"; return 1; }
      # one commit on main, changing the pinned files only: a pin is tested
      # with the code it lands on
      cmp=$(gh api "repos/$GITHUB_REPOSITORY/compare/$base...$sha")
      if [ "$(jq .ahead_by <<<"$cmp")" != 1 ] || [ "$(jq .behind_by <<<"$cmp")" != 0 ]; then
        echo "::error::$branch must be one commit on main"; return 1
      fi
      for f in $(jq -r '.files[].filename' <<<"$cmp"); do
        [[ " $PIN_FILES " == *" $f "* ]] || { echo "::error::$branch changes $f, which is not among $PIN_FILES"; return 1; }
      done
      url=$(open_pr)
      gh pr merge "$url" -R "$GITHUB_REPOSITORY" --rebase --match-head-commit "$sha"
      summary "merged $url: $PIN_TITLE, tested by $PIN_WORKFLOW on $branch" ;;
    *)
      if [ "$attempt" = 1 ]; then
        gh run rerun "$id" -R "$GITHUB_REPOSITORY" --failed
        echo "::warning::$PIN_WORKFLOW on $branch: $state; started its failed jobs once more (run $id)"
      else
        gh api -X DELETE "repos/$GITHUB_REPOSITORY/git/refs/heads/$branch" >/dev/null
        echo "::error::$PIN_WORKFLOW on $branch: $state twice (run $id); branch deleted, the next run proposes it again"
        return 1
      fi ;;
  esac
}

case "${1:-}" in
  cleanup) cleanup ;;
  propose) propose ;;
  current) retire "" "main holds the newest state already" ;;
  *) sed -n '4,39p' "$0"; exit 2 ;;
esac

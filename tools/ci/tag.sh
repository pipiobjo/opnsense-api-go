#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 opnsense-api-go contributors
# SPDX-License-Identifier: BSD-2-Clause
# Tags a release, for a maintainer:
#
#   tools/ci/tag.sh vX.Y.Z [COMMIT]     # default COMMIT: origin/main
#
# The tag is the publication: the Go module proxy serves it at once, and
# the ruleset never lets it move or go. So before it is made: the commit
# is on main, its required check "ci passed" succeeded (a check run of a
# push, or the commit status of a dispatched run), and the version is
# newer than every release (review board RB-19). Then an annotated tag
# is pushed, which starts release.yml. REPO (owner/name) defaults to the
# repository of origin.
set -euo pipefail
tag="${1:?usage: tools/ci/tag.sh vX.Y.Z [COMMIT]}"
commit="${2:-origin/main}"
die() { echo "error: $*" >&2; exit 1; }
[[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] || die "$tag is not vMAJOR.MINOR.PATCH[-pre]"
git fetch -q origin main --tags
sha=$(git rev-parse --verify "$commit^{commit}") || die "no commit $commit"
git merge-base --is-ancestor "$sha" origin/main || die "${sha:0:12} is not on main"
repo="${REPO:-$(gh repo view --json nameWithOwner -q .nameWithOwner)}"
runs=$(gh api "repos/$repo/commits/$sha/check-runs?check_name=ci%20passed" --jq '[.check_runs[].conclusion]')
statuses=$(gh api "repos/$repo/commits/$sha/status" --jq '[.statuses[] | select(.context == "ci passed") | .state]')
jq -e 'any(. == "success")' <<<"$runs" >/dev/null || jq -e 'any(. == "success")' <<<"$statuses" >/dev/null \
  || die "\"ci passed\" has not succeeded on ${sha:0:12} (check runs: $runs, statuses: $statuses)"
git rev-parse -q --verify "refs/tags/$tag" >/dev/null && die "$tag exists"
last=$(git tag --list 'v[0-9]*' --sort=-v:refname | head -n 1)
if [ -n "$last" ] && [ "$(printf '%s\n%s\n' "$last" "$tag" | sort -V | tail -n 1)" != "$tag" ]; then
  die "$tag is not newer than $last"
fi
git tag -a "$tag" -m "$tag" "$sha"
git push -q origin "refs/tags/$tag"
echo "tagged $tag on ${sha:0:12}; release.yml runs on it"

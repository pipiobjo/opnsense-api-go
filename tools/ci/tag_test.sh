#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 opnsense-api-go contributors
# SPDX-License-Identifier: BSD-2-Clause
# Tests of tools/ci/tag.sh: a local bare repository plays origin, a fake
# gh answers the check runs and statuses from files.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
fails=0
check() { # check NAME TEXT PATTERN
  if grep -qF -- "$3" <<<"$2"; then echo "ok   $1"; else echo "FAIL $1: missing '$3'"; printf '     %s\n' "$2"; fails=$((fails + 1)); fi
}

export STATE="$T/state" REPO=o/r
# an annotated tag needs an identity; a CI runner has none
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.com GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.com
mkdir -p "$STATE" "$T/bin"
cat > "$T/bin/gh" <<'GH'
#!/usr/bin/env bash
case "$*" in
  *check-runs*) cat "$STATE/runs" 2>/dev/null || echo '[]' ;;
  *"/status "*) cat "$STATE/statuses" 2>/dev/null || echo '[]' ;;
esac
GH
chmod +x "$T/bin/gh"
export PATH="$T/bin:$PATH"

git init -q --bare -b main "$T/origin.git"
git clone -q "$T/origin.git" "$T/work" 2>/dev/null
cd "$T/work"
c() { git -c user.name=t -c user.email=t@example.com commit -q --allow-empty -m "$1"; }
c one && git push -q origin HEAD:main
run() { (bash "$HERE/tag.sh" "$@" 2>&1) || echo "tag.sh exited $?"; }
remote_tags() { git ls-remote --tags origin; }

echo '["failure"]' > "$STATE/runs"
check "ci passed failed: no tag" "$(run v0.1.0)" '"ci passed" has not succeeded'
check "ci passed failed: nothing pushed" "tags: $(remote_tags | wc -l)" "tags: 0"
echo '["success"]' > "$STATE/runs"
check "not a version" "$(run 0.1.0)" "is not vMAJOR.MINOR.PATCH"
git checkout -q -b side && c side && side=$(git rev-parse HEAD) && git checkout -q main
check "not on main: no tag" "$(run v0.1.0 "$side")" "is not on main"
check "ci passed green: tagged" "$(run v0.1.0)" "tagged v0.1.0"
check "the tag is on origin" "$(remote_tags)" "refs/tags/v0.1.0"
c two && git push -q origin HEAD:main
check "an older version is refused" "$(run v0.0.9)" "is not newer than v0.1.0"
check "an existing tag is refused" "$(run v0.1.0)" "v0.1.0 exists"
echo '[]' > "$STATE/runs" && echo '["success"]' > "$STATE/statuses"
check "a dispatched run's commit status counts" "$(run v0.2.0)" "tagged v0.2.0"

echo
if [ "$fails" -gt 0 ]; then echo "$fails failed"; exit 1; fi
echo "all passed"

#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 opnsense-api-go contributors
# SPDX-License-Identifier: BSD-2-Clause
# Tests of tools/ci/pinbranch.sh: a local bare repository plays origin, a
# fake gh records its calls and answers from files.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
fails=0
check() { # check NAME TEXT PATTERN [absent]
  if [ "${4:-}" = absent ]; then
    if grep -qF -- "$3" <<<"$2"; then echo "FAIL $1: unexpected '$3'"; fails=$((fails + 1)); else echo "ok   $1"; fi
  else
    if grep -qF -- "$3" <<<"$2"; then echo "ok   $1"; else echo "FAIL $1: missing '$3'"; printf '     %s\n' "$2"; fails=$((fails + 1)); fi
  fi
}

export STATE="$T/state" ORIGIN="$T/origin.git"
mkdir -p "$STATE" "$T/bin"
cat > "$T/bin/gh" <<'GH'
#!/usr/bin/env bash
echo "gh $*" >> "$STATE/calls"
args=" $* "
case "$1 $2" in
  "pr list")
    case "$args" in
      *" merged "*) cat "$STATE/merged" 2>/dev/null || true ;;
      *"number"*) [ ! -f "$STATE/open_pr" ] || echo 7 ;;
      *"url"*) [ ! -f "$STATE/open_pr" ] || cat "$STATE/open_pr" ;;
    esac ;;
  "pr create") echo "https://github.com/o/r/pull/9" | tee "$STATE/open_pr" ;;
  "pr close") git -C "$ORIGIN" update-ref -d "refs/heads/$3" ;;
  "run list") cat "$STATE/run" 2>/dev/null || echo "- none 0 -" ;;
  "api -X") git -C "$ORIGIN" update-ref -d "refs/heads/${4#repos/*/git/refs/heads/}" ;;
  "api repos/"*) cat "$STATE/compare" ;;
esac
exit 0
GH
chmod +x "$T/bin/gh"
export PATH="$T/bin:$PATH" GITHUB_REPOSITORY=o/r GITHUB_STEP_SUMMARY="$T/summary"
export PIN_PREFIX=spec-pin PIN_FILES="pin/a pin/b" PIN_TITLE="ci: pin x" PIN_WORKFLOW=ci.yml PIN_APPLY='echo new > pin/a'

git init -q --bare -b main "$ORIGIN"
git clone -q "$ORIGIN" "$T/work" 2>/dev/null
cd "$T/work"
mkdir pin && echo old > pin/a && echo old > pin/b && echo code > main.go
git add . && git -c user.name=t -c user.email=t@example.com commit -qm init && git push -q origin HEAD:main
base=$(git rev-parse HEAD)
branch="spec-pin/k1-${base:0:12}"
run() { : > "$STATE/calls"; (cd "$T/work" && git checkout -q main && git reset -q --hard origin/main && PIN_KEY="${KEY:-k1}" bash "$HERE/pinbranch.sh" "$@" 2>&1) || echo "pinbranch.sh exited $?"; }
calls() { cat "$STATE/calls"; }

out=$(run propose)
check "new state: branch pushed" "$(git ls-remote origin)" "refs/heads/$branch"
check "new state: CI started on it" "$(calls)" "gh workflow run ci.yml -R o/r --ref $branch"
check "new state: pull request with auto-merge" "$(calls)" "gh pr merge https://github.com/o/r/pull/9 -R o/r --auto --rebase"
check "new state: no CodeQL unless asked" "$(calls)" "codeql.yml" absent
tip=$(git ls-remote origin "refs/heads/$branch" | cut -f1)
check "the commit changes the pinned file" "$(git show --stat --format=%an "$tip")" "pin/a"
check "made by the workflow bot" "$(git show -s --format=%an "$tip")" "github-actions[bot]"

echo "1 running 1 -" > "$STATE/run"
out=$(run propose)
check "running: waits" "$out" "ci.yml on $branch is running"
check "running: no merge" "$(calls)" "pr merge" absent

echo "- none 0 -" > "$STATE/run"
out=$(run propose)
check "no run: started" "$(calls)" "gh workflow run ci.yml -R o/r --ref $branch"

echo "5 success 1 $tip" > "$STATE/run"
echo '{"ahead_by":1,"behind_by":0,"files":[{"filename":"pin/a"}]}' > "$STATE/compare"
out=$(run propose)
check "passed: merged on the tested commit" "$(calls)" "gh pr merge https://github.com/o/r/pull/9 -R o/r --rebase --match-head-commit $tip"

echo '{"ahead_by":1,"behind_by":0,"files":[{"filename":"pin/a"},{"filename":"main.go"}]}' > "$STATE/compare"
out=$(run propose)
check "passed, but code changed: refused" "$out" "changes main.go, which is not among pin/a pin/b"
check "passed, but code changed: not merged" "$(calls)" "pr merge" absent
check "passed, but code changed: fails" "$out" "pinbranch.sh exited 1"

echo '{"ahead_by":2,"behind_by":0,"files":[{"filename":"pin/a"}]}' > "$STATE/compare"
out=$(run propose)
check "passed, two commits: refused" "$out" "must be one commit on main"

echo "5 success 1 0000000" > "$STATE/run"
out=$(run propose)
check "passed on another commit: refused" "$out" "but ci.yml passed on 0000000"

echo "5 failure 1 $tip" > "$STATE/run"
out=$(run propose)
check "failed once: its failed jobs again" "$(calls)" "gh run rerun 5 -R o/r --failed"
check "failed once: branch kept" "$(git ls-remote origin)" "refs/heads/$branch"

echo "5 failure 2 $tip" > "$STATE/run"
out=$(run propose)
check "failed twice: fails" "$out" "pinbranch.sh exited 1"
check "failed twice: branch deleted" "$(git ls-remote origin)" "refs/heads/$branch" absent

rm -f "$STATE/run" "$STATE/open_pr"
out=$(run propose)
check "afresh after the deletion" "$(git ls-remote origin)" "refs/heads/$branch"
out=$(KEY=k2 PIN_CODEQL=1 run propose)
check "another state: the old branch goes" "$(git ls-remote origin)" "refs/heads/$branch" absent
check "another state: its own branch" "$(git ls-remote origin)" "refs/heads/spec-pin/k2-${base:0:12}"
check "with PIN_CODEQL: CodeQL for the pull request" "$(calls)" "gh workflow run codeql.yml -R o/r --ref main -f pr=9"

echo "spec-pin/k2-${base:0:12}" > "$STATE/merged"
out=$(run cleanup)
check "cleanup: a merged branch is deleted" "$(git ls-remote origin)" "spec-pin/k2" absent

out=$(KEY=k3 PIN_APPLY=true run propose)
check "nothing changed: nothing pinned" "$out" "nothing to pin"
check "nothing changed: no branch" "$(git ls-remote origin)" "spec-pin/k3" absent

# PIN_BASE (review board RB-31): files computed on an older main are not
# copied over a main that changed them since (the fake gh answers the
# compare with the changed file names)
old_base=0123456789abcdef0123456789abcdef01234567
cp "$STATE/compare" "$STATE/compare.keep" 2>/dev/null || true
printf 'main.go\n' > "$STATE/compare"
out=$(KEY=k5 PIN_BASE=$old_base run propose)
check "base moved, pinned files untouched: proposed" "$(git ls-remote origin)" "spec-pin/k5"
check "base moved: compared from the base" "$(calls)" "gh api repos/o/r/compare/$old_base...$base"
printf 'pin/b\n' > "$STATE/compare"
out=$(KEY=k6 PIN_BASE=$old_base run propose)
check "main changed a pinned file since: nothing proposed" "$out" "nothing proposed, the next run computes them afresh"
check "main changed a pinned file since: no branch" "$(git ls-remote origin)" "spec-pin/k6" absent
out=$(KEY=k7 PIN_BASE=$base run propose)
check "base is main: no compare, proposed" "$(git ls-remote origin)" "spec-pin/k7"
out=$(KEY=k8 PIN_BASE=nope run propose)
check "a base that is no commit: refused" "$out" "PIN_BASE is not a commit"
mv "$STATE/compare.keep" "$STATE/compare" 2>/dev/null || rm -f "$STATE/compare"

# main got the pins another way (a person pinned by hand): the open
# proposal can no longer land, and no later "propose" would close it
out=$(KEY=k9 run propose)
echo https://github.com/o/r/pull/9 > "$STATE/open_pr"
out=$(run current)
check "current: an open proposal is closed" "$(calls)" "gh pr close spec-pin/k9-${base:0:12} -R o/r --delete-branch"
check "current: its branch goes" "$(git ls-remote origin)" "spec-pin/k9" absent
rm -f "$STATE/open_pr"

out=$(run bogus)
check "unknown command: usage" "$out" "pinbranch.sh exited 2"

echo
if [ "$fails" -gt 0 ]; then echo "$fails failed"; exit 1; fi
echo "all passed"

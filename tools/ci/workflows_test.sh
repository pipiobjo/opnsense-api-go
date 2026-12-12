#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 opnsense-api-go contributors
# SPDX-License-Identifier: BSD-2-Clause
# Static checks of the workflows that a run cannot show: a check that
# never runs is green. From 2026-12-06 to 2026-12-12 the coverage floor,
# govulncheck, SBOM and fuzzing ran only for Go "1.27", which the matrix
# no longer had.
set -euo pipefail
cd "$(dirname "$0")/../.."
fails=0
check() { if "${@:2}" >/dev/null 2>&1; then echo "ok   $1"; else echo "FAIL $1"; fails=$((fails + 1)); fi; }
ci=.github/workflows/ci.yml
check "ci.yml: no step bound to a Go version string" bash -c "! grep -qE 'matrix\.go *==' $ci"
once=$(awk '/^        include:/{f=1} f && /- go:/{print $3; exit}' $ci)
check "ci.yml: the once entry ($once) is a version of the matrix" grep -qw -- "$once" <<<"$(sed -n 's/^        go: \[\(.*\)\]$/\1/p' $ci | tr -d '"')"
check "ci.yml: the once-only checks name matrix.once" grep -q 'if: matrix.once' $ci

if [ "$fails" = 0 ]; then echo "all passed"; else echo "$fails failed"; exit 1; fi

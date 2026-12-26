#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 opnsense-api-go contributors
# SPDX-License-Identifier: BSD-2-Clause
# Tests of tools/ci/matrix.sh on a small catalog.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
cat > "$T/catalog.json" <<'JSON'
{"frozen_series": ["25.7"], "releases": [
  {"series": "25.7", "release": "25.7.11", "current": "a", "compositions": [{"id": "a", "verified": {}}]},
  {"series": "26.7", "release": "26.7.9",  "current": "b", "compositions": [{"id": "b", "verified": {}}]},
  {"series": "26.7", "release": "26.7.10", "current": "c", "compositions": [{"id": "c", "verified": {}}]},
  {"series": "26.7", "release": "26.7.11", "current": "e", "compositions": [{"id": "d", "verified": {}}, {"id": "e"}]},
  {"series": "26.1", "release": "26.1.2",  "current": "f", "compositions": [{"id": "f"}]}
]}
JSON
got=$(bash "$HERE/matrix.sh" "$T/catalog.json")
# 26.7.11's current composition is unverified (an older one does not count),
# 26.7.10 beats 26.7.9 by number, 26.1 has nothing verified, 25.7 is frozen
want='[{"series":"25.7","release":"25.7.11","frozen":true},{"series":"26.7","release":"26.7.10","frozen":false}]'
if [ "$got" = "$want" ]; then echo "ok   matrix"; else echo "FAIL matrix: got $got, want $want"; exit 1; fi

#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 opnsense-api-go contributors
# SPDX-License-Identifier: BSD-2-Clause
# The test matrix of a capability data state: the newest verified release
# of each series, as a JSON list of {series, release, frozen} on one line
# (frozen: the spec no longer tests the series, its ADR 0026, so tests on
# a VM leave it out, tests without one keep it).
#
#   tools/ci/matrix.sh CATALOG_JSON
#
# The one place this is computed: tools/ci/catalog.sh prints it for the
# downloaded data, the spec's tools/chain-check.sh for a local build.
set -euo pipefail
jq -c '(.frozen_series // []) as $frozen | .releases | group_by(.series)
  | map(map(select(. as $r | any($r.compositions[]; .id == $r.current and .verified != null)))
        | select(length > 0) | max_by(.release | split(".") | map(tonumber? // 0))
        | {series, release, frozen: (.series as $s | $frozen | index($s) != null)})' "${1:?usage: matrix.sh CATALOG_JSON}"

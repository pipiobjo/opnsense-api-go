#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 opnsense-api-go contributors
# SPDX-License-Identifier: BSD-2-Clause
# Refresh the unit tests' capability data from real data of
# opnsense-api-spec, trimmed to what the tests use:
#
#   tools/testdata.sh SRC      SRC: an unpacked catalog (catalog.json and
#                              capabilities/), e.g. from tools/ci/catalog.sh
#
# Keeps the whole catalog (all releases and cores, for the resolver
# tests), the core document without resources (detection), and os-frr
# with its OSPF resources (the fake firewall's resources), the JSON
# Schema of the format, and the version-order table (version-order.json,
# the same file the spec's version comparison is tested against; from SRC
# if the catalog has it, else from the spec at the commit in
# tools/ci/spec-ref).
# A second set, testdata/forms, has the core of the newest release of each
# tested series with one resource of every form that needs a request, an answer
# or an activation of its own (CORE below, without the field probes), and the
# statements (statements.json: what a consumer does because of each key of the
# data; opnsense/statements_test.go). Tests refer to
# fragments by package and version (fragmentOf), never by hash, so a
# refresh after a generator change needs no test change.
set -euo pipefail
SRC="${1:?usage: tools/testdata.sh SRC}"
OUT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/opnsense/capability/testdata/catalog"
rm -rf "$OUT"; mkdir -p "$OUT/capabilities"
jq '.packages |= {opnsense: .opnsense, "os-frr": .["os-frr"]}' "$SRC/catalog.json" > "$OUT/catalog.json"
jq 'del(.actions) | .resources = {}' "$SRC/capabilities/opnsense.json" > "$OUT/capabilities/opnsense.json"
jq 'del(.actions) | .resources |= with_entries(select(.key | startswith("quagga/ospfsettings")))' \
  "$SRC/capabilities/os-frr.json" > "$OUT/capabilities/os-frr.json"
# the format's JSON Schema: schema_test.go checks the model against it
cp "$SRC/capability.schema.json" "$OUT/"
# the version-order table: capability_test.go TestCompareVersions
if [ -f "$SRC/version-order.json" ]; then
  cp "$SRC/version-order.json" "$OUT/"
else
  ref=$("$(dirname "${BASH_SOURCE[0]}")/ci/spec-ref.sh" get)
  env -u GH_TOKEN -u GITHUB_TOKEN curl -fsSL --retry 5 --retry-all-errors --retry-delay 5 -o "$OUT/version-order.json" \
    "https://raw.githubusercontent.com/pipiobjo/opnsense-api-spec/$ref/internal/capability/version-order.json"
fi
jq -e '(.ordered | length > 0) and (.equal | length > 0)' "$OUT/version-order.json" >/dev/null
FORMS="$(dirname "$OUT")/forms"
rm -rf "$FORMS"; mkdir -p "$FORMS/capabilities"
CORE='["auth/priv","auth/user_api_key#apikey","captiveportal/template#templates.template","firewall/source_nat",
  "ids/settings","ids/settings#files.file","ids/settings#fileTags.tag","interfaces/vip_settings#vip","ipsec/connections#Connections.Connection",
  "monit/settings","openvpn/export#servers.server","trust/ca#ca","trust/cert#cert","wireguard/client#clients.client",
  "wireguard/general","wireguard/server#servers.server"]'
jq '.packages |= {opnsense} | (.frozen_series // []) as $frozen
  | .releases |= ([.[] | select(.verified_current // (.compositions | any(.verified))) | select(.series as $s | $frozen | index($s) | not)]
      | group_by(.series) | map(max_by(.release | [scan("[0-9]+") | tonumber])))
  | [.releases[].compositions[].core] as $cores | .cores |= with_entries(select(.key | IN($cores[])))' \
  "$SRC/catalog.json" > "$FORMS/catalog.json"
jq --argjson keep "$CORE" --slurpfile cat "$FORMS/catalog.json" '
  [$cat[0].releases[].compositions[].fragments.opnsense] as $frags
  | .fragments |= with_entries(select(.key | IN($frags[])))
  | .select |= (map_values(with_entries(select(.value | IN($frags[])))) | with_entries(select(.value != {})))
  | (.missing // {}) |= with_entries(select(.key | IN($frags[])))
  | def has($in): if $in == "*" then true else any($in[]; IN($frags[])) end;
    def cut: if . == "*" then . else map(select(IN($frags[]))) end;
    .resources |= (with_entries(select((.key | IN($keep[])) and has(.value.in)))
      | map_values(.in |= cut | .api |= (map(select(has(.in))) | map(.in |= cut))
        | .fields |= (map_values(map(select(has(.in))) | map(.in |= cut)) | with_entries(select(.value != [])))
        | .verified |= ((. // {}) | with_entries(select(.key | IN($frags[]))) | map_values(del(.probes)))))
  | ([.resources[].api[] | .apply, .apply_more[]?]) as $apply
  | .actions |= (with_entries(select(.key | IN($apply[]))) | map_values(map(select(has(.in)) | .in |= cut)) | with_entries(select(.value != [])))' \
  "$SRC/capabilities/opnsense.json" > "$FORMS/capabilities/opnsense.json"
jq -e --argjson keep "$CORE" '(.resources | keys) == ($keep | sort)' "$FORMS/capabilities/opnsense.json" >/dev/null
cp "$SRC/statements.json" "$FORMS/"
echo "test data refreshed from $SRC: $(jq -r .generator "$OUT/catalog.json")"

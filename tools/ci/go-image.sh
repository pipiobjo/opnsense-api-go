# shellcheck shell=bash
# SPDX-FileCopyrightText: 2026 opnsense-api-go contributors
# SPDX-License-Identifier: BSD-2-Clause
# The Go image sbom.sh and vulncheck.sh run in, and how it is fetched; sourced
# by both. The function is the one of opnsense-api-spec (tools/pins/versions.sh),
# which has its test.
GO_IMAGE="docker.io/library/golang:1.27.4-bookworm@sha256:fb7cceb528b47141eccd9b60bf3cbd27d5ef5f8cf5b7d338bec866da495b50dc"
# go_image_pull: fetch the image before it is used. A registry that refuses
# must not fail a run of hours (2026-12-16: Docker Hub denied the sign-in the
# hosted runners come with, after all contract tests had passed). So: as
# configured, then without any sign-in, then from a mirror of Docker Hub; three
# rounds. The digest decides what is accepted, so the source does not matter.
# Sets GO_IMAGE to the reference that was pulled.
go_image_pull() {
  local round ref none digest="${GO_IMAGE##*@}"
  podman image exists "$GO_IMAGE" && return 0
  none=$(mktemp); echo '{}' > "$none"
  for round in 1 2 3; do
    if podman pull --quiet "$GO_IMAGE" >/dev/null; then rm -f "$none"; return 0; fi
    for ref in "$GO_IMAGE" "mirror.gcr.io/library/golang@$digest"; do
      if podman pull --quiet --authfile "$none" "$ref" >/dev/null; then GO_IMAGE="$ref"; rm -f "$none"; return 0; fi
    done
    [ "$round" = 3 ] || { echo "image pull failed ($round of 3), trying again" >&2; sleep $((round * ${PULL_WAIT:-60})); }
  done
  rm -f "$none"
  echo "error: $GO_IMAGE could not be pulled" >&2
  return 1
}

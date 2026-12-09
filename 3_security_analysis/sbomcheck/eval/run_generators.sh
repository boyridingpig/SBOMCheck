#!/usr/bin/env bash
# Generate pre-build SBOMs for the evaluation repositories with pinned generator versions.
# Pre-build means: read-only working tree, no dependency installation, no configure step, no build.
#
# These SBOMs are the samples in 1_analysis_object/sbomcheck/samples/sboms/ and the input of the
# optional generator-coverage evaluation (run_checks.py).
#
# Usage: eval/run_generators.sh <repos-dir> <sboms-dir>
#        <repos-dir> is 1_analysis_object/sbomcheck/downloads/repos after fetch_samples.sh
# Needs on PATH or via env: SYFT, TRIVY, CDXGEN13, CDXGEN12 (paths to the binaries); NODE13 and NODE12
# may name the directory of the node binary each cdxgen version is to run on.
set -u
REPOS=${1:?repos dir}; OUT=${2:?sboms dir}
SYFT=${SYFT:-syft}; TRIVY=${TRIVY:-trivy}; CDXGEN13=${CDXGEN13:-cdxgen}; CDXGEN12=${CDXGEN12:-}
HERE=$(cd "$(dirname "$0")" && pwd)
MANIFEST="$HERE/../../../1_analysis_object/sbomcheck/manifest.tsv"
NODE13=${NODE13:-}; NODE12=${NODE12:-}
mkdir -p "$OUT"

while IFS=$'\t' read -r name slug commit _; do
  case "$name" in \#*|"") continue;; esac
  repo="$REPOS/$name"
  if [ ! -d "$repo/.git" ]; then
    git init -q "$repo" && git -C "$repo" remote add origin "https://github.com/$slug.git" \
      && git -C "$repo" fetch -q --depth 1 origin "$commit" && git -C "$repo" checkout -q FETCH_HEAD
  fi
  [ "$(git -C "$repo" rev-parse HEAD)" = "$commit" ] || { echo "$name: not at pinned commit" >&2; continue; }

  SYFT_CHECK_FOR_APP_UPDATE=false "$SYFT" scan "dir:$repo" -q \
      -o "cyclonedx-json=$OUT/$name.syft.cdx.json" -o "spdx-json=$OUT/$name.syft.spdx.json" \
      > "$OUT/$name.syft.log" 2>&1 || echo "$name: syft failed" >&2

  "$TRIVY" fs --format cyclonedx --offline-scan --skip-version-check --quiet \
      --output "$OUT/$name.trivy.cdx.json" "$repo" > "$OUT/$name.trivy.log" 2>&1 || echo "$name: trivy failed" >&2

  PATH="${NODE13:+$NODE13:}$PATH" timeout 600 "$CDXGEN13" --no-install-deps --lifecycle pre-build -o "$OUT/$name.cdxgen13.cdx.json" "$repo" \
      > "$OUT/$name.cdxgen13.log" 2>&1 || echo "$name: cdxgen 13 failed" >&2

  if [ -n "$CDXGEN12" ]; then
    PATH="${NODE12:+$NODE12:}$PATH" timeout 600 "$CDXGEN12" --no-install-deps --lifecycle pre-build -o "$OUT/$name.cdxgen12.cdx.json" "$repo" \
        > "$OUT/$name.cdxgen12.log" 2>&1 || echo "$name: cdxgen 12 failed" >&2
  fi
  echo "$name: done"
done < "$MANIFEST"

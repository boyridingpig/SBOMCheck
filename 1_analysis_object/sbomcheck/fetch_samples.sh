#!/usr/bin/env bash
#
# Fetch the evaluation projects listed in manifest.tsv at their pinned commits and pack each one
# into a source archive. Nothing is built and no dependency is installed.
#
#   downloads/repos/<name>/           shallow checkout of the pinned commit
#   downloads/archives/<name>.tar.gz  `git archive` of that commit, the input of the evaluation
#
# downloads/ is gitignored. Usage: fetch_samples.sh [name ...]   (default: every project)

set -euo pipefail

HERE="$(dirname -- "$(readlink -f -- "${BASH_SOURCE[0]}")")"
OUT="$HERE/downloads"
mkdir -p -- "$OUT/repos" "$OUT/archives"
command -v git >/dev/null 2>&1 || { echo "fetch_samples.sh: git is required" >&2; exit 2; }

wanted=" $* "
while IFS=$'\t' read -r name slug commit _; do
  case "$name" in \#*|"") continue ;; esac
  if [ "$#" -gt 0 ] && [ "${wanted#* "$name" }" = "$wanted" ]; then continue; fi
  repo="$OUT/repos/$name"
  if [ "$(git -C "$repo" rev-parse HEAD 2>/dev/null || true)" != "$commit" ]; then
    rm -rf -- "$repo"
    git init -q "$repo"
    git -C "$repo" remote add origin "https://github.com/$slug.git"
    git -C "$repo" fetch -q --depth 1 origin "$commit"
    git -C "$repo" checkout -q FETCH_HEAD
  fi
  [ "$(git -C "$repo" rev-parse HEAD)" = "$commit" ] || { echo "fetch_samples.sh: $name is not at $commit" >&2; exit 2; }
  git -C "$repo" archive --format=tar.gz --prefix="$name/" -o "$OUT/archives/$name.tar.gz" HEAD
  echo "$name $commit $(sha256sum "$OUT/archives/$name.tar.gz" | cut -d' ' -f1)"
done < "$HERE/manifest.tsv"

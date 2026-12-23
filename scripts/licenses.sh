#!/bin/sh
# Prints the licences of the crates that are built into the program. Needs cargo and jq.
set -eu
cargo metadata --format-version 1 --locked --filter-platform "$1" |
  jq -r '.resolve.nodes as $n | .packages[] | select(.source != null) | select(.id as $id | any($n[]; .id == $id)) | [.name, .version, .license, .manifest_path] | @tsv' |
  tr -d '\r' | while IFS="$(printf '\t')" read -r name version license path; do
    printf '\n==== %s %s (%s)\n' "$name" "$version" "$license"
    find "$(dirname "$path")" -maxdepth 1 \( -iname 'licen[sc]e*' -o -iname 'copying*' -o -iname 'notice*' \) -type f -exec cat {} +
  done

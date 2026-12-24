#!/bin/bash
# usage: record.sh MILKYBAR OUT_DIR FILE...
# Runs `milkybar debug` on each protocol or trace and keeps the page that it opens as OUT_DIR/<file>.html.
set -euo pipefail
milkybar="$(realpath "$1")" out="$2"
shift 2
mkdir -p "$out"
out="$(realpath "$out")"
opener="$(mktemp -d)"
trap 'rm -rf "$opener"' EXIT
# Stands in for the browser.
for name in xdg-open open; do
  # shellcheck disable=SC2016 # the script expands them
  printf '#!/bin/sh\ncp "$1" "$KEEP"\n' > "$opener/$name"
  chmod +x "$opener/$name"
done
for file in "$@"; do
  name="$(basename "${file%.*}")"
  start=$(date +%s%N)
  KEEP="$out/$name.html" PATH="$opener:$PATH" "$milkybar" debug "$file"
  echo "$name: $(( ($(date +%s%N) - start) / 1000000 )) ms, $(wc -c < "$out/$name.html") bytes"
done

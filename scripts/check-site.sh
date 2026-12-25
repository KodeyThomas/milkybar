#!/usr/bin/env bash
# Builds the site and checks it: what the home page shows against the tool, the tool of the
# playground against the native one, the links, the unit tests, and every kind of page in Chromium.
# Needs a release build, Node 20.19 or newer and Playwright with Chromium.
# --skip-engine keeps the tool of an earlier build in place of compiling it to WebAssembly,
# which needs `rustup target add wasm32-wasip1`. The kept tool must be whole and built from the
# sources of this commit. Without a tool the check fails, unless --no-engine says that the site
# is meant to have none; the playground tests are then skipped.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

export MILKYBAR_BIN=${MILKYBAR_BIN:-target/release/milkybar}
export MILKYBAR_SITE=${MILKYBAR_SITE:-target/site}

if [ ! -x "$MILKYBAR_BIN" ]; then
    echo "error: $MILKYBAR_BIN is missing; run 'cargo build --release -p milkybar-cli' first" >&2
    exit 2
fi

without_engine=false
build_options=()
for option in "$@"; do
    if [ "$option" = --no-engine ]; then
        without_engine=true
        build_options+=(--skip-engine)
    else
        build_options+=("$option")
    fi
done

node site/pages/record.js --check --bin "$MILKYBAR_BIN"
site/build.sh --out "$MILKYBAR_SITE" ${build_options[@]+"${build_options[@]}"}

if [ -f "$MILKYBAR_SITE/engine/build.json" ]; then
    MILKYBAR_ENGINE="$MILKYBAR_SITE/engine" scripts/check-site-engine.sh
elif [ "$without_engine" = false ]; then
    echo "error: $MILKYBAR_SITE has no tool for the playground; build without --skip-engine, or pass --no-engine" >&2
    exit 2
fi

node --test --test-reporter=spec site/docs/test/*.test.js site/test/*.test.js

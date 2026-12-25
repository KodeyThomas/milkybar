#!/usr/bin/env bash
# Checks that the site's engine is whole and built from the sources of this commit, and compares
# it with the native tool in Node and in Chromium. scripts/check-site.sh runs it.
# Needs `node site/engine/build.js`, a release build and Playwright with Chromium.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

export MILKYBAR_BIN=${MILKYBAR_BIN:-target/release/milkybar}
export MILKYBAR_ENGINE=${MILKYBAR_ENGINE:-target/site/engine}

if [ ! -x "$MILKYBAR_BIN" ]; then
    echo "error: $MILKYBAR_BIN is missing; run 'cargo build --release -p milkybar-cli' first" >&2
    exit 2
fi
if [ ! -f "$MILKYBAR_ENGINE/build.json" ]; then
    echo "error: $MILKYBAR_ENGINE is missing; run 'node site/engine/build.js' first" >&2
    exit 2
fi

node --test --test-reporter=spec site/engine/test/*.test.js

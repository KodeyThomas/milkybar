#!/usr/bin/env bash
# Builds the site and checks it: what the home page shows against the tool, the links,
# the unit tests, and every kind of page in Chromium.
# Needs a release build, Node 20.19 or newer and Playwright with Chromium.
# --skip-engine keeps the tool of an earlier build in place of compiling it to WebAssembly,
# which needs `rustup target add wasm32-wasip1`. Without a tool, the playground tests are skipped.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

export MILKYBAR_BIN=${MILKYBAR_BIN:-target/release/milkybar}
export MILKYBAR_SITE=${MILKYBAR_SITE:-target/site}

if [ ! -x "$MILKYBAR_BIN" ]; then
    echo "error: $MILKYBAR_BIN is missing; run 'cargo build --release -p milkybar-cli' first" >&2
    exit 2
fi

node site/pages/record.js --check --bin "$MILKYBAR_BIN"
site/build.sh --out "$MILKYBAR_SITE" "$@"
node --test --test-reporter=spec site/docs/test/*.test.js site/test/*.test.js

#!/usr/bin/env bash
# Builds the whole site into target/site: the pages, the documentation and the tool for the playground.
# --skip-engine keeps the tool of an earlier build, which saves the slow compilation to WebAssembly.
# --url URL names the address of the site, for the links that have to be absolute.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

if ! node site/docs/installed.js; then
    (cd site/docs && npm ci --ignore-scripts)
    node site/docs/installed.js
fi

node site/build.js "$@"

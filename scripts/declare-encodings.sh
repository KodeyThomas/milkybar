#!/usr/bin/env bash
# Rewrites every example protocol to declare its group profile explicitly (plan
# WS9.8): `group G = Ristretto255;` becomes `group G = Ristretto255 encoding
# ristretto255 hash sha256;`, and a protocol with no `group` line gets the
# generator-less `group Ristretto255 encoding ristretto255 hash sha256;`. Both
# are exact aliases of what they replace (decision D7), so nothing a protocol
# computes changes. Idempotent; rerun it after adding an example.
#
# Left alone: examples/heldout and examples/corpus (ground truth),
# examples/lang (milkybar-lang programs, not protocols) and
# examples/checks/paired_echo.mb, whose bytes certs/paired_echo.cert.json pins;
# it also keeps the legacy form covered.
set -euo pipefail

cd "$(dirname "$0")/.."
export PROFILE="Ristretto255 encoding ristretto255 hash sha256"
# shellcheck disable=SC2016 # `$1` and `$ENV` are perl's
find examples -name '*.mb' \
    -not -path 'examples/heldout/*' \
    -not -path 'examples/corpus/*' \
    -not -path 'examples/lang/*' \
    -not -path 'examples/checks/paired_echo.mb' -print0 |
    sort -z |
    xargs -0 perl -0pi -e '
        s/^(\s*group\s+\w+\s*=\s*)Ristretto255\s*;/$1$ENV{PROFILE};/mg;
        s/^(protocol\s+\w+\s*\{[ \t]*\n)/$1    group $ENV{PROFILE};\n\n/m unless /^\s*group\b/m;
    '

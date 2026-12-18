#!/usr/bin/env bash
# Run the example protocols against a release build:
#
#   * `check` must reject every bad_* protocol and accept every other one;
#   * `run` must succeed on every protocol that is not bad_*;
#   * `attack` must report exactly the verdicts recorded in
#     examples/goals/expected.txt.
#
# A changed verdict is not automatically a regression: an attack engine change
# may legitimately turn HOLDS into ATTACK. Inspect the diff, and if the new
# verdicts are intended, record them:
#
#   UPDATE_GOLDEN=1 scripts/check-examples.sh
set -euo pipefail

# Byte-order collation so the examples/goals/*.mb glob, and hence the block
# order in expected.txt, is the same on every platform and locale.
export LC_ALL=C

cd "$(dirname "${BASH_SOURCE[0]}")/.."

bin=${MILKYBAR_BIN:-target/release/milkybar}
golden=examples/goals/expected.txt
failures=0

if [ ! -x "$bin" ]; then
    echo "error: $bin is missing; run 'cargo build --release' first" >&2
    exit 1
fi

is_bad() {
    case $(basename "$1") in
    bad_*) return 0 ;;
    *) return 1 ;;
    esac
}

for file in examples/*.mb examples/goals/*.mb; do
    if is_bad "$file"; then
        if "$bin" check "$file" >/dev/null 2>&1; then
            echo "FAIL check accepted $file; a bad_* protocol must be rejected"
            failures=$((failures + 1))
        fi
    else
        if ! "$bin" check "$file" >/dev/null 2>&1; then
            echo "FAIL check rejected $file"
            failures=$((failures + 1))
        fi
        if ! "$bin" run "$file" >/dev/null 2>&1; then
            echo "FAIL run failed on $file"
            failures=$((failures + 1))
        fi
    fi
done

# The goal and verdict of every `line N:` report, without the concrete values
# (those are freshly randomised on each run).
verdicts=$(mktemp)
trap 'rm -f "$verdicts"' EXIT

for file in examples/goals/*.mb; do
    set +e
    report=$("$bin" attack "$file" 2>&1)
    code=$?
    set -e
    if [ "$code" -ne 0 ] && [ "$code" -ne 1 ]; then
        echo "FAIL attack exited $code on $file"
        failures=$((failures + 1))
    fi
    rows=$(printf '%s\n' "$report" | grep -E '^ +line [0-9]+: ' | sed -E 's/^ +line [0-9]+: +//')
    if [ -z "$rows" ]; then
        echo "FAIL attack reported no goals for $file"
        failures=$((failures + 1))
        continue
    fi
    {
        printf '%s\n' "$file"
        printf '%s\n' "$rows"
    } >>"$verdicts"
done

if [ "${UPDATE_GOLDEN:-0}" = 1 ]; then
    cp "$verdicts" "$golden"
    echo "recorded attack verdicts in $golden"
elif ! diff -u "$golden" "$verdicts"; then
    echo "FAIL attack verdicts changed (see the diff above)"
    echo "     if the new verdicts are intended: UPDATE_GOLDEN=1 scripts/check-examples.sh"
    failures=$((failures + 1))
fi

if [ "$failures" -ne 0 ]; then
    echo "$failures example check(s) failed"
    exit 1
fi

echo "examples ok"

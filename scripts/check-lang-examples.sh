#!/usr/bin/env bash
# Run the implementation-tier language examples (crates/milkybar-lang).
#
# Usage: scripts/check-lang-examples.sh [path-to-milkybar-binary]
# Defaults to target/release/milkybar, falling back to target/debug/milkybar.
set -euo pipefail

# Byte-order collation so the examples/lang/*.mb glob order is platform-independent.
export LC_ALL=C

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$root"

bin=${1:-${MILKYBAR_BIN:-}}
if [ -z "$bin" ]; then
    if [ -x target/release/milkybar ]; then
        bin=target/release/milkybar
    elif [ -x target/debug/milkybar ]; then
        bin=target/debug/milkybar
    else
        echo "FAIL no milkybar binary; run: cargo build --workspace" >&2
        exit 1
    fi
fi

failures=0
for file in examples/lang/*.mb; do
    if ! out=$("$bin" lang check "$file" 2>&1); then
        echo "FAIL lang check $file"
        printf '%s\n' "$out"
        failures=$((failures + 1))
        continue
    fi
    if ! out=$("$bin" lang run "$file" 2>&1); then
        echo "FAIL lang run $file"
        printf '%s\n' "$out"
        failures=$((failures + 1))
        continue
    fi
    # An example with no `test` blocks proves nothing; require at least one.
    case "$out" in
        *"no \`test\` blocks to run"*)
            echo "FAIL $file has no \`test\` blocks to run"
            failures=$((failures + 1))
            ;;
    esac
done

if [ "$failures" -ne 0 ]; then
    echo "$failures language example check(s) failed"
    exit 1
fi

echo "language examples ok"

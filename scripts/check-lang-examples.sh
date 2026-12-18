#!/usr/bin/env bash
# Check and run examples/lang/*.mb. Usage: scripts/check-lang-examples.sh [milkybar-binary]
set -euo pipefail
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
    for cmd in check run; do
        if ! out=$("$bin" lang "$cmd" "$file" 2>&1); then
            echo "FAIL lang $cmd $file"
            printf '%s\n' "$out"
            failures=$((failures + 1))
            continue 2
        fi
    done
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

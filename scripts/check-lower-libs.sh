#!/usr/bin/env bash
# Lower every standalone lib/lang library, every examples/lang program and every signature bundle
# listed in lib/lang/bundles.txt, and run its `test` blocks on the interpreter and on the VM
# (`milkybar lower run-tests`). Exit 1 on any disagreement, lowering error or failing test.
# A bundle runs as its last file with `--bundle NAME`: the loader takes each file as a module
# (WS17 M5), and only the last keeps its tests. A library that imports what it uses (M7) is a
# one-file bundle, run as a root.
# --gas-report also prints VM gas for one Ed25519 scalar multiplication and one 64-byte SHA-256.
# --isa 2 lowers for vm-isa-2, where lib/lang/prims.mb calls become precompiles.
# Every test's compiled gas must match lib/lang/test-gas-isaN.txt; MILKYBAR_BLESS=1 rewrites it.
# Usage: scripts/check-lower-libs.sh [--gas-report] [--isa 1|2] [milkybar-binary]
set -euo pipefail
export LC_ALL=C

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$root"

gas_report=0
isa=1
while [ $# -gt 0 ]; do
    case $1 in
        --gas-report) gas_report=1 ;;
        --isa) isa=${2:?--isa needs 1 or 2}; shift ;;
        *) break ;;
    esac
    shift
done
bin=${1:-${MILKYBAR_BIN:-}}
if [ -z "$bin" ]; then
    for candidate in target/release/milkybar target/debug/milkybar; do
        if [ -x "$candidate" ]; then
            bin=$candidate
            break
        fi
    done
fi
if [ -z "$bin" ]; then
    echo "FAIL no milkybar binary; run: cargo build --release" >&2
    exit 1
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# Signature tests need far more than the default budgets; neither run is a performance claim.
budget=(--profile researcher --gas 1000000000000 --isa "$isa" --fuel 20000000000 --interp-mem 2147483648)

failures=0
check() {
    local label=$1 file=$2 out
    shift 2
    if out=$("$bin" lower run-tests "$file" "$@" "${budget[@]}" 2>&1); then
        echo "ok $label: $(grep '^differential:' <<<"$out")"
        sed -nE "s|^ok: (.*) \(class .*; compiled gas ([0-9]+)\)$|$label: \1: \2|p" <<<"$out" >>"$work/gas"
    else
        echo "FAIL $label"
        grep -vE '^(ok|profile|interpreter profile):' <<<"$out" || true
        failures=$((failures + 1))
    fi
}

# Bundles: `NAME: first.mb ... last.mb` lines of the manifest; the last file keeps its tests.
bundles=$(awk '!/^#/ && NF' lib/lang/bundles.txt)
tails=$(awk '{ print $NF }' <<<"$bundles")
for lib in lib/lang/*.mb; do
    if ! grep -qx "$(basename "$lib")" <<<"$tails"; then
        check "$lib" "$lib"
    fi
done
for example in examples/lang/*.mb; do
    check "$example" "$example"
done
while read -r name files; do
    read -ra parts <<<"$files"
    check "bundle ${name%:} (${parts[*]})" "lib/lang/${parts[${#parts[@]} - 1]}" --bundle "${name%:}"
done <<<"$bundles"

if [ "$gas_report" = 1 ]; then
    # Small roots: one that imports ed25519.mb, one after a bundle (`--bundle`). Lowering emits
    # only the functions an entry reaches, so the rest of a library or bundle changes no byte
    # and no gas.
    printf '%s\n' 'import "std/ed25519.mb" as ed;' \
        'fn emul_x(k: u256) -> u256 { return ed::emul(k, ed::B).x; }' >"$work/emul.mb"
    echo 'fn digest(m: bytes) -> [u8; 32] { return sha256_final(sha256_update_bytes(sha256_init(), m)); }' >"$work/sha.mb"
    scalar=0x$(printf 'f%.0s' {1..63})
    message=0x$(printf '61%.0s' {1..64})
    for run in "emul $work/emul.mb emul_x $scalar" "sha256-64-bytes $work/sha.mb digest $message --bytes-arg m=2 --bundle ECDSA"; do
        read -ra args <<<"$run"
        gas=$("$bin" lower run "${args[1]}" --entry "${args[2]}" "${budget[@]:0:6}" --arg "${args[3]}" "${args[@]:4}" | awk '/^gas_used:/ { print $2 }')
        echo "gas ${args[0]}: ${gas:?no gas reported}"
    done
fi

golden=lib/lang/test-gas-isa$isa.txt
if [ "${MILKYBAR_BLESS:-}" = 1 ]; then
    cp "$work/gas" "$golden"
elif ! diff -u "$golden" "$work/gas"; then
    echo "FAIL test gas differs from $golden"
    failures=$((failures + 1))
fi

if [ "$failures" -ne 0 ]; then
    echo "$failures lowering check(s) failed"
    exit 1
fi
echo "all lowering checks agree"

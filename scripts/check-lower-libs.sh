#!/usr/bin/env bash
# Lower every standalone lib/lang library, every examples/lang program and every signature bundle
# listed in lib/lang/bundles.txt, and run its `test` blocks on the interpreter and on the VM
# (`milkybar lower run-tests`). Then run `milkybar lower ct` on every lib/lang function with a
# `secret` parameter (WS14 M6), its secrets taken from the qualifiers. Exit 1 on any disagreement,
# lowering error, failing test, or a leak or unknown result in a well-typed entry.
# A bundle runs as its last file with `--bundle NAME`: the loader takes each file as a module
# (WS17 M5), and only the last keeps its tests. A library that imports what it uses (M7) is a
# one-file bundle, run as a root.
# --gas-report also prints VM gas for one Ed25519 scalar multiplication and one 64-byte SHA-256.
# Every test's compiled gas must match lib/lang/test-gas-isa2.txt; MILKYBAR_BLESS=1 rewrites it.
# Usage: scripts/check-lower-libs.sh [--gas-report] [milkybar-binary]
set -euo pipefail
export LC_ALL=C

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$root"

gas_report=0
while [ $# -gt 0 ]; do
    case $1 in
        --gas-report) gas_report=1 ;;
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
budget=(--profile researcher --gas 1000000000000 --fuel 20000000000 --interp-mem 2147483648)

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

# Constant-time cross-check (WS14 M6). Struct values do not cross the entry ABI (M7), so each
# `secret`-annotated function runs through a wrapper with the same `secret` parameters; public
# points and keys are fixed in the wrapper. Fields: bundle | `lower ct` flags | wrapper. A module
# library (WS17 M7) has no bundle: its wrapper imports it, and a private function is reached
# through the public one that calls it.
ct_entries='Curve25519||fn ct_emul_base(k: secret u256) -> u256 { return emul_base(k).x; }
Curve25519||fn ct_emul(k: secret u256) -> u256 { return emul(k, b_generic()).x; }
secp256k1||fn ct_pmul_base(k: secret u256) -> u256 { return pmul_base(k).x; }
secp256k1||fn ct_pmul(k: secret u256) -> u256 { return pmul(k, pdbl(G)).x; }
ECDSA|--bytes-arg sk=1|fn ct_ecdsa_public_key(sk: secret bytes) -> [u8; 65] { return ecdsa_public_key(sk).e.b; }
ECDSA|--bytes-arg sk=1 --bytes-arg msg=1|fn ct_ecdsa_sign(sk: secret bytes, msg: bytes) -> [u8; 72] { return ecdsa_sign(sk, msg).b; }
ECDH|--bytes-arg scalar=1|fn ct_ecdh_shared(scalar: secret bytes) -> [u8; 32] { return ecdh_shared(b"\x30\x36\x30\x10\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x05\x2b\x81\x04\x00\x0a\x03\x22\x00\x02\xd8\x09\x6a\xf8\xa1\x1e\x0b\x80" + b"\x03\x7e\x1e\xe6\x82\x46\xb5\xdc\xbb\x0a\xeb\x1c\xf1\x24\x4f\xd7\x67\xdb\x80\xf3\xfa\x27\xda\x2b", scalar).b; }
BIP-340|--bytes-arg sk=1|fn ct_bip340_key(sk: secret bytes) -> [u8; 32] { return bip340_key(sk).b; }
BIP-340|--bytes-arg sk=1 --bytes-arg msg=1 --bytes-arg aux=1|fn ct_bip340_sign(sk: secret bytes, msg: bytes, aux: secret bytes) -> [u8; 64] { return bip340_sign(sk, msg, aux).b; }
Ed25519|--bytes-arg seed=1|fn ct_ed25519_public_key(seed: secret bytes) -> [u8; 32] { return ed25519_public_key(seed).b; }
Ed25519|--bytes-arg seed=1 --bytes-arg msg=1|fn ct_ed25519_sign(seed: secret bytes, msg: bytes) -> [u8; 64] { return ed25519_sign(seed, msg).b; }
|--samples 8|import "std/dhkem_x25519_hkdf_sha256.mb" as kem; fn ct_dhkem_shared(sk: secret [u8; 32]) -> [u8; 32] { return kem::decaps(sk, [9u8; 32]).k; }'
secret_params() { grep -oE '[a-z_0-9]+: secret [a-z0-9]+' <<<"$1" | tr '\n' ' '; }
# Every annotated function needs a wrapper with the same `secret` parameters.
while IFS=: read -r file _ signature; do
    name=$(sed -E 's/^fn ([a-z_0-9]+).*/\1/' <<<"$signature")
    wrapper=$(grep -F "fn ct_$name(" <<<"$ct_entries" | cut -d"|" -f3 || true)
    if [ -z "$wrapper" ] || [ "$(secret_params "$wrapper")" != "$(secret_params "$signature")" ]; then
        echo "FAIL ct $name ($file): no wrapper with its \`secret\` parameters in check-lower-libs.sh"
        failures=$((failures + 1))
    fi
done < <(grep -nE '^fn [a-z_0-9]+\(.*: secret ' lib/lang/*.mb)
while IFS='|' read -r bundle flags wrapper; do
    entry=$(sed -E 's/.*fn (ct_[a-z_0-9]+)\(.*/\1/' <<<"$wrapper")
    # A one-line root after the bundle's files (`--bundle`, WS17 M5).
    printf '%s\n' "$wrapper" >"$work/$entry.mb"
    read -ra extra <<<"$flags"
    if out=$("$bin" lower ct "$work/$entry.mb" --entry "$entry" ${bundle:+--bundle "$bundle"} "${budget[@]:0:4}" ${extra[@]+"${extra[@]}"} 2>&1); then
        classes=$(sed -nE 's/^declassified branches split the samples into ([0-9]+) classes.*/; \1 declassification classes/p' <<<"$out")
        echo "ok ct ${entry#ct_}: $(tail -n 1 <<<"$out")$classes"
    else
        echo "FAIL ct ${entry#ct_} ($bundle)"
        grep -vE '^(profile|public) ' <<<"$out" || true
        failures=$((failures + 1))
    fi
done <<<"$ct_entries"

if [ "$gas_report" = 1 ]; then
    # Small roots that import ed25519.mb and sha256.mb. Lowering emits only the functions an
    # entry reaches, so the rest of a library changes no byte and no gas.
    printf '%s\n' 'import "std/ed25519.mb" as ed;' \
        'fn emul_x(k: u256) -> u256 { return ed::emul(k, ed::B).x; }' >"$work/emul.mb"
    printf '%s\n' 'import "std/sha256.mb" as sha;' \
        'fn digest(m: bytes) -> [u8; 32] { return sha::sha256_final(sha::sha256_update_bytes(sha::sha256_init(), m)); }' >"$work/sha.mb"
    scalar=0x$(printf 'f%.0s' {1..63})
    message=0x$(printf '61%.0s' {1..64})
    for run in "emul $work/emul.mb emul_x $scalar" "sha256-64-bytes $work/sha.mb digest $message --bytes-arg m=2"; do
        read -ra args <<<"$run"
        gas=$("$bin" lower run "${args[1]}" --entry "${args[2]}" "${budget[@]:0:4}" --arg "${args[3]}" "${args[@]:4}" | awk '/^gas_used:/ { print $2 }')
        echo "gas ${args[0]}: ${gas:?no gas reported}"
    done
fi

golden=lib/lang/test-gas-isa2.txt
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

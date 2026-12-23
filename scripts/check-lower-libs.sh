#!/usr/bin/env bash
# Lower every lib/lang library outside unified/ and every examples/lang program, and run its `test` blocks on the
# interpreter and on the VM (`milkybar test --unified`), which must agree on each. Then run `milkybar lower ct` on every
# lib/lang function with a `secret` parameter (WS14 M6), its secrets taken from the qualifiers.
# Exit 1 on any disagreement, warning but L0428, lowering error, failing test, or a leak or unknown result in a
# well-typed entry. Every library imports what it uses (WS17 M7) and runs as a root.
# --gas-report also prints VM gas for one Ed25519 scalar multiplication and one 64-byte SHA-256,
# each from a unified build that must do what `lower run` does with the same entry.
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
budget=(--profile researcher --gas 1000000000000)
limits=(--gas 1000000000000 --fuel 20000000000 --mem 2147483648)

failures=0
check() {
    local label=$1 file=$2 out
    if out=$(python3 -B scripts/lang_tests.py test "$bin" "$file" "${limits[@]}" 2>&1); then
        echo "ok $label: $(tail -n 1 <<<"$out")"
        sed -nE "s|^ok: (.*) \(fuel [0-9]+, gas ([0-9]+)\)$|$label: \1: \2|p" <<<"$out" >>"$work/gas"
    else
        echo "FAIL $label"
        grep -v '^ok:' <<<"$out" || true
        failures=$((failures + 1))
    fi
}

# These 11 roots keep their historical `bundle NAME (FILE)` labels and order so
# `lib/lang/test-gas-isa2.txt` matches line for line.
root_labels=(
    "Curve25519:ed25519.mb"
    "secp256k1:secp256k1.mb"
    "ECDSA:ecdsa_secp256k1.mb"
    "ECDH:ecdh_secp256k1.mb"
    "BIP-340:bip340.mb"
    "Ed25519:ed25519_sig.mb"
    "Ristretto255:ristretto255.mb"
    "Protocol-ristretto255:mb_ristretto255.mb"
    "Protocol-secp256k1:mb_secp256k1.mb"
    "Sig-ed25519:mbs_ed25519.mb"
    "Sig-bip340:mbs_bip340.mb"
)
labelled_files=$(printf '%s\n' "${root_labels[@]}" | cut -d: -f2)
for lib in $(find lib/lang -name '*.mb' -not -path 'lib/lang/unified/*' | sort); do
    if ! grep -qx "${lib#lib/lang/}" <<<"$labelled_files"; then
        check "$lib" "$lib"
    fi
done
for example in examples/lang/*.mb; do
    check "$example" "$example"
done
for entry in "${root_labels[@]}"; do
    name=${entry%%:*}
    file=${entry#*:}
    check "bundle $name ($file)" "lib/lang/$file"
done

# Constant-time cross-check (WS14 M6). Struct values do not cross the entry ABI (M7), so each
# `secret`-annotated function runs through a wrapper with the same `secret` parameters; public
# points and keys are fixed in the wrapper. Each wrapper imports its library from `std/`.
# Fields: `lower ct` flags | wrapper.
ct_entries='|import "std/ed25519.mb" as ed; fn ct_emul_base(k: secret u256) -> u256 { return ed::emul(k, ed::B).x; }
|import "std/ed25519.mb" as ed; fn ct_emul(k: secret u256) -> u256 { let p = ed::EPoint { x: ed::fe_add(ed::B.x, ed::B.x), y: ed::fe_add(ed::B.y, ed::B.y), z: 2u256, t: ed::fe_add(ed::B.t, ed::B.t) }; return ed::emul(k, p).x; }
|import "std/secp256k1.mb" as secp; fn ct_pmul_base(k: secret u256) -> u256 { return secp::pmul(k, secp::G).x; }
|import "std/secp256k1.mb" as secp; fn ct_pmul(k: secret u256) -> u256 { return secp::pmul(k, secp::pdbl(secp::G)).x; }
--bytes-arg sk=1|import "std/ecdsa_secp256k1.mb" as ecdsa; fn ct_ecdsa_public_key(sk: secret bytes) -> [u8; 65] { return ecdsa::ecdsa_public_key(sk).e.b; }
--bytes-arg sk=1 --bytes-arg msg=1|import "std/ecdsa_secp256k1.mb" as ecdsa; fn ct_ecdsa_sign(sk: secret bytes, msg: bytes) -> [u8; 72] { return ecdsa::ecdsa_sign(sk, msg).b; }
--bytes-arg scalar=1|import "std/ecdh_secp256k1.mb" as ecdh; fn ct_ecdh_shared(scalar: secret bytes) -> [u8; 32] { return ecdh::ecdh_shared(b"\x30\x36\x30\x10\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x05\x2b\x81\x04\x00\x0a\x03\x22\x00\x02\xd8\x09\x6a\xf8\xa1\x1e\x0b\x80" + b"\x03\x7e\x1e\xe6\x82\x46\xb5\xdc\xbb\x0a\xeb\x1c\xf1\x24\x4f\xd7\x67\xdb\x80\xf3\xfa\x27\xda\x2b", scalar).b; }
--bytes-arg sk=1|import "std/bip340.mb" as bip; fn ct_bip340_key(sk: secret bytes) -> [u8; 32] { return bip::bip340_key(sk).b; }
--bytes-arg sk=1 --bytes-arg msg=1 --bytes-arg aux=1|import "std/bip340.mb" as bip; fn ct_bip340_sign(sk: secret bytes, msg: bytes, aux: secret bytes) -> [u8; 64] { return bip::bip340_sign(sk, msg, aux).b; }
--bytes-arg seed=1|import "std/ed25519_sig.mb" as edsig; fn ct_ed25519_public_key(seed: secret bytes) -> [u8; 32] { return edsig::ed25519_public_key(seed).b; }
--bytes-arg seed=1 --bytes-arg msg=1|import "std/ed25519_sig.mb" as edsig; fn ct_ed25519_sign(seed: secret bytes, msg: bytes) -> [u8; 64] { return edsig::ed25519_sign(seed, msg).b; }
--samples 8|import "std/dhkem_x25519_hkdf_sha256.mb" as kem; fn ct_dhkem_shared(sk: secret [u8; 32]) -> [u8; 32] { return kem::decaps(sk, [9u8; 32]).k; }'
secret_params() { grep -oE '[a-z_0-9]+: secret [a-z0-9]+' <<<"$1" | tr '\n' ' '; }
# Every annotated function needs a wrapper with the same `secret` parameters.
while IFS=: read -r file _ signature; do
    name=$(sed -E 's/^fn ([a-z_0-9]+).*/\1/' <<<"$signature")
    wrapper=$(grep -F "fn ct_$name(" <<<"$ct_entries" | cut -d"|" -f2 || true)
    if [ -z "$wrapper" ] || [ "$(secret_params "$wrapper")" != "$(secret_params "$signature")" ]; then
        echo "FAIL ct $name ($file): no wrapper with its \`secret\` parameters in check-lower-libs.sh"
        failures=$((failures + 1))
    fi
done < <(grep -rnE --include='*.mb' '^fn [a-z_0-9]+\(.*: secret ' lib/lang)
while IFS='|' read -r flags wrapper; do
    entry=$(sed -E 's/.*fn (ct_[a-z_0-9]+)\(.*/\1/' <<<"$wrapper")
    printf '%s\n' "$wrapper" >"$work/$entry.mb"
    read -ra extra <<<"$flags"
    if out=$("$bin" lower ct "$work/$entry.mb" --unified --entry "$entry" "${budget[@]}" ${extra[@]+"${extra[@]}"} 2>&1); then
        classes=$(sed -nE 's/^declassified branches split the samples into ([0-9]+) classes.*/; \1 declassification classes/p' <<<"$out")
        echo "ok ct ${entry#ct_}: $(tail -n 1 <<<"$out")$classes"
    else
        echo "FAIL ct ${entry#ct_}"
        grep -vE '^(profile|public) ' <<<"$out" || true
        failures=$((failures + 1))
    fi
done <<<"$ct_entries"

if [ "$gas_report" = 1 ]; then
    # Small roots that import ed25519.mb and sha256.mb. Lowering emits only the functions an
    # entry reaches, so the rest of a library changes no byte and no gas.
    printf '%s\n' 'import "std/ed25519.mb" as ed;' \
        'pub fn emul_x(k: u256) -> u256 { return ed::emul(k, ed::B).x; }' >"$work/emul.mb"
    # A build takes no `bytes` argument, so its message is an array that the entry copies.
    printf '%s\n' 'import "std/sha256.mb" as sha;' \
        'fn digest_bytes(m: bytes) -> [u8; 32] { return sha::sha256_final(sha::sha256_update_bytes(sha::sha256_init(), m)); }' \
        'pub fn digest(m: [u8; 64]) -> [u8; 32] {' \
        "    let mut b: bytes = b\"$(printf '\\x00%.0s' {1..64})\";" \
        '    for i in 0..64u64 { b[i] = m[i]; }' \
        '    return sha::sha256_final(sha::sha256_update_bytes(sha::sha256_init(), b));' \
        '}' >"$work/sha.mb"
    scalar=0x$(printf 'f%.0s' {1..63})
    message=0x$(printf '61%.0s' {1..64})
    outcome() { grep -E '^(outcome|class|result|gas_used|gas_limit): ' "$1"; }
    gas_of() { awk -v name="$1" '/^gas_used:/ { print "gas " name ": " $2; f = 1 } END { exit !f }' "$2"; }
    for run in "emul $work/emul.mb emul_x $scalar" "sha256-64-byte-array $work/sha.mb digest $message"; do
        read -r name file entry value <<<"$run"
        "$bin" build "$file" --unified --entry "$entry" --out "$work/builds" "${budget[@]}" >"$work/build"
        built=$(sed -n "s/^built $entry: //p" "$work/build")
        "$bin" lower exec "$built/$entry.mbvm" "${budget[@]}" --arg "$value" >"$work/unified"
        "$bin" lower run "$file" --entry "$entry" "${budget[@]}" --arg "$value" >"$work/legacy"
        gas_of "$name" "$work/unified"
        if ! diff -u <(outcome "$work/legacy") <(outcome "$work/unified"); then
            echo "FAIL $entry: the unified build does not do what \`lower run\` does"
            failures=$((failures + 1))
        fi
    done
    "$bin" lower run "$work/sha.mb" --entry digest_bytes "${budget[@]}" --bytes-arg m=2 --arg "$message" >"$work/legacy"
    gas_of sha256-64-bytes "$work/legacy"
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

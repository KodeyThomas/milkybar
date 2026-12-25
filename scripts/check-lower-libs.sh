#!/usr/bin/env bash
# Lower every lib/lang library and every examples/lang program, and run its `test` blocks on the
# interpreter and on the VM (`milkybar test`), which must agree on each. Then print one row for each
# module of lib/lang/manifest.txt. A module without tests, or whose tests did not run to the end on
# both engines, is no pass and fails the run. Then run `milkybar lower ct` on every
# lib/lang function with a `secret` parameter (WS14 M6), its secrets taken from the qualifiers.
# Exit 1 on any disagreement, warning but L0428, lowering error, failing test, or a leak or unknown result in a
# well-typed entry. Every library imports what it uses (WS17 M7) and runs as a root.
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
budget=(--profile researcher --gas 1000000000000)
limits=(--fuel 20000000000 --mem 2147483648)

failures=0
# check LABEL FILE MODULE [OPTION..]: MODULE names the result, and is empty for a program. A module
# has to pass on the default profile of the VM.
check() {
    local label=$1 file=$2 module=$3 out
    shift 3
    if [ -n "$module" ]; then
        set -- "$@" --vm --result "$work/results/$module.json"
    else
        set -- "$@" --gas 1000000000000
    fi
    if out=$(python3 -B scripts/lang_tests.py test "$bin" "$file" "${limits[@]}" "$@" 2>&1); then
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
manifest=$(grep '^std/' lib/lang/manifest.txt | awk '{ print $1, $2 }')
while read -r module file; do
    if [[ $file != unified/* ]] && ! grep -qx "$file" <<<"$labelled_files"; then
        check "lib/lang/$file" "lib/lang/$file" "${module#std/}"
    fi
done <<<"$manifest"
for example in examples/lang/*.mb; do
    check "$example" "$example" ""
done
for entry in "${root_labels[@]}"; do
    name=${entry%%:*}
    file=${entry#*:}
    module=$(awk -v file="$file" '$2 == file { print $1 }' <<<"$manifest")
    check "bundle $name ($file)" "lib/lang/$file" "${module#std/}"
done
# A module that declares or imports a trait of the library is no root of its own.
while read -r module file; do
    if [[ $file == unified/* ]]; then
        check "$module" "$module" "${module#std/}" --library
    fi
done <<<"$manifest"

if ! python3 -B scripts/lang_tests.py table "$work/results"; then
    echo "FAIL a module of the library has no passed run"
    failures=$((failures + 1))
fi
# The same table must refuse a module that was not run, one without tests, one that ran out of fuel
# and one that needs more memory than the default profile of the VM has.
planted=$work/planted
cp -R "$work/results" "$planted"
rm "$planted/algebra.mb.json"
echo 'fn f() -> bool { return true; }' >"$work/untested.mb"
python3 -B scripts/lang_tests.py test "$bin" "$work/untested.mb" "${limits[@]}" --vm \
    --result "$planted/option.mb.json" >/dev/null || true
python3 -B scripts/lang_tests.py test "$bin" std/result.mb --library --fuel 1 --vm \
    --result "$planted/result.mb.json" >/dev/null || true
echo 'test "large" { let xs = [[1u256; 1000]; 2600]; let ys = xs; assert(ys[2599][999] == 1); }' >"$work/large.mb"
python3 -B scripts/lang_tests.py test "$bin" "$work/large.mb" "${limits[@]}" --vm \
    --result "$planted/linear.mb.json" >/dev/null || true
if refused=$(python3 -B scripts/lang_tests.py table "$planted") ||
    ! grep -qE '^algebra .* not run$' <<<"$refused" ||
    ! grep -qE '^option .* no test$' <<<"$refused" ||
    ! grep -qE '^result .* limited$' <<<"$refused" ||
    ! grep -qE '^linear .* limited$' <<<"$refused"; then
    echo "FAIL the table takes a module without a passed run for one with it"
    failures=$((failures + 1))
fi

# Constant-time cross-check (WS14 M6). Struct values do not cross the entry ABI (M7), so each
# `secret`-annotated function runs through a wrapper with the same `secret` parameters; public
# points and keys are fixed in the wrapper. A wrapper imports its library from `std/`. One without
# an import calls a private function, and runs at the end of a copy of the library.
# Fields: library:function | `lower ct` flags | wrapper.
ct_entries='ed25519.mb:emul_base||fn ct_emul_base(k: secret u256) -> u256 { return emul_base(k).x; }
ed25519.mb:emul||import "std/ed25519.mb" as ed; fn ct_emul_generator(k: secret u256) -> u256 { return ed::emul(k, ed::B).x; }
ed25519.mb:emul||import "std/ed25519.mb" as ed; fn ct_emul(k: secret u256) -> u256 { let p = ed::EPoint { x: ed::fe_add(ed::B.x, ed::B.x), y: ed::fe_add(ed::B.y, ed::B.y), z: 2u256, t: ed::fe_add(ed::B.t, ed::B.t) }; return ed::emul(k, p).x; }
secp256k1.mb:pmul_base||fn ct_pmul_base(k: secret u256) -> u256 { return pmul_base(k).x; }
secp256k1.mb:pmul||import "std/secp256k1.mb" as secp; fn ct_pmul_generator(k: secret u256) -> u256 { return secp::pmul(k, secp::G).x; }
secp256k1.mb:pmul||import "std/secp256k1.mb" as secp; fn ct_pmul(k: secret u256) -> u256 { return secp::pmul(k, secp::pdbl(secp::G)).x; }
ecdsa_secp256k1.mb:ecdsa_public_key|--bytes-arg sk=1|import "std/ecdsa_secp256k1.mb" as ecdsa; fn ct_ecdsa_public_key(sk: secret bytes) -> [u8; 65] { return ecdsa::ecdsa_public_key(sk).e.b; }
ecdsa_secp256k1.mb:ecdsa_sign|--bytes-arg sk=1 --bytes-arg msg=1|import "std/ecdsa_secp256k1.mb" as ecdsa; fn ct_ecdsa_sign(sk: secret bytes, msg: bytes) -> [u8; 72] { return ecdsa::ecdsa_sign(sk, msg).b; }
ecdh_secp256k1.mb:ecdh_shared|--bytes-arg scalar=1|import "std/ecdh_secp256k1.mb" as ecdh; fn ct_ecdh_shared(scalar: secret bytes) -> [u8; 32] { return ecdh::ecdh_shared(b"\x30\x36\x30\x10\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x05\x2b\x81\x04\x00\x0a\x03\x22\x00\x02\xd8\x09\x6a\xf8\xa1\x1e\x0b\x80" + b"\x03\x7e\x1e\xe6\x82\x46\xb5\xdc\xbb\x0a\xeb\x1c\xf1\x24\x4f\xd7\x67\xdb\x80\xf3\xfa\x27\xda\x2b", scalar).b; }
bip340.mb:bip340_key|--bytes-arg sk=1|import "std/bip340.mb" as bip; fn ct_bip340_key(sk: secret bytes) -> [u8; 32] { return bip::bip340_key(sk).b; }
bip340.mb:bip340_sign|--bytes-arg sk=1 --bytes-arg msg=1 --bytes-arg aux=1|import "std/bip340.mb" as bip; fn ct_bip340_sign(sk: secret bytes, msg: bytes, aux: secret bytes) -> [u8; 64] { return bip::bip340_sign(sk, msg, aux).b; }
ed25519_sig.mb:ed25519_public_key|--bytes-arg seed=1|import "std/ed25519_sig.mb" as edsig; fn ct_ed25519_public_key(seed: secret bytes) -> [u8; 32] { return edsig::ed25519_public_key(seed).b; }
ed25519_sig.mb:ed25519_sign|--bytes-arg seed=1 --bytes-arg msg=1|import "std/ed25519_sig.mb" as edsig; fn ct_ed25519_sign(seed: secret bytes, msg: bytes) -> [u8; 64] { return edsig::ed25519_sign(seed, msg).b; }
mbs_bip340.mb:mbs_bip340_pk||import "std/mbs_bip340.mb" as mbs; fn ct_mbs_bip340_pk(sk: secret [u8; 32]) -> [u8; 32] { return mbs::mbs_bip340_pk(sk); }
mbs_bip340.mb:mbs_bip340_sign|--bytes-arg msg=1|import "std/mbs_bip340.mb" as mbs; fn ct_mbs_bip340_sign(sk: secret [u8; 32], msg: bytes) -> [u8; 64] { return mbs::mbs_bip340_sign(sk, msg); }
mbs_ed25519.mb:mbs_ed25519_pk||import "std/mbs_ed25519.mb" as mbs; fn ct_mbs_ed25519_pk(sk: secret [u8; 32]) -> [u8; 32] { return mbs::mbs_ed25519_pk(sk); }
mbs_ed25519.mb:mbs_ed25519_sign|--bytes-arg msg=1|import "std/mbs_ed25519.mb" as mbs; fn ct_mbs_ed25519_sign(sk: secret [u8; 32], msg: bytes) -> [u8; 64] { return mbs::mbs_ed25519_sign(sk, msg); }
x25519.mb:x25519||import "std/x25519.mb" as x; fn ct_x25519(k: secret [u8; 32]) -> [u8; 32] { return x::x25519(k, [9u8; 32]); }
x25519.mb:base||import "std/x25519.mb" as x; fn ct_x25519_base(k: secret [u8; 32]) -> [u8; 32] { return x::base(k); }
dhkem_x25519_hkdf_sha256.mb:dhkem_shared|--bytes-arg context=2|fn ct_dhkem_shared(dh: secret [u8; 32], context: bytes) -> [u8; 32] { return dhkem_shared(dh, context).k; }
dhkem_x25519_hkdf_sha256.mb:pk||import "std/dhkem_x25519_hkdf_sha256.mb" as kem; fn ct_dhkem_pk(sk: secret [u8; 32]) -> [u8; 32] { return kem::pk(sk); }
dhkem_x25519_hkdf_sha256.mb:encaps||import "std/dhkem_x25519_hkdf_sha256.mb" as kem; fn ct_dhkem_encaps(r: secret [u8; 32]) -> [u8; 32] { return kem::encaps([9u8; 32], r); }
dhkem_x25519_hkdf_sha256.mb:key||import "std/dhkem_x25519_hkdf_sha256.mb" as kem; fn ct_dhkem_key(r: secret [u8; 32]) -> [u8; 32] { return kem::key([9u8; 32], r).k; }
dhkem_x25519_hkdf_sha256.mb:decaps|--samples 8|import "std/dhkem_x25519_hkdf_sha256.mb" as kem; fn ct_dhkem_decaps(sk: secret [u8; 32]) -> [u8; 32] { return kem::decaps(sk, [9u8; 32]).k; }
sha256.mb:sha256_hmac32_1||import "std/sha256.mb" as sha; fn ct_sha256_hmac32_1(key: secret [u8; 32]) -> [u8; 32] { return sha::sha256_hmac32_1(key, [1u8; 32]); }
sha256.mb:sha256_hmac32_2||import "std/sha256.mb" as sha; fn ct_sha256_hmac32_2(key: secret [u8; 32]) -> [u8; 32] { return sha::sha256_hmac32_2(key, [1u8; 32], 2u8); }
sha256.mb:sha256_hmac32_4||import "std/sha256.mb" as sha; fn ct_sha256_hmac32_4(key: secret [u8; 32]) -> [u8; 32] { return sha::sha256_hmac32_4(key, [1u8; 32], 2u8, [3u8; 32], [4u8; 32]); }
hmac_sha256.mb:mac|--bytes-arg key=32 --bytes-arg msg=70|import "std/hmac_sha256.mb" as hmac; fn ct_mac(key: secret bytes, msg: bytes) -> [u8; 32] { return hmac::mac(key, msg); }
hmac_sha256.mb:mac|--bytes-arg key=65 --bytes-arg msg=3|import "std/hmac_sha256.mb" as hmac; fn ct_mac_hashed_key(key: secret bytes, msg: bytes) -> [u8; 32] { return hmac::mac(key, msg); }
hkdf_sha256.mb:extract|--bytes-arg salt=32 --bytes-arg ikm=32|import "std/hkdf_sha256.mb" as hkdf; fn ct_extract(salt: secret bytes, ikm: secret bytes) -> [u8; 32] { return hkdf::extract(salt, ikm); }
hkdf_sha256.mb:expand|--bytes-arg prk=32 --bytes-arg info=2|import "std/hkdf_sha256.mb" as hkdf; fn ct_expand(prk: secret bytes, info: bytes) -> [u8; 42] { let o = hkdf::expand(prk, info, 42); let mut a: [u8; 42] = [0u8; 42]; for i in 0..42u64 { a[i] = o[i]; } return a; }
chacha20_poly1305.mb:enc|--bytes-arg m=65|import "std/chacha20_poly1305.mb" as aead; fn ct_enc(key: secret [u8; 32], m: bytes) -> [u8; 81] { let c = aead::enc(key, [7u8; 12], b"ad", m); let mut a: [u8; 81] = [0u8; 81]; for i in 0..81u64 { a[i] = c[i]; } return a; }
chacha20_poly1305.mb:dec|--bytes-arg c=33|import "std/chacha20_poly1305.mb" as aead; fn ct_dec_refused(key: secret [u8; 32], c: bytes) -> u64 { return len(aead::dec(key, [7u8; 12], b"ad", c)); }
chacha20_poly1305.mb:dec|--bytes-arg m=17|import "std/chacha20_poly1305.mb" as aead; fn ct_dec(key: secret [u8; 32], m: bytes) -> [u8; 17] { let p = aead::dec(key, [7u8; 12], b"ad", aead::enc(key, [7u8; 12], b"ad", m)); let mut a: [u8; 17] = [0u8; 17]; for i in 0..17u64 { a[i] = p[i]; } return a; }
mb_sealed.mb:seal|--bytes-arg v=32|import "std/mb_sealed.mb" as s; fn ct_seal(key: secret [u8; 32], v: bytes) -> [u8; 49] { let c = s::seal(key, [7u8; 12], b"ad", b"\x03\x20\x00\x00\x00" + v); let mut a: [u8; 49] = [0u8; 49]; for i in 0..49u64 { a[i] = c[i]; } return a; }
mb_sealed.mb:open|--bytes-arg v=16|import "std/mb_sealed.mb" as s; fn ct_open(key: secret [u8; 32], v: bytes) -> [u8; 17] { let p = s::open(key, [7u8; 12], b"ad", s::seal(key, [7u8; 12], b"ad", b"\x03\x10\x00\x00\x00" + v), 3u8); let mut a: [u8; 17] = [0u8; 17]; for i in 0..17u64 { a[i] = p[i]; } return a; }
mb_sealed.mb:open|--bytes-arg v=16|import "std/mb_sealed.mb" as s; fn ct_open_other_sort(key: secret [u8; 32], v: bytes) -> u64 { return len(s::open(key, [7u8; 12], b"ad", s::seal(key, [7u8; 12], b"ad", b"\x03\x10\x00\x00\x00" + v), 1u8)); }
unified/crypto/mac/hmac_sha256.mb:tag|--bytes-arg message=70|import "std/crypto/mac/hmac_sha256.mb" as mac; fn ct_crypto_tag(key: secret [u8; 32], message: bytes) -> [u8; 32] { return mac::tag(key, message); }
unified/crypto/mac/hmac_sha256.mb:verify|--bytes-arg message=3|import "std/crypto/mac/hmac_sha256.mb" as mac; fn ct_crypto_mac_refused(key: secret [u8; 32], message: bytes, expected: [u8; 32]) -> bool { return mac::verify(key, message, expected); }
unified/crypto/mac/hmac_sha256.mb:verify|--bytes-arg message=3|import "std/crypto/mac/hmac_sha256.mb" as mac; fn ct_crypto_mac_accepted(key: secret [u8; 32], message: bytes) -> bool { return mac::verify(key, message, mac::tag(key, message)); }
unified/crypto/kdf/hkdf_sha256.mb:extract|--bytes-arg salt=32 --bytes-arg input=32|import "std/crypto/kdf/hkdf_sha256.mb" as kdf; fn ct_crypto_extract(salt: secret bytes, input: secret bytes) -> [u8; 32] { return kdf::extract(salt, input); }
unified/crypto/kdf/hkdf_sha256.mb:expand|--bytes-arg info=2|import "std/crypto/kdf/hkdf_sha256.mb" as kdf; fn ct_crypto_expand(key: secret [u8; 32], info: bytes) -> [u8; 42] { return kdf::expand(key, info); }
unified/crypto/kdf/hkdf_sha256.mb:derive|--bytes-arg salt=32 --bytes-arg input=32 --bytes-arg info=2|import "std/crypto/kdf/hkdf_sha256.mb" as kdf; fn ct_crypto_derive(salt: secret bytes, input: secret bytes, info: bytes) -> [u8; 42] { return kdf::derive(salt, input, info); }
unified/crypto/aead/chacha20_poly1305.mb:seal|--bytes-arg m=65|import "std/crypto/aead/chacha20_poly1305.mb" as aead; fn ct_crypto_seal(key: secret [u8; 32], m: bytes) -> [u8; 81] { let mut a = [0u8; 81]; let c = aead::seal(key, [7; 12], b"ad", m); for i in 0..81 { a[i] = c[i]; } return a; }
unified/crypto/aead/chacha20_poly1305.mb:can_open|--bytes-arg c=16|import "std/crypto/aead/chacha20_poly1305.mb" as aead; fn ct_crypto_can_open_refused(key: secret [u8; 32], c: bytes) -> bool { return aead::can_open(key, [7; 12], b"ad", c); }
unified/crypto/aead/chacha20_poly1305.mb:can_open||import "std/crypto/aead/chacha20_poly1305.mb" as aead; fn ct_crypto_can_open_empty(key: secret [u8; 32]) -> bool { return aead::can_open(key, [7; 12], b"ad", aead::seal(key, [7; 12], b"ad", b"")); }
unified/crypto/aead/chacha20_poly1305.mb:open|--bytes-arg m=17|import "std/crypto/aead/chacha20_poly1305.mb" as aead; fn ct_crypto_open(key: secret [u8; 32], m: bytes) -> [u8; 17] { let mut a = [0u8; 17]; let p = aead::open(key, [7; 12], b"ad", aead::seal(key, [7; 12], b"ad", m)); for i in 0..17 { a[i] = p[i]; } return a; }
unified/crypto/aead/chacha20_poly1305.mb:open_array|--bytes-arg m=17|import "std/crypto/aead/chacha20_poly1305.mb" as aead; fn ct_crypto_open_array(key: secret [u8; 32], m: bytes) -> [u8; 17] { return aead::message(aead::open_array(key, [7; 12], b"ad", aead::seal(key, [7; 12], b"ad", m))); }
unified/crypto/aead/chacha20_poly1305.mb:open_array|--bytes-arg c=33|import "std/crypto/aead/chacha20_poly1305.mb" as aead; fn ct_crypto_open_array_refused(key: secret [u8; 32], c: bytes) -> bool { let r: aead::Opened<17> = aead::open_array(key, [7; 12], b"ad", c); return aead::opened(r); }
crypto/exchange/x25519.mb:public_key||import "std/crypto/exchange/x25519.mb" as x; fn ct_crypto_x25519_public_key(secret_key: secret [u8; 32]) -> [u8; 32] { return x::public_key(secret_key); }
crypto/exchange/x25519.mb:agree|--samples 8|import "std/crypto/exchange/x25519.mb" as x; fn ct_crypto_agree(secret_key: secret [u8; 32]) -> [u8; 32] { return x::shared_secret(x::agree(secret_key, [9; 32])); }
crypto/kem/dhkem_x25519_hkdf_sha256.mb:public_key||import "std/crypto/kem/dhkem_x25519_hkdf_sha256.mb" as kem; fn ct_crypto_kem_public_key(secret_key: secret [u8; 32]) -> [u8; 32] { return kem::public_key(secret_key); }
crypto/kem/dhkem_x25519_hkdf_sha256.mb:ciphertext||import "std/crypto/kem/dhkem_x25519_hkdf_sha256.mb" as kem; fn ct_crypto_ciphertext(randomness: secret [u8; 32]) -> [u8; 32] { return kem::ciphertext([9; 32], randomness); }
crypto/kem/dhkem_x25519_hkdf_sha256.mb:encapsulate|--samples 8|import "std/crypto/kem/dhkem_x25519_hkdf_sha256.mb" as kem; fn ct_crypto_encapsulate(randomness: secret [u8; 32]) -> [u8; 32] { return kem::key(kem::encapsulate([9; 32], randomness)); }
crypto/kem/dhkem_x25519_hkdf_sha256.mb:decapsulate|--samples 8|import "std/crypto/kem/dhkem_x25519_hkdf_sha256.mb" as kem; fn ct_crypto_decapsulate(secret_key: secret [u8; 32]) -> [u8; 32] { return kem::key(kem::decapsulate(secret_key, [9; 32])); }
unified/crypto/signature/ed25519.mb:public_key||import "std/crypto/signature/ed25519.mb" as sig; fn ct_crypto_ed25519_public_key(secret_key: secret [u8; 32]) -> [u8; 32] { return sig::public_key(secret_key); }
unified/crypto/signature/ed25519.mb:sign|--bytes-arg message=1|import "std/crypto/signature/ed25519.mb" as sig; fn ct_crypto_ed25519_sign(secret_key: secret [u8; 32], message: bytes) -> [u8; 64] { return sig::sign(secret_key, message); }
unified/crypto/signature/bip340.mb:public_key||import "std/crypto/signature/bip340.mb" as sig; fn ct_crypto_bip340_public_key(secret_key: secret [u8; 32]) -> [u8; 32] { return match sig::public_key(secret_key) { Option::Some(a) => a, Option::None => [0; 32] }; }
unified/crypto/signature/bip340.mb:sign|--bytes-arg message=1|import "std/crypto/signature/bip340.mb" as sig; fn ct_crypto_bip340_sign(secret_key: secret [u8; 32], message: bytes, aux: secret [u8; 32]) -> [u8; 64] { return match declassify(sig::sign(secret_key, message, aux), "the signature is published") { Option::Some(a) => a, Option::None => [0; 64] }; }
unified/crypto/signature/ecdsa_secp256k1.mb:public_key||import "std/crypto/signature/ecdsa_secp256k1.mb" as sig; fn ct_crypto_ecdsa_public_key(secret_key: secret [u8; 32]) -> [u8; 33] { return match declassify(sig::public_key(secret_key), "the public key is published") { Option::Some(a) => a, Option::None => [0; 33] }; }
unified/crypto/signature/ecdsa_secp256k1.mb:sign|--bytes-arg message=1|import "std/algebra.mb" as algebra; import "std/crypto/signature/ecdsa_secp256k1.mb" as sig; fn ct_crypto_ecdsa_sign(secret_key: secret [u8; 32], message: bytes) -> [u8; 72] { return match sig::sign(secret_key, message) { Option::Some(a) => match algebra::Codec::encode(a) { Option::Some(wire) => wire, Option::None => [0; 72] }, Option::None => [0; 72] }; }'
# Functions whose signature names no secret, but which the library page says accept one. The wrapper
# gives them one, with a release where the page asks for it.
# Fields: `lower ct` flags | wrapper.
labelled_entries='|import "std/algebra.mb" as a; field F = 1000003u256; fn ct_library_algebra(x: secret u256, y: secret u256, k: u16) -> u256 { let xs = [F::reduce(x), F::reduce(y), 7]; return F::value(a::sum(xs) + a::multiply(k, xs[0]) + a::power(xs[1], k) - xs[0] * xs[1]); }
|import "std/algebra.mb" as a; field F = 1000003u256; fn ct_library_encode(x: secret u256) -> [u8; 3] { return match declassify(a::Codec::encode(F::reduce(x)), "every field element has an encoding") { Option::Some(wire) => wire, Option::None => [0; 3] }; }
|import "std/binary.mb" as binary; fn ct_library_binary(x: secret u256, y: secret u256) -> u256 { let a: binary::Binary<283> = binary::Binary::reduce(x); let b: binary::Binary<283> = binary::Binary::reduce(y); return binary::Binary::value(a * b + a - b); }
|import "std/linear.mb" as linear; field F = 1000003u256; fn ct_library_linear(x: secret u256, y: secret u256) -> u256 { let m = linear::Matrix::from_rows([[F::reduce(x), 2], [3, F::reduce(y)]]); let v = linear::Vector::from_array([F::reduce(y), F::reduce(x)]); let w = linear::Matrix::apply(linear::Matrix::mul(m, linear::Matrix::transpose(m)) - m, v); return F::value(linear::Vector::dot(w, F::reduce(x) * v + w)); }
|import "std/polynomial.mb" as poly; field F = 1000003u256; fn ct_library_polynomial(x: secret u256, y: secret u256) -> u256 { let p = poly::Polynomial::from_coeffs([F::reduce(x), F::reduce(y)]); return F::value(poly::Polynomial::evaluate(poly::Polynomial::mul(p, p), F::reduce(y))); }
|import "std/polynomial.mb" as poly; field F = 1000003u256; fn ct_library_shares(x: secret u256, y: secret u256) -> u256 { return match declassify(poly::interpolate_at([1, 2], [F::reduce(x), F::reduce(y)], 0), "the points differ") { Option::Some(z) => F::value(z), Option::None => 0 }; }
|import "std/quotient.mb" as quotient; field F = 1000003u256; struct Root {} impl quotient::Modulus for Root { type Base = F; const DEGREE: usize = 2; fn tail() -> [Self::Base; Self::DEGREE] { return [1, 0]; } } fn ct_library_quotient(x: secret u256, y: secret u256) -> u256 { let a: quotient::Quotient<Root> = quotient::Quotient::from_coeffs([F::reduce(x), F::reduce(y)]); let b = F::reduce(y) * a - a * a; return F::value(b.coeffs[0] + b.coeffs[1]); }
|import "std/residue.mb" as residue; fn ct_library_residue(x: secret u256, y: secret u256) -> u256 { let a: residue::Residue<3328> = residue::Residue::reduce(x); let b: residue::Residue<3328> = residue::Residue::reduce(y); return residue::Residue::value(a * b - a + b); }
|import "std/algebra.mb" as a; import "std/encoding.mb" as encoding; field F = 1000003u256; fn ct_library_byte_orders(x: secret u256, y: secret u256) -> u8 { let big = declassify(a::Codec::encode(encoding::BigEndian::new(F::reduce(x))), "every field element has an encoding"); let little = declassify(a::Codec::encode(encoding::LittleEndian::new(F::reduce(y))), "every field element has an encoding"); return match big { Option::Some(b) => b[2], Option::None => 0 } ^ match little { Option::Some(b) => b[0], Option::None => 0 }; }
|import "std/collections/array.mb" as array; fn ct_library_array(xs: secret [u8; 5], x: secret u8) -> [u8; 5] { let mut out = array::reverse(xs); out[0] = (array::count(xs, x) & 255) as u8; out[1] = array::contains(xs, x) as u8; return out; }
|import "std/collections/array.mb" as array; fn ct_library_array_parts(xs: secret [u8; 5], x: secret u8) -> u8 { let part: Option<[u8; 2]> = declassify(array::copy_part(xs, 1), "the range is public"); let filled = declassify(array::fill(xs, 1, 3, x), "the range is public"); return match part { Option::Some(p) => p[0], Option::None => 0 } ^ match filled { Option::Some(p) => p[2] ^ p[4], Option::None => 0 }; }
|import "std/collections/count.mb" as count; fn ct_library_count(x: secret u8) -> u64 { return count::count_true([x & 1 == 1, x & 2 == 2, x & 4 == 4, x & 8 == 8, x & 16 == 16]); }
|import "std/collections/vec.mb" as vec; fn ct_library_vec(items: [u8; 5], x: secret u8) -> bool { let xs: Vec<u8, 8> = vec::from_array(items); return vec::contains(xs, x); }
|import "std/testing/laws.mb" as laws; field F = 1000003u256; fn ct_library_laws(x: secret u256, y: secret u256) -> bool { return laws::add_is_commutative(F::reduce(x), F::reduce(y)); }
--samples 8|import "std/algebra.mb" as a; import "std/groups/ristretto255.mb" as g; fn ct_library_ristretto(k: secret u256) -> [u8; 32] { let p = g::Scalar::reduce(k) * g::Point::generator(); return match declassify(a::Codec::encode(p), "the point is published") { Option::Some(b) => b, Option::None => [0; 32] }; }
--samples 8|import "std/algebra.mb" as a; import "std/groups/secp256k1.mb" as g; fn ct_library_secp(k: secret u256) -> bool { return g::Scalar::reduce(k) * g::Point::generator() == g::Point::generator(); }
--bytes-arg part=2|import "std/protocol/transcript.mb" as t; fn ct_library_transcript(part: secret bytes, key: secret [u8; 32], x: secret u64) -> [u8; 32] { let all = t::add_integer(t::add_array(t::add(t::begin(b"test"), part), key), x); let mut end = [0u8; 32]; for i in 0..32 { end[i] = all[len(all) - 32 + i]; } return end; }
--bytes-arg message=5|import "std/crypto/hash.mb" as hash; fn ct_library_sha256(message: secret bytes) -> [u8; 32] { return hash::sha256(message); }
--bytes-arg message=5|import "std/crypto/hash.mb" as hash; fn ct_library_sha512(message: secret bytes) -> [u8; 64] { return hash::sha512(message); }
--bytes-arg message=5|import "std/crypto/hash.mb" as hash; fn ct_library_sha3_256(message: secret bytes) -> [u8; 32] { return hash::sha3_256(message); }
--bytes-arg message=5|import "std/crypto/hash.mb" as hash; fn ct_library_keccak_256(message: secret bytes) -> [u8; 32] { return hash::keccak_256(message); }
--bytes-arg message=5|import "std/sha512.mb" as sha; fn ct_library_sha512_msg(message: secret bytes) -> [u8; 64] { return sha::sha512_msg(message); }
--bytes-arg message=5|import "std/keccak.mb" as keccak; fn ct_library_sha3(message: secret bytes) -> [u8; 32] { return keccak::sha3_256(message); }
--bytes-arg entry=2|import "std/merkle.mb" as merkle; fn ct_library_merkle(entry: secret bytes, right: secret [u8; 32]) -> [u8; 32] { return merkle::node(merkle::leaf(entry), right); }
|import "std/option.mb" as option; fn ct_library_option(present: bool, x: u8, fallback: secret u8) -> u8 { let mut value: Option<u8> = Option::None; if present { value = Option::Some(x); } return option::unwrap_or(value, fallback); }
|import "std/result.mb" as result; fn ct_library_result(present: bool, x: u8, fallback: secret u8) -> u8 { let mut value: Result<u8, u8> = Result::Err(x); if present { value = Result::Ok(x); } return result::unwrap_or(value, fallback); }
--bytes-arg message=2|import "std/protocol/envelope.mb" as envelope; fn ct_library_envelope(message: secret bytes, session: [u8; 32]) -> [u8; 32] { let all = envelope::add_header(message, envelope::Header { session: session, sequence: 1, sender: 2 }); let mut start = [0u8; 32]; for i in 0..32 { start[i] = all[i]; } return start; }
|import "std/protocol/vote.mb" as vote; fn ct_library_session_of(fresh: secret [u8; 32]) -> [u8; 32] { return vote::session_of(b"topic", fresh); }'
# Prints the `secret` parameters of a signature. A wrapper has the size 32 where its function has N.
secret_params() { grep -oE '[a-z_0-9]+: secret [^,)]+' <<<"${1//; N]/; 32]}" | tr '\n' ' '; }
# Prints library:function for each function that no wrapper among the entries $1 calls with the same
# `secret` parameters, and library:line for a `secret` that is neither in a signature on one line nor
# a field of a structure.
unwrapped() {
    local declares='^(pub )?fn ([a-z_0-9]+)(<const N: usize>)?\(' library line signature name target wrapper found
    while IFS=: read -r library line signature; do
        name=$line
        if [[ $signature =~ $declares ]]; then
            name=${BASH_REMATCH[2]}
        fi
        found=0
        while IFS='|' read -r target _ wrapper; do
            if [ "$target" = "$library:$name" ] && [[ $wrapper =~ [^a-z_0-9]$name\( ]] &&
                [ "$(secret_params "$wrapper")" = "$(secret_params "$signature")" ]; then
                found=1
            fi
        done <<<"$1"
        if [ "$found" = 0 ]; then
            echo "$library:$name"
        fi
    done < <(find lib/lang -name '*.mb' -exec awk '
        /^(pub )?(opaque )?struct .*[{]$/ { fields = 1 }
        !fields && /^[^\/"]*: secret / { print FILENAME ":" FNR ":" $0 }
        /^}/ { fields = 0 }' {} + | sed 's|^lib/lang/||')
}
for target in $(unwrapped "$ct_entries"); do
    echo "FAIL ct $target: no wrapper with its \`secret\` parameters in check-lower-libs.sh"
    failures=$((failures + 1))
done
# The same check must report every function above if its wrapper is gone or takes its secrets as
# public.
wrapped=$(cut -d'|' -f1 <<<"$ct_entries" | sort -u)
unreported=$(for entries in "" "${ct_entries//: secret /: }"; do
    comm -13 <(unwrapped "$entries" | sort -u) <(echo "$wrapped")
done)
if [ -n "$unreported" ]; then
    echo "FAIL ct wrappers: the check passes without a wrapper for ${unreported//$'\n'/, }"
    failures=$((failures + 1))
else
    echo "ok ct wrappers: each of $(wc -l <<<"$wrapped") functions is reported without its wrapper"
fi
cp -R lib/lang "$work/lang"
while IFS='|' read -r target flags wrapper; do
    entry=$(sed -E 's/.*fn (ct_[a-z_0-9]+)\(.*/\1/' <<<"$wrapper")
    source=$work/$entry.mb
    if [[ $wrapper != import* ]]; then
        source=$work/lang/${target%:*}
    fi
    printf '%s\n' "$wrapper" >>"$source"
    read -ra extra <<<"$flags"
    if out=$("$bin" lower ct "$source" --entry "$entry" "${budget[@]}" ${extra[@]+"${extra[@]}"} 2>&1); then
        classes=$(sed -nE 's/^declassified branches split the samples into ([0-9]+) classes.*/; \1 declassification classes/p' <<<"$out")
        echo "ok ct ${entry#ct_}: $(tail -n 1 <<<"$out")$classes"
    else
        echo "FAIL ct ${entry#ct_}"
        grep -vE '^(profile|public) ' <<<"$out" || true
        failures=$((failures + 1))
    fi
done < <(
    echo "$ct_entries"
    echo "|${labelled_entries//$'\n'/$'\n|'}"
)

if [ "$gas_report" = 1 ]; then
    # Small roots that import ed25519.mb and sha256.mb. Lowering emits only the functions an
    # entry reaches, so the rest of a library changes no byte and no gas.
    printf '%s\n' 'import "std/ed25519.mb" as ed;' \
        'pub fn emul_x(k: u256) -> u256 { return ed::emul(k, ed::B).x; }' >"$work/emul.mb"
    # A build takes no `bytes` argument, so its message is an array that the entry copies.
    printf '%s\n' 'import "std/sha256.mb" as sha;' \
        'pub fn digest(m: [u8; 64]) -> [u8; 32] {' \
        "    let mut b: bytes = b\"$(printf '\\x00%.0s' {1..64})\";" \
        '    for i in 0..64u64 { b[i] = m[i]; }' \
        '    return sha::sha256_final(sha::sha256_update_bytes(sha::sha256_init(), b));' \
        '}' >"$work/sha.mb"
    scalar=0x$(printf 'f%.0s' {1..63})
    message=0x$(printf '61%.0s' {1..64})
    # The results come from Python: affine additions on edwards25519, and hashlib.
    emul_x=38408568149790372582884978399847740305637855116916277621079672014300606775847
    digest=0xffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb
    for run in "emul $work/emul.mb emul_x $scalar $emul_x" "sha256-64-byte-array $work/sha.mb digest $message $digest"; do
        read -r name file entry value result <<<"$run"
        "$bin" build "$file" --entry "$entry" --out "$work/builds" "${budget[@]}" >"$work/build"
        built=$(sed -n "s/^built $entry: //p" "$work/build")
        "$bin" lower exec "$built/$entry.mbvm" "${budget[@]}" --arg "$value" >"$work/ran"
        awk -v name="$name" '/^gas_used:/ { print "gas " name ": " $2; f = 1 } END { exit !f }' "$work/ran"
        if ! grep -qx "result: $result" "$work/ran"; then
            echo "FAIL $entry: want the result $result"
            cat "$work/ran"
            failures=$((failures + 1))
        fi
    done
fi

vectors=crates/milkybar-proto/tests/mathematics/vectors.txt
if ! python3 -B scripts/gen-math-vectors.py | cmp - "$vectors"; then
    echo "FAIL $vectors is not what scripts/gen-math-vectors.py prints"
    failures=$((failures + 1))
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

#!/usr/bin/env bash
# Run the Milkybar-subset libraries (lib/lang/*.mb) against the committed
# conformance vectors.
#
# Steps:
#   1. self-tests of lib/lang/{keccak,secp256k1,ed25519}.mb
#   2. scripts/gen-lang-vectors.py -> target/lang-vectors/<suite>.mb
#   3. each generated suite under the reference interpreter, concurrently
#
# Usage: scripts/check-lang-libs.sh [path-to-milkybar-binary]
#
# Environment:
#   MILKYBAR_BIN             binary to use (default target/release/milkybar, then
#                            target/debug/milkybar)
#   LANG_LIBS_FUEL           fuel budget per test (default 2000000000)
#   LANG_LIBS_MEM            charged-allocation budget per test, bytes (default 268435456)
#   LANG_LIBS_TAMPER=S#I     pass `--tamper S#I` to the generator (non-vacuity check;
#                            the run is then expected to FAIL)
#
# Fuel numbers are reference-interpreter fuel (a model-relative schedule), not VM gas.
# Exit status is 1 on any mismatch, trap, OutOfGas, missing vector or tool failure.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$root"

bin=${1:-${MILKYBAR_BIN:-}}
if [ -z "$bin" ]; then
    if [ -x target/release/milkybar ]; then
        bin=target/release/milkybar
    elif [ -x target/debug/milkybar ]; then
        bin=target/debug/milkybar
    else
        echo "FAIL no milkybar binary; run: cargo build --release -p milkybar-cli" >&2
        exit 1
    fi
fi

fuel=${LANG_LIBS_FUEL:-2000000000}
mem=${LANG_LIBS_MEM:-268435456}
out=target/lang-vectors

# suite name -> pinned vector count (must match scripts/gen-lang-vectors.py)
suites=(keccak_f hashes secp256k1_arith ed25519_arith)
expected_count() {
    case "$1" in
        keccak_f) echo 64 ;;
        hashes) echo 208 ;;
        secp256k1_arith) echo 115 ;;
        ed25519_arith) echo 109 ;;
        *) echo 0 ;;
    esac
}

now() { python3 -c 'import time; print("%.3f" % time.time())'; }

hash_file() {
    # sha256 of one file, portable between Linux (sha256sum) and macOS (shasum)
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    else
        shasum -a 256 "$1" | awk '{print $1}'
    fi
}

hash_stdin() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum | awk '{print $1}'
    else
        shasum -a 256 | awk '{print $1}'
    fi
}

policy_of() {
    case "$1" in
        keccak_f) echo "FIPS202-exact-lane-order" ;;
        hashes) echo "FIPS202-exact-sha3-256-keccak-256-shake256" ;;
        secp256k1_arith) echo "SEC1-canonical-strict-decode-ERR-is-declared-rejection" ;;
        ed25519_arith) echo "RFC8032-canonical-strict-decode-reencode-ERR-is-declared-rejection" ;;
        *) echo "none" ;;
    esac
}

vec_file_of() {
    case "$1" in
        keccak_f) echo conformance/vectors/generated/keccak_f.vec ;;
        hashes) echo conformance/vectors/generated/hashes.vec ;;
        secp256k1_arith) echo conformance/vectors/generated/secp256k1_arith.vec ;;
        ed25519_arith) echo conformance/vectors/generated/ed25519_arith.vec ;;
    esac
}
t0=$(now)

mkdir -p "$out"
rm -f "$out"/*.out "$out"/*.status

run_lang() {
    # run_lang <label> <file> [interpreter options...]: runs the file, stores
    # output and exit status.
    local label=$1 file=$2 status=0
    shift 2
    "$bin" lang run "$file" "$@" >"$out/$label.out" 2>&1 || status=$?
    echo "$status" >"$out/$label.status"
}

# 1. library self-tests (background; independent of generation). They run with
# the interpreter's default budget (10 000 000 fuel, 64 MiB per test): the
# libraries are meant to run standalone, so no extra budget is granted here.
libs=(keccak secp256k1 ed25519)
pids=()
for lib in "${libs[@]}"; do
    run_lang "selftest-$lib" "lib/lang/$lib.mb" &
    pids+=($!)
done

# 2. generate the suites.
gen_args=(--out "$out")
if [ -n "${LANG_LIBS_TAMPER:-}" ]; then
    gen_args+=(--tamper "$LANG_LIBS_TAMPER")
    echo "lang-libs: TAMPER ${LANG_LIBS_TAMPER} (a failure is expected)"
fi
python3 scripts/gen-lang-vectors.py "${gen_args[@]}"

# 3. the four suites, concurrently.
for s in "${suites[@]}"; do
    run_lang "$s" "$out/$s.mb" --fuel "$fuel" --mem "$mem" &
    pids+=($!)
done
for pid in "${pids[@]}"; do
    wait "$pid" || true
done

mismatches=0
aborted=0
total_vectors=0
tool_failures=0

classify() {
    # classify <file>: prints "<mismatches> <aborted>" for FAIL lines in a file.
    awk '
        /^FAIL / {
            if ($0 ~ /assert failed/) m++; else a++
        }
        END { printf "%d %d\n", m, a }
    ' "$1"
}

# Self-test results.
for lib in "${libs[@]}"; do
    f="$out/selftest-$lib.out"
    status=$(cat "$out/selftest-$lib.status")
    tests=$(grep -c -E '^(ok:|FAIL) ' "$f" || true)
    read -r m a < <(classify "$f")
    if [ "$status" -ne 0 ] && [ "$m" -eq 0 ] && [ "$a" -eq 0 ]; then
        # non-zero exit without a FAIL line: compile error or tool failure
        tool_failures=$((tool_failures + 1))
        echo "lang-libs: selftest $lib exited $status:"
        sed 's/^/    /' "$f" | head -20
    fi
    mismatches=$((mismatches + m))
    aborted=$((aborted + a))
    echo "lang-libs: selftest $lib tests=$tests failed=$((m + a))"
done

# Vector suites.
for s in "${suites[@]}"; do
    f="$out/$s.out"
    status=$(cat "$out/$s.status")
    want=$(expected_count "$s")
    seen=$(grep -c -E "^(ok: |FAIL )$s#[0-9]+ " "$f" || true)
    passed=$(grep -c -E "^ok: $s#[0-9]+ " "$f" || true)
    vm=$(grep -E "^FAIL $s#[0-9]+ " "$f" | grep -c 'assert failed' || true)
    va=$(grep -E "^FAIL $s#[0-9]+ " "$f" | grep -vc 'assert failed' || true)
    # grep exits 1 when nothing matches (a suite that failed to compile or
    # failed every vector); under `pipefail` that would abort before the
    # diagnostics below, so the sum is computed in one awk pass instead.
    vfuel=$(awk -v s="$s" '$1 == "ok:" && $2 ~ ("^" s "#[0-9]+$") {
        match($0, /\(fuel [0-9]+/); print substr($0, RSTART + 6, RLENGTH - 6)
    }' "$f" | awk '{ t += $1 } END { printf "%d", t }')
    # Vectors that produced no result line (compile error, crash) are aborted.
    missing=$((want - seen))
    if [ "$missing" -lt 0 ]; then missing=0; fi
    va=$((va + missing))
    # FAIL lines from library self-tests embedded in the suite file.
    read -r sm sa < <(classify "$f")
    extra_m=$((sm - vm))
    extra_a=$((sa - (va - missing)))
    if [ "$status" -ne 0 ] && [ "$seen" -eq 0 ]; then
        tool_failures=$((tool_failures + 1))
        echo "lang-libs: suite $s exited $status without vector results:"
        sed 's/^/    /' "$f" | head -20
    fi
    vecsha=$(hash_file "$(vec_file_of "$s")")
    echo "lang-vectors: $s vectors=$want passed=$passed failed=$vm aborted=$va checks=$want sha256=$vecsha policy=$(policy_of "$s") fuel=$vfuel"
    if [ "$extra_m" -gt 0 ] || [ "$extra_a" -gt 0 ]; then
        echo "lang-libs: $s: library self-test failures inside suite file: mismatched=$extra_m aborted=$extra_a"
    fi
    grep -E "^FAIL " "$f" | head -10 | sed 's/^/    /' || true
    mismatches=$((mismatches + vm + extra_m))
    aborted=$((aborted + va + extra_a))
    total_vectors=$((total_vectors + want))
done

t1=$(now)
wall=$(awk -v a="$t0" -v b="$t1" 'BEGIN { printf "%.1f", b - a }')
manifest_sha=$(hash_file conformance/vectors/MANIFEST.sha256)
library_sha=$(cat lib/lang/keccak.mb lib/lang/secp256k1.mb lib/lang/ed25519.mb | hash_stdin)
echo "lang-libs: suites=${#suites[@]} vectors=$total_vectors mismatches=$mismatches aborted=$aborted"
# Coverage label: this run exercises the four generated differential suites and
# the libraries' self-tests only. It is not tier A or tier B completion
# (design/conformance-tiers.md): the pinned public suites, the signature suites
# and the tier A group/hash law obligations are not run here.
echo "lang-libs: record coverage=partial tier_a=incomplete tier_b=incomplete suites=generated-vector-suites manifest_sha256=$manifest_sha library_hash=$library_sha vectors=$total_vectors mismatches=$mismatches aborted=$aborted"
echo "lang-libs: not-run tier_b-public-suites=nist-cavp-sha3-256,nist-cavp-shake256,xkcp-keccak-f,keccak-shortmsgkat-256,wycheproof-ecdsa,wycheproof-ecdh,bip340,rfc8032-ed25519,wycheproof-ed25519"
echo "lang-libs: not-run tier_b-signature-suites=secp256k1_sign,ed25519_sign tier_a-laws=hash-determinism,group-associativity,scalar-composition-a(bP)=(ab)P,ed25519-torsion-q*decode(b)-and-gcd(q,h)"
echo "lang-libs: wall clock ${wall}s (fuel/mem budget per test: $fuel / $mem B)"

if [ "$mismatches" -ne 0 ] || [ "$aborted" -ne 0 ] || [ "$tool_failures" -ne 0 ]; then
    exit 1
fi

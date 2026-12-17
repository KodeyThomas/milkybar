#!/usr/bin/env bash
# Run the Milkybar-subset libraries (lib/lang/*.mb) against the committed
# conformance vectors.
#
# Steps:
#   1. self-tests of lib/lang/{keccak,secp256k1,ed25519}.mb
#   2. scripts/gen-lang-vectors.py -> target/lang-vectors/<suite>.mb
#   3. each generated suite under the reference interpreter, concurrently
#   4. with `--public`: the pinned public hash suites (NIST CAVP SHA3-256 and
#      SHAKE256, Keccak ShortMsgKAT_256, XKCP Keccak-f[1600]) read in place
#      from conformance/vectors/upstream/, concurrently with step 3
#   5. with `--tier-a`: the tier A law suites from design/conformance-tiers.md
#      Section 2 (hash determinism, group commutativity/associativity, scalar
#      composition a(bP)=(ab)P for both curves, (a+b)B for Ed25519, Ed25519
#      torsion/cofactor probes), generated from the independent Python oracle
#      with the fixed seed milkybar-tier-a-laws-v1, concurrently with step 3
#   6. with `--negative`: a tampered suite must report exactly the tampered
#      vector as an assertion mismatch, with every other vector passing and no
#      trap or resource abort (harness non-vacuity control)
#
# Usage: scripts/check-lang-libs.sh [--public] [--tier-a] [--negative] [path-to-milkybar-binary]
#
# Environment:
#   MILKYBAR_BIN             binary to use (default target/release/milkybar, then
#                            target/debug/milkybar)
#   LANG_LIBS_FUEL           fuel budget per test (default 2000000000)
#   LANG_LIBS_MEM            charged-allocation budget per generated-suite test,
#                            bytes (default 268435456)
#   LANG_LIBS_PUBLIC_MEM     charged-allocation budget per public-suite test,
#                            bytes (default 2147483648; the largest NIST
#                            long message charges 755 MB, peak RSS stays ~22 MiB)
#   LANG_LIBS_PUBLIC=1       same as --public
#   LANG_LIBS_TIER_A=1       same as --tier-a
#   LANG_LIBS_TAMPER=S#I     pass `--tamper S#I` to the generator (non-vacuity
#                            check; the run is then expected to FAIL). A public
#                            suite target implies --public; a tier_a_... target
#                            implies --tier-a.
#   LANG_LIBS_NEGATIVE       tamper target for --negative (default
#                            sha3_256_short#0, or tier_a_hash_determinism#0 when
#                            --tier-a is set). Accepts a public hash suite or a
#                            tier_a_... law suite.
#
# Fuel numbers are reference-interpreter fuel (a model-relative schedule), not VM gas.
# Exit status is 1 on any mismatch, trap, OutOfGas, missing vector or tool failure.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$root"

public=0
tier_a=0
negative=0
positional=()
for arg in "$@"; do
    case "$arg" in
        --public) public=1 ;;
        --tier-a) tier_a=1 ;;
        --negative) negative=1 ;;
        --*)
            echo "lang-libs: unknown option '$arg' (usage: $0 [--public] [--tier-a] [--negative] [binary])" >&2
            exit 2
            ;;
        *) positional+=("$arg") ;;
    esac
done
if [ "${LANG_LIBS_PUBLIC:-0}" != "0" ]; then
    public=1
fi
if [ "${LANG_LIBS_TIER_A:-0}" != "0" ]; then
    tier_a=1
fi

bin=${MILKYBAR_BIN:-}
if [ ${#positional[@]} -gt 0 ]; then
    bin=${positional[0]}
fi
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
public_mem=${LANG_LIBS_PUBLIC_MEM:-2147483648}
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

# Pinned public hash suites: name -> record count, source and declared policy.
# The counts must match scripts/gen-lang-vectors.py PUBLIC_SUITES.
public_suites=(sha3_256_short sha3_256_long shake256_short shake256_long shake256_varout keccak_256_kat keccak_f_public)
expected_public_count() {
    case "$1" in
        sha3_256_short) echo 137 ;;
        sha3_256_long) echo 100 ;;
        shake256_short) echo 273 ;;
        shake256_long) echo 100 ;;
        shake256_varout) echo 1246 ;;
        keccak_256_kat) echo 256 ;;
        keccak_f_public) echo 2 ;;
        *) echo 0 ;;
    esac
}
public_source() {
    case "$1" in
        sha3_256_short) echo upstream/nist/SHA3_256ShortMsg.rsp ;;
        sha3_256_long) echo upstream/nist/SHA3_256LongMsg.rsp ;;
        shake256_short) echo upstream/nist/SHAKE256ShortMsg.rsp ;;
        shake256_long) echo upstream/nist/SHAKE256LongMsg.rsp ;;
        shake256_varout) echo upstream/nist/SHAKE256VariableOut.rsp ;;
        keccak_256_kat) echo upstream/keccak/ShortMsgKAT_256.txt ;;
        keccak_f_public) echo upstream/xkcp/KeccakF-1600-IntermediateValues.txt ;;
        *) echo unknown ;;
    esac
}
public_policy() {
    case "$1" in
        sha3_256_short|sha3_256_long) echo "FIPS202-SHA3-256" ;;
        shake256_short|shake256_long|shake256_varout) echo "FIPS202-SHAKE256-out<=512B" ;;
        keccak_256_kat) echo "original-Keccak-256-suffix-0x01" ;;
        keccak_f_public) echo "FIPS202-exact-lane-order" ;;
        *) echo "none" ;;
    esac
}

# Tier A law suites: one suite per declared obligation, each generated from
# the independent Python oracle with a fixed seed. They are skipped unless
# --tier-a is passed; counts must match scripts/gen-lang-vectors.py
# TIER_A_SUITES.
tier_a_seed=milkybar-tier-a-laws-v1
tier_a_suites=(tier_a_hash_determinism tier_a_secp_commutativity tier_a_secp_associativity tier_a_secp_scalar_composition tier_a_ed_commutativity tier_a_ed_associativity tier_a_ed_scalar_composition tier_a_ed_scalar_add tier_a_ed_torsion_cofactor)
expected_tier_a_count() {
    case "$1" in
        tier_a_hash_determinism) echo 12 ;;
        tier_a_secp_commutativity) echo 2 ;;
        tier_a_secp_associativity) echo 2 ;;
        tier_a_secp_scalar_composition) echo 1 ;;
        tier_a_ed_commutativity) echo 2 ;;
        tier_a_ed_associativity) echo 2 ;;
        tier_a_ed_scalar_composition) echo 1 ;;
        tier_a_ed_scalar_add) echo 2 ;;
        tier_a_ed_torsion_cofactor) echo 5 ;;
        *) echo 0 ;;
    esac
}
tier_a_policy() {
    case "$1" in
        tier_a_hash_determinism) echo "repeated-calls-exact-expected;len=0,1,135,136,137,271,272,273;perm-edge-states" ;;
        tier_a_secp_*) echo "SEC1-canonical-strict-decode;canonical-scalar" ;;
        tier_a_ed_torsion_cofactor) echo "require-subgroup-rejection;gcd(q,h)=gcd(L,8)=1;h=8;q*decode=identity" ;;
        tier_a_ed_*) echo "RFC8032-canonical-full-curve-decode;canonical-scalar" ;;
        *) echo "none" ;;
    esac
}

# A tamper target in a public or tier A suite needs that suite generated and run.
if [ -n "${LANG_LIBS_TAMPER:-}" ]; then
    tamper_suite=${LANG_LIBS_TAMPER%%#*}
    if [ "$(expected_public_count "$tamper_suite")" -gt 0 ]; then
        public=1
    fi
    if [ "$(expected_tier_a_count "$tamper_suite")" -gt 0 ]; then
        tier_a=1
    fi
fi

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

materialized_of() {
    # One `test "<suite>#<n>"` block per declared vector, or the harness is
    # silently short and a pass would mean nothing.
    local file="$out/$1.mb"
    if [ ! -f "$file" ]; then
        echo 0
        return
    fi
    grep -c -E "^test \"$1#[0-9]+\"" "$file" || true
}

asserts_of() {
    # Assertions inside the generated section only (the appended library
    # source carries its own self-tests).
    local file="$out/$1.mb"
    if [ ! -f "$file" ]; then
        echo 0
        return
    fi
    awk -v s="$1" 'index($0, "vectors: " s " ") { p = 1 } p && /assert\(/ { n++ } END { print n + 0 }' "$file"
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
if [ "$public" -eq 1 ]; then
    gen_args+=(--public)
fi
if [ "$tier_a" -eq 1 ]; then
    gen_args+=(--tier-a)
fi
if [ -n "${LANG_LIBS_TAMPER:-}" ]; then
    gen_args+=(--tamper "$LANG_LIBS_TAMPER")
    echo "lang-libs: TAMPER ${LANG_LIBS_TAMPER} (a failure is expected)"
fi
python3 scripts/gen-lang-vectors.py "${gen_args[@]}"

# 3. the four generated suites, concurrently; with --public, the pinned public
# hash suites run alongside them.
for s in "${suites[@]}"; do
    run_lang "$s" "$out/$s.mb" --fuel "$fuel" --mem "$mem" &
    pids+=($!)
done
if [ "$public" -eq 1 ]; then
    for s in "${public_suites[@]}"; do
        run_lang "$s" "$out/$s.mb" --fuel "$fuel" --mem "$public_mem" &
        pids+=($!)
    done
fi
if [ "$tier_a" -eq 1 ]; then
    for s in "${tier_a_suites[@]}"; do
        run_lang "$s" "$out/$s.mb" --fuel "$fuel" --mem "$mem" &
        pids+=($!)
    done
fi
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
    mat=$(materialized_of "$s")
    asserts=$(asserts_of "$s")
    if [ "$mat" -ne "$want" ] || [ "$asserts" -lt "$mat" ]; then
        # A suite that silently emits fewer test blocks than the pinned vector
        # count would pass on the blocks it has; that is a harness failure.
        tool_failures=$((tool_failures + 1))
        echo "lang-libs: suite $s materialized=$mat asserts=$asserts expected_blocks=$want"
    fi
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
    echo "lang-vectors: $s vectors=$want passed=$passed failed=$vm aborted=$va checks=$want materialized=$mat asserts=$asserts sha256=$vecsha policy=$(policy_of "$s") fuel=$vfuel"
    if [ "$extra_m" -gt 0 ] || [ "$extra_a" -gt 0 ]; then
        echo "lang-libs: $s: library self-test failures inside suite file: mismatched=$extra_m aborted=$extra_a"
    fi
    grep -E "^FAIL " "$f" | head -10 | sed 's/^/    /' || true
    mismatches=$((mismatches + vm + extra_m))
    aborted=$((aborted + va + extra_a))
    total_vectors=$((total_vectors + want))
done

# Pinned public hash suites. Executed, skipped and aborted cases are reported
# separately: a run without --public skips all of them, and the skipped count
# is the full declared obligation, not zero.
public_declared=0
public_executed=0
public_skipped=0
public_aborted=0
public_mismatches=0
public_tool_failures=0
for s in "${public_suites[@]}"; do
    public_declared=$((public_declared + $(expected_public_count "$s")))
done

if [ "$public" -eq 0 ]; then
    for s in "${public_suites[@]}"; do
        want=$(expected_public_count "$s")
        echo "lang-vectors-public: $s status=skipped reason=not-requested declared=$want executed=0 skipped=$want aborted=0 source=$(public_source "$s")"
        public_skipped=$((public_skipped + want))
    done
    public_status=skipped
else
    for s in "${public_suites[@]}"; do
        f="$out/$s.out"
        status=$(cat "$out/$s.status")
        want=$(expected_public_count "$s")
        mat=$(materialized_of "$s")
        asserts=$(asserts_of "$s")
        seen=$(grep -c -E "^(ok: |FAIL )$s#[0-9]+ " "$f" || true)
        passed=$(grep -c -E "^ok: $s#[0-9]+ " "$f" || true)
        vm=$(grep -E "^FAIL $s#[0-9]+ " "$f" | grep -c 'assert failed' || true)
        va=$(grep -E "^FAIL $s#[0-9]+ " "$f" | grep -vc 'assert failed' || true)
        vfuel=$(awk -v s="$s" '$1 == "ok:" && $2 ~ ("^" s "#[0-9]+$") {
            match($0, /\(fuel [0-9]+/); print substr($0, RSTART + 6, RLENGTH - 6)
        }' "$f" | awk '{ t += $1 } END { printf "%d", t }')
        missing=$((want - seen))
        if [ "$missing" -lt 0 ]; then missing=0; fi
        va=$((va + missing))
        # Extra ok/FAIL lines beyond the declared vectors would mean the
        # generated file does not match the pinned record count.
        extra=$((seen - want))
        if [ "$extra" -lt 0 ]; then extra=0; fi
        pstatus=ok
        if [ "$vm" -ne 0 ] || [ "$va" -ne 0 ] || [ "$mat" -ne "$want" ] || [ "$asserts" -lt "$want" ] || [ "$extra" -ne 0 ]; then
            pstatus=failed
            public_tool_failures=$((public_tool_failures + 1))
        fi
        if [ "$status" -ne 0 ] && [ "$seen" -eq 0 ]; then
            echo "lang-libs: public suite $s exited $status without vector results:"
            sed 's/^/    /' "$f" | head -20
        fi
        src=$(public_source "$s")
        srcsha=$(hash_file "conformance/vectors/$src")
        echo "lang-vectors-public: $s status=$pstatus declared=$want materialized=$mat asserts=$asserts executed=$passed mismatched=$vm aborted=$va skipped=0 extra=$extra source=$src source_sha256=$srcsha policy=$(public_policy "$s") fuel=$vfuel"
        public_executed=$((public_executed + passed))
        public_mismatches=$((public_mismatches + vm))
        public_aborted=$((public_aborted + va))
        grep -E "^FAIL " "$f" | head -10 | sed 's/^/    /' || true
    done
    public_status=complete
    if [ "$public_mismatches" -ne 0 ] || [ "$public_aborted" -ne 0 ] || [ "$public_tool_failures" -ne 0 ]; then
        public_status=failed
    fi
fi

echo "lang-libs: public-hashes declared=$public_declared executed=$public_executed skipped=$public_skipped aborted=$public_aborted mismatched=$public_mismatches status=$public_status"

# Tier A law suites. Executed, skipped and aborted are reported separately:
# without --tier-a every obligation is skipped with its full declared count;
# tier_a is complete only when every declared obligation executed every
# materialized test with 0 mismatches, 0 aborts and 0 skipped.
tier_a_declared=0
tier_a_executed=0
tier_a_skipped=0
tier_a_aborted=0
tier_a_mismatched=0
tier_a_ok=0
tier_a_failed=0
tier_a_failed_list=""
for s in "${tier_a_suites[@]}"; do
    tier_a_declared=$((tier_a_declared + $(expected_tier_a_count "$s")))
done

if [ "$tier_a" -eq 0 ]; then
    for s in "${tier_a_suites[@]}"; do
        want=$(expected_tier_a_count "$s")
        echo "lang-vectors-tier-a: $s status=skipped reason=not-requested declared=$want materialized=0 asserts=0 executed=0 mismatched=0 aborted=0 skipped=$want extra=0 seed=$tier_a_seed policy=$(tier_a_policy "$s")"
        tier_a_skipped=$((tier_a_skipped + want))
    done
    tier_a_status=skipped
else
    for s in "${tier_a_suites[@]}"; do
        f="$out/$s.out"
        status=$(cat "$out/$s.status")
        want=$(expected_tier_a_count "$s")
        mat=$(materialized_of "$s")
        asserts=$(asserts_of "$s")
        seen=$(grep -c -E "^(ok: |FAIL )$s#[0-9]+ " "$f" || true)
        passed=$(grep -c -E "^ok: $s#[0-9]+ " "$f" || true)
        vm=$(grep -E "^FAIL $s#[0-9]+ " "$f" | grep -c 'assert failed' || true)
        va=$(grep -E "^FAIL $s#[0-9]+ " "$f" | grep -vc 'assert failed' || true)
        vfuel=$(awk -v s="$s" '$1 == "ok:" && $2 ~ ("^" s "#[0-9]+$") {
            match($0, /\(fuel [0-9]+/); print substr($0, RSTART + 6, RLENGTH - 6)
        }' "$f" | awk '{ t += $1 } END { printf "%d", t }')
        missing=$((want - seen))
        if [ "$missing" -lt 0 ]; then missing=0; fi
        va=$((va + missing))
        extra=$((seen - want))
        if [ "$extra" -lt 0 ]; then extra=0; fi
        read -r sm sa < <(classify "$f")
        extra_m=$((sm - vm))
        extra_a=$((sa - (va - missing)))
        sstatus=ok
        if [ "$status" -ne 0 ] || [ "$vm" -ne 0 ] || [ "$va" -ne 0 ] || [ "$mat" -ne "$want" ] || [ "$asserts" -lt "$want" ] || [ "$extra" -ne 0 ] || [ "$extra_m" -gt 0 ] || [ "$extra_a" -gt 0 ]; then
            sstatus=failed
            tier_a_failed=$((tier_a_failed + 1))
            if [ "$tier_a_failed_list" = "" ]; then
                tier_a_failed_list=$s
            else
                tier_a_failed_list=$tier_a_failed_list,$s
            fi
        else
            tier_a_ok=$((tier_a_ok + 1))
        fi
        if [ "$status" -ne 0 ] && [ "$seen" -eq 0 ]; then
            echo "lang-libs: tier-a suite $s exited $status without vector results:"
            sed 's/^/    /' "$f" | head -20
        fi
        echo "lang-vectors-tier-a: $s status=$sstatus declared=$want materialized=$mat asserts=$asserts executed=$passed mismatched=$vm aborted=$va skipped=0 extra=$extra seed=$tier_a_seed policy=$(tier_a_policy "$s") fuel=$vfuel"
        if [ "$extra_m" -gt 0 ] || [ "$extra_a" -gt 0 ]; then
            echo "lang-libs: $s: library self-test failures inside suite file: mismatched=$extra_m aborted=$extra_a"
        fi
        grep -E "^FAIL " "$f" | head -10 | sed 's/^/    /' || true
        tier_a_executed=$((tier_a_executed + passed))
        tier_a_mismatched=$((tier_a_mismatched + vm + extra_m))
        tier_a_aborted=$((tier_a_aborted + va + extra_a))
    done
    tier_a_status=complete
    if [ "$tier_a_failed" -ne 0 ] || [ "$tier_a_ok" -ne "${#tier_a_suites[@]}" ] || [ "$tier_a_executed" -ne "$tier_a_declared" ] || [ "$tier_a_skipped" -ne 0 ] || [ "$tier_a_aborted" -ne 0 ] || [ "$tier_a_mismatched" -ne 0 ]; then
        tier_a_status=failed
    fi
fi
if [ "$tier_a_status" = "complete" ]; then
    tier_a_record=complete
else
    tier_a_record=incomplete
fi
echo "lang-libs: tier-a declared=$tier_a_declared executed=$tier_a_executed skipped=$tier_a_skipped aborted=$tier_a_aborted mismatched=$tier_a_mismatched obligations=$tier_a_ok/${#tier_a_suites[@]} status=$tier_a_status seed=$tier_a_seed"

# Harness negative control: one tampered public vector must be reported as
# exactly that vector failing, with every other vector still passing.
negative_status=not-run
if [ "$negative" -eq 1 ]; then
    if [ -n "${LANG_LIBS_NEGATIVE:-}" ]; then
        target=$LANG_LIBS_NEGATIVE
    elif [ "$tier_a" -eq 1 ]; then
        target=tier_a_hash_determinism#0
    else
        target=sha3_256_short#0
    fi
    case "$target" in
        *#*) ;;
        *)
            echo "lang-libs: LANG_LIBS_NEGATIVE must look like SUITE#INDEX" >&2
            exit 2
            ;;
    esac
    nsuite=${target%%#*}
    nindex=${target##*#}
    ndeclared=$(expected_public_count "$nsuite")
    nmem="$public_mem"
    if [ "$ndeclared" -eq 0 ]; then
        ndeclared=$(expected_tier_a_count "$nsuite")
        nmem="$mem"
    fi
    if [ "$ndeclared" -eq 0 ]; then
        echo "lang-libs: negative control suite '$nsuite' is not a public hash suite or tier-a law suite" >&2
        exit 2
    fi
    ndir="$out/negative"
    rm -rf "$ndir"
    mkdir -p "$ndir"
    if python3 scripts/gen-lang-vectors.py --out "$ndir" --suite "$nsuite" --tamper "$target" >"$ndir/gen.log" 2>&1; then
        nstatus=0
        "$bin" lang run "$ndir/$nsuite.mb" --fuel "$fuel" --mem "$nmem" >"$ndir/run.out" 2>&1 || nstatus=$?
        nok=$(grep -c -E "^ok: $nsuite#[0-9]+ " "$ndir/run.out" || true)
        # The selected vector must fail an assertion. A trap, resource abort or
        # missing result line is not a detection, even when it names the vector.
        nmismatch=$(grep -E "^FAIL $nsuite#[0-9]+ " "$ndir/run.out" | grep -c 'assert failed' || true)
        nabort=$(grep -E "^FAIL $nsuite#[0-9]+ " "$ndir/run.out" | grep -vc 'assert failed' || true)
        nhit=$(grep -E "^FAIL $nsuite#$nindex " "$ndir/run.out" | grep -c 'assert failed' || true)
        if [ "$nstatus" -eq 0 ] || [ "$nmismatch" -ne 1 ] || [ "$nhit" -ne 1 ] || [ "$nabort" -ne 0 ] || [ "$nok" -ne $((ndeclared - 1)) ]; then
            negative_status=failed
            tool_failures=$((tool_failures + 1))
            echo "lang-libs: negative-control tamper=$target NOT detected status=$nstatus ok=$nok mismatched=$nmismatch aborted=$nabort named_mismatch=$nhit expected_ok=$((ndeclared - 1))"
            sed 's/^/    /' "$ndir/run.out" | head -10
        else
            negative_status=detected
            echo "lang-libs: negative-control tamper=$target detected ok=$nok mismatched=1 aborted=0 named_mismatch=1 status=ok"
        fi
    else
        negative_status=failed
        tool_failures=$((tool_failures + 1))
        echo "lang-libs: negative-control generation failed for $target"
        sed 's/^/    /' "$ndir/gen.log" | head -10
    fi
fi

t1=$(now)
wall=$(awk -v a="$t0" -v b="$t1" 'BEGIN { printf "%.1f", b - a }')
manifest_sha=$(hash_file conformance/vectors/MANIFEST.sha256)
library_sha=$(cat lib/lang/keccak.mb lib/lang/secp256k1.mb lib/lang/ed25519.mb | hash_stdin)
echo "lang-libs: suites=${#suites[@]} vectors=$total_vectors mismatches=$mismatches aborted=$aborted"
# Coverage label: this run exercises the four generated differential suites and
# the libraries' self-tests. With --public it also exercises every pinned public
# hash vector. With --tier-a it also executes the declared tier A law suites;
# tier_a is complete only when every one of those ran with 0 mismatches,
# 0 aborts and 0 skipped. Signature suites and tier B curve/signature public
# suites are still not run, so tier_b stays incomplete and this is not a full
# tier A+B gate (design/conformance-tiers.md).
echo "lang-libs: record coverage=partial tier_a=$tier_a_record tier_b=incomplete tier_a_status=$tier_a_status tier_a_declared=$tier_a_declared tier_a_executed=$tier_a_executed tier_a_skipped=$tier_a_skipped tier_a_aborted=$tier_a_aborted tier_a_mismatched=$tier_a_mismatched tier_a_obligations=$tier_a_ok/${#tier_a_suites[@]} tier_a_seed=$tier_a_seed suites=generated-vector-suites manifest_sha256=$manifest_sha library_hash=$library_sha vectors=$total_vectors mismatches=$mismatches aborted=$aborted public_hash_vectors=$public_status public_vectors=$public_executed public_skipped=$public_skipped public_mismatches=$public_mismatches public_aborted=$public_aborted"
if [ "$public" -eq 1 ]; then
    notrun_public="wycheproof-ecdsa,wycheproof-ecdh,bip340,rfc8032-ed25519,wycheproof-ed25519"
else
    notrun_public="nist-cavp-sha3-256,nist-cavp-shake256,xkcp-keccak-f,keccak-shortmsgkat-256,wycheproof-ecdsa,wycheproof-ecdh,bip340,rfc8032-ed25519,wycheproof-ed25519"
fi
echo "lang-libs: not-run tier_b-public-suites=$notrun_public"
echo "lang-libs: not-run tier_b-signature-suites=secp256k1_sign,ed25519_sign"
if [ "$tier_a_status" = "complete" ]; then
    echo "lang-libs: not-run tier_a-laws=none"
elif [ "$tier_a_status" = "skipped" ]; then
    echo "lang-libs: not-run tier_a-laws=hash-determinism,secp256k1-commutativity,secp256k1-associativity,secp256k1-scalar-composition,ed25519-commutativity,ed25519-associativity,ed25519-scalar-composition,ed25519-scalar-add,ed25519-torsion-cofactor reason=not-requested"
else
    echo "lang-libs: tier-a-failed obligations=$tier_a_failed_list"
fi
echo "lang-libs: negative-control=$negative_status wall-clock ${wall}s (fuel/mem per test: $fuel / $mem B; public suites: $fuel / $public_mem B)"

if [ "$mismatches" -ne 0 ] || [ "$aborted" -ne 0 ] || [ "$tool_failures" -ne 0 ] || [ "$public_mismatches" -ne 0 ] || [ "$public_aborted" -ne 0 ] || [ "$public_tool_failures" -ne 0 ] || [ "$tier_a_status" = "failed" ]; then
    exit 1
fi

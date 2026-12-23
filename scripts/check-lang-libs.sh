#!/usr/bin/env bash
# Run the secrecy check on every lib/lang bundle, the lib/lang self-tests and the generated
# conformance vectors; --public adds the pinned hash suites, --tier-a the law suites, --negative a
# tamper control. Exit 1 on any warning but L0428, any mismatch, abort or tool failure, and if the legacy command
# gives a check or a test another outcome.
# Usage: scripts/check-lang-libs.sh [--public] [--tier-a] [--negative] [milkybar-binary]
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
if [ "${LANG_LIBS_PUBLIC:-0}" != "0" ]; then public=1; fi
if [ "${LANG_LIBS_TIER_A:-0}" != "0" ]; then tier_a=1; fi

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

# Suite tables (counts must match scripts/gen-lang-vectors.py): name count policy [source]
gen_table="keccak_f 64 FIPS202-exact-lane-order
hashes 208 FIPS202-exact-sha3-256-keccak-256-shake256
secp256k1_arith 115 SEC1-canonical-strict-decode-ERR-is-declared-rejection
ed25519_arith 109 RFC8032-canonical-strict-decode-reencode-ERR-is-declared-rejection
ristretto255 800 RFC9496-canonical-decode-ERR-is-declared-rejection
rfc9496 77 RFC9496-appendix-A upstream/rfc9496/ristretto255.json
mb_protocol 1000 milkybar-v1-hash-generator-scalar-from-runtime-ERR-is-declared-rejection
mb_protocol_secp256k1 1200 milkybar-v2-secp256k1-hash-generator-scalar-sec1-compressed-from-runtime-ERR-is-declared-rejection"
public_table="sha3_256_short 137 FIPS202-SHA3-256 upstream/nist/SHA3_256ShortMsg.rsp
sha3_256_long 100 FIPS202-SHA3-256 upstream/nist/SHA3_256LongMsg.rsp
shake256_short 273 FIPS202-SHAKE256-out<=512B upstream/nist/SHAKE256ShortMsg.rsp
shake256_long 100 FIPS202-SHAKE256-out<=512B upstream/nist/SHAKE256LongMsg.rsp
shake256_varout 1246 FIPS202-SHAKE256-out<=512B upstream/nist/SHAKE256VariableOut.rsp
keccak_256_kat 256 original-Keccak-256-suffix-0x01 upstream/keccak/ShortMsgKAT_256.txt
keccak_f_public 2 FIPS202-exact-lane-order upstream/xkcp/KeccakF-1600-IntermediateValues.txt"
tier_a_seed=milkybar-tier-a-laws-v1
secp_law="SEC1-canonical-strict-decode;canonical-scalar"
ed_law="RFC8032-canonical-full-curve-decode;canonical-scalar"
tier_a_table="tier_a_hash_determinism 12 repeated-calls-exact-expected;len=0,1,135,136,137,271,272,273;perm-edge-states
tier_a_secp_commutativity 2 $secp_law
tier_a_secp_associativity 2 $secp_law
tier_a_secp_scalar_composition 1 $secp_law
tier_a_ed_commutativity 2 $ed_law
tier_a_ed_associativity 2 $ed_law
tier_a_ed_scalar_composition 1 $ed_law
tier_a_ed_scalar_add 2 $ed_law
tier_a_ed_torsion_cofactor 5 require-subgroup-rejection;gcd(q,h)=gcd(L,8)=1;h=8;q*decode=identity"

# field <table> <suite> <column>: prints the column, or 0 for an unknown suite.
field() { awk -v s="$2" -v c="$3" '$1 == s { print $c; f = 1 } END { if (!f) print 0 }' <<<"$1"; }
names() { awk '{ printf "%s ", $1 }' <<<"$1"; }
read -r -a suites <<<"$(names "$gen_table")"
read -r -a public_suites <<<"$(names "$public_table")"
read -r -a tier_a_suites <<<"$(names "$tier_a_table")"

if [ -n "${LANG_LIBS_TAMPER:-}" ]; then
    tamper_suite=${LANG_LIBS_TAMPER%%#*}
    if [ "$(field "$public_table" "$tamper_suite" 2)" -gt 0 ]; then public=1; fi
    if [ "$(field "$tier_a_table" "$tamper_suite" 2)" -gt 0 ]; then tier_a=1; fi
fi

now() { python3 -c 'import time; print("%.3f" % time.time())'; }

sha256() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$@" | awk '{print $1}'
    else
        shasum -a 256 "$@" | awk '{print $1}'
    fi
}

t0=$(now)
mkdir -p "$out"
rm -f "$out"/*.out "$out"/*.status

# run_lang <label> <file> [interpreter options...]
run_lang() {
    local label=$1 file=$2 status=0
    shift 2
    python3 -B scripts/lang_tests.py test "$bin" "$file" --legacy "$@" >"$out/$label.out" 2>&1 || status=$?
    echo "$status" >"$out/$label.status"
}

# One `test "<suite>#<n>"` block per declared vector, else a pass would mean nothing.
materialized_of() {
    if [ ! -f "$out/$1.mb" ]; then echo 0; return; fi
    grep -c -E "^test \"$1#[0-9]+\"" "$out/$1.mb" || true
}

# Assertions in the generated section only (the appended library has its own self-tests).
asserts_of() {
    if [ ! -f "$out/$1.mb" ]; then echo 0; return; fi
    awk -v s="$1" 'index($0, "vectors: " s " ") { p = 1 } p && /assert\(/ { n++ } END { print n + 0 }' "$out/$1.mb"
}

# classify <file>: "<mismatches> <aborted>" over all FAIL lines.
classify() {
    awk '/^FAIL / { if ($0 ~ / \(mismatch /) m++; else a++ } END { printf "%d %d\n", m, a }' "$1"
}

# fuel_of <suite> <label>: the sum of the figures after "<label> " over its passing vectors.
fuel_of() {
    awk -v s="$1" -v k="[(, ]$2 [0-9]+" '$1 == "ok:" && $2 ~ ("^" s "#[0-9]+$") && match($0, k) {
        n = split(substr($0, RSTART, RLENGTH), word, " "); t += word[n]
    } END { printf "%d", t }' "$out/$1.out"
}

# stats <suite> <declared>: sets f status mat asserts seen passed vm va vfuel lfuel missing extra extra_m extra_a.
stats() {
    s=$1
    want=$2
    f="$out/$s.out"
    status=$(cat "$out/$s.status")
    mat=$(materialized_of "$s")
    asserts=$(asserts_of "$s")
    seen=$(grep -c -E "^(ok: |FAIL )$s#[0-9]+ " "$f" || true)
    passed=$(grep -c -E "^ok: $s#[0-9]+ " "$f" || true)
    vm=$(grep -E "^FAIL $s#[0-9]+ " "$f" | grep -c ' (mismatch ' || true)
    va=$(grep -E "^FAIL $s#[0-9]+ " "$f" | grep -vc ' (mismatch ' || true)
    vfuel=$(fuel_of "$s" fuel)
    lfuel=$(fuel_of "$s" "legacy fuel")
    # Vectors with no result line (compile error, crash) count as aborted.
    missing=$((want > seen ? want - seen : 0))
    extra=$((seen > want ? seen - want : 0))
    local sm sa
    read -r sm sa < <(classify "$f")
    extra_m=$((sm - vm))
    extra_a=$((sa - va))
    va=$((va + missing))
}

# broken <kind>: report a suite that failed for another reason than its vectors.
broken() {
    [ "$status" -gt 1 ] || { [ "$status" -ne 0 ] && [ "$seen" -eq 0 ]; } || return 1
    echo "lang-libs: $1 $s exited $status:"
    grep -vE '^(ok: |FAIL )' "$f" | head -20 | sed 's/^/    /' || true
}

fail_lines() { grep -E "^FAIL " "$f" | head -10 | sed 's/^/    /' || true; }

selftest_note() {
    if [ "$extra_m" -gt 0 ] || [ "$extra_a" -gt 0 ]; then
        echo "lang-libs: $s: library self-test failures inside suite file: mismatched=$extra_m aborted=$extra_a"
    fi
}

# Self-tests use the interpreter's default budget: every library imports what it uses (WS17 M7)
# and runs standalone.
libs=(keccak secp256k1 ed25519 chacha20_poly1305 hmac_sha256 hkdf_sha256 mbs_ed25519 mbs_bip340 x25519 dhkem_x25519_hkdf_sha256)
pids=()
for lib in "${libs[@]}"; do
    # A signature adapter's vector signs and verifies on the interpreter (about 3 * 10^7 fuel), and
    # an X25519 ladder runs the isa-1 limb code there (about 1.3 * 10^8 bytes allocated each). The
    # isa-2 curve code of the other two needs more than the default fuel.
    budget=()
    case $lib in
        secp256k1 | ed25519 | mbs_*) budget=(--fuel 2000000000 --mem 268435456) ;;
        x25519 | dhkem_*) budget=(--fuel 2000000000 --mem 2147483648) ;;
    esac
    run_lang "selftest-$lib" "lib/lang/$lib.mb" ${budget[@]+"${budget[@]}"} &
    pids+=($!)
done

gen_args=(--out "$out")
if [ "$public" -eq 1 ]; then gen_args+=(--public); fi
if [ "$tier_a" -eq 1 ]; then gen_args+=(--tier-a); fi
if [ -n "${LANG_LIBS_TAMPER:-}" ]; then
    gen_args+=(--tamper "$LANG_LIBS_TAMPER")
    echo "lang-libs: TAMPER ${LANG_LIBS_TAMPER} (a failure is expected)"
fi
python3 scripts/gen-lang-vectors.py "${gen_args[@]}"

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

for lib in "${libs[@]}"; do
    f="$out/selftest-$lib.out"
    status=$(cat "$out/selftest-$lib.status")
    tests=$(grep -c -E '^(ok:|FAIL) ' "$f" || true)
    read -r m a < <(classify "$f")
    if [ "$status" -gt 1 ] || { [ "$status" -ne 0 ] && [ "$m" -eq 0 ] && [ "$a" -eq 0 ]; }; then
        tool_failures=$((tool_failures + 1))
        echo "lang-libs: selftest $lib exited $status:"
        grep -vE '^(ok: |FAIL )' "$f" | head -20 | sed 's/^/    /' || true
    fi
    mismatches=$((mismatches + m))
    aborted=$((aborted + a))
    echo "lang-libs: selftest $lib tests=$tests failed=$((m + a))"
done

for s in "${suites[@]}"; do
    stats "$s" "$(field "$gen_table" "$s" 2)"
    if [ "$mat" -ne "$want" ] || [ "$asserts" -lt "$mat" ]; then
        tool_failures=$((tool_failures + 1))
        echo "lang-libs: suite $s materialized=$mat asserts=$asserts expected_blocks=$want"
    fi
    if broken suite; then tool_failures=$((tool_failures + 1)); fi
    src=$(field "$gen_table" "$s" 4)
    vecsha=$(sha256 "conformance/vectors/${src:-generated/$s.vec}")
    echo "lang-vectors: $s vectors=$want passed=$passed failed=$vm aborted=$va checks=$want materialized=$mat asserts=$asserts sha256=$vecsha policy=$(field "$gen_table" "$s" 3) fuel=$vfuel legacy_fuel=$lfuel"
    selftest_note
    fail_lines
    mismatches=$((mismatches + vm + extra_m))
    aborted=$((aborted + va + extra_a))
    total_vectors=$((total_vectors + want))
done

# Skipped suites count their full declared obligation, not zero.
public_declared=0
public_executed=0
public_skipped=0
public_aborted=0
public_mismatches=0
public_tool_failures=0
for s in "${public_suites[@]}"; do
    public_declared=$((public_declared + $(field "$public_table" "$s" 2)))
done
if [ "$public" -eq 0 ]; then
    for s in "${public_suites[@]}"; do
        want=$(field "$public_table" "$s" 2)
        echo "lang-vectors-public: $s status=skipped reason=not-requested declared=$want executed=0 skipped=$want aborted=0 source=$(field "$public_table" "$s" 4)"
        public_skipped=$((public_skipped + want))
    done
    public_status=skipped
else
    for s in "${public_suites[@]}"; do
        stats "$s" "$(field "$public_table" "$s" 2)"
        pstatus=ok
        if [ "$status" -ne 0 ] || [ "$vm" -ne 0 ] || [ "$va" -ne 0 ] || [ "$mat" -ne "$want" ] || [ "$asserts" -lt "$want" ] || [ "$extra" -ne 0 ]; then
            pstatus=failed
            public_tool_failures=$((public_tool_failures + 1))
        fi
        broken "public suite" || true
        src=$(field "$public_table" "$s" 4)
        echo "lang-vectors-public: $s status=$pstatus declared=$want materialized=$mat asserts=$asserts executed=$passed mismatched=$vm aborted=$va skipped=0 extra=$extra source=$src source_sha256=$(sha256 "conformance/vectors/$src") policy=$(field "$public_table" "$s" 3) fuel=$vfuel legacy_fuel=$lfuel"
        public_executed=$((public_executed + passed))
        public_mismatches=$((public_mismatches + vm))
        public_aborted=$((public_aborted + va))
        fail_lines
    done
    public_status=complete
    if [ "$public_mismatches" -ne 0 ] || [ "$public_aborted" -ne 0 ] || [ "$public_tool_failures" -ne 0 ]; then
        public_status=failed
    fi
fi
echo "lang-libs: public-hashes declared=$public_declared executed=$public_executed skipped=$public_skipped aborted=$public_aborted mismatched=$public_mismatches status=$public_status"

# tier_a is complete only when every obligation ran all its tests with 0 mismatches, aborts and skips.
tier_a_declared=0
tier_a_executed=0
tier_a_skipped=0
tier_a_aborted=0
tier_a_mismatched=0
tier_a_ok=0
tier_a_failed=0
tier_a_failed_list=""
for s in "${tier_a_suites[@]}"; do
    tier_a_declared=$((tier_a_declared + $(field "$tier_a_table" "$s" 2)))
done
if [ "$tier_a" -eq 0 ]; then
    for s in "${tier_a_suites[@]}"; do
        want=$(field "$tier_a_table" "$s" 2)
        echo "lang-vectors-tier-a: $s status=skipped reason=not-requested declared=$want materialized=0 asserts=0 executed=0 mismatched=0 aborted=0 skipped=$want extra=0 seed=$tier_a_seed policy=$(field "$tier_a_table" "$s" 3)"
        tier_a_skipped=$((tier_a_skipped + want))
    done
    tier_a_status=skipped
else
    for s in "${tier_a_suites[@]}"; do
        stats "$s" "$(field "$tier_a_table" "$s" 2)"
        sstatus=ok
        if [ "$status" -ne 0 ] || [ "$vm" -ne 0 ] || [ "$va" -ne 0 ] || [ "$mat" -ne "$want" ] || [ "$asserts" -lt "$want" ] || [ "$extra" -ne 0 ] || [ "$extra_m" -gt 0 ] || [ "$extra_a" -gt 0 ]; then
            sstatus=failed
            tier_a_failed=$((tier_a_failed + 1))
            tier_a_failed_list=${tier_a_failed_list:+$tier_a_failed_list,}$s
        else
            tier_a_ok=$((tier_a_ok + 1))
        fi
        broken "tier-a suite" || true
        echo "lang-vectors-tier-a: $s status=$sstatus declared=$want materialized=$mat asserts=$asserts executed=$passed mismatched=$vm aborted=$va skipped=0 extra=$extra seed=$tier_a_seed policy=$(field "$tier_a_table" "$s" 3) fuel=$vfuel legacy_fuel=$lfuel"
        selftest_note
        fail_lines
        tier_a_executed=$((tier_a_executed + passed))
        tier_a_mismatched=$((tier_a_mismatched + vm + extra_m))
        tier_a_aborted=$((tier_a_aborted + va + extra_a))
    done
    tier_a_status=complete
    if [ "$tier_a_failed" -ne 0 ] || [ "$tier_a_ok" -ne "${#tier_a_suites[@]}" ] || [ "$tier_a_executed" -ne "$tier_a_declared" ] || [ "$tier_a_skipped" -ne 0 ] || [ "$tier_a_aborted" -ne 0 ] || [ "$tier_a_mismatched" -ne 0 ]; then
        tier_a_status=failed
    fi
fi
tier_a_record=incomplete
if [ "$tier_a_status" = "complete" ]; then tier_a_record=complete; fi
echo "lang-libs: tier-a declared=$tier_a_declared executed=$tier_a_executed skipped=$tier_a_skipped aborted=$tier_a_aborted mismatched=$tier_a_mismatched obligations=$tier_a_ok/${#tier_a_suites[@]} status=$tier_a_status seed=$tier_a_seed"

# Negative control: one tampered vector must fail exactly that vector's assertion, nothing else.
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
    ndeclared=$(field "$public_table" "$nsuite" 2)
    nmem="$public_mem"
    if [ "$ndeclared" -eq 0 ]; then
        ndeclared=$(field "$tier_a_table" "$nsuite" 2)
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
        python3 -B scripts/lang_tests.py test "$bin" "$ndir/$nsuite.mb" --legacy --fuel "$fuel" --mem "$nmem" >"$ndir/run.out" 2>&1 || nstatus=$?
        nok=$(grep -c -E "^ok: $nsuite#[0-9]+ " "$ndir/run.out" || true)
        # Only an assertion failure counts as detection, not a trap or abort.
        nmismatch=$(grep -E "^FAIL $nsuite#[0-9]+ " "$ndir/run.out" | grep -c ' (mismatch ' || true)
        nabort=$(grep -E "^FAIL $nsuite#[0-9]+ " "$ndir/run.out" | grep -vc ' (mismatch ' || true)
        nhit=$(grep -E "^FAIL $nsuite#$nindex " "$ndir/run.out" | grep -c ' (mismatch ' || true)
        if [ "$nstatus" -ne 1 ] || [ "$nmismatch" -ne 1 ] || [ "$nhit" -ne 1 ] || [ "$nabort" -ne 0 ] || [ "$nok" -ne $((ndeclared - 1)) ]; then
            negative_status=failed
            tool_failures=$((tool_failures + 1))
            echo "lang-libs: negative-control tamper=$target NOT detected status=$nstatus ok=$nok mismatched=$nmismatch aborted=$nabort named_mismatch=$nhit expected_ok=$((ndeclared - 1))"
            grep -v '^ok: ' "$ndir/run.out" | head -10 | sed 's/^/    /' || true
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

# Every library must pass `check --unified` without a warning but L0428, and `lang check --secrecy`.
# Those in unified/ are read only as `std/` imports, so they cannot be roots.
secrecy_libs=0
secrecy_failed=0
for lib in $(find lib/lang -name '*.mb' -not -path 'lib/lang/unified/*' | sort); do
    name=${lib#lib/lang/}
    name=${name%.mb}
    log="$out/secrecy-${name//\//_}.out"
    secrecy_libs=$((secrecy_libs + 1))
    if ! python3 -B scripts/lang_tests.py check "$bin" "$lib" --legacy >"$log" 2>&1; then
        secrecy_failed=$((secrecy_failed + 1))
        echo "lang-libs: secrecy $name failed:"
        sed 's/^/    /' "$log" | head -20
    fi
done
tool_failures=$((tool_failures + secrecy_failed))
echo "lang-libs: secrecy libs=$secrecy_libs failed=$secrecy_failed"

t1=$(now)
wall=$(awk -v a="$t0" -v b="$t1" 'BEGIN { printf "%.1f", b - a }')
manifest_sha=$(sha256 conformance/vectors/MANIFEST.sha256)
library_sha=$(cat lib/lang/keccak.mb lib/lang/prims.mb lib/lang/secp256k1.mb lib/lang/ed25519.mb lib/lang/ristretto255.mb lib/lang/mb_wire.mb lib/lang/mb_ristretto255.mb lib/lang/mb_secp256k1.mb | sha256)
echo "lang-libs: suites=${#suites[@]} vectors=$total_vectors mismatches=$mismatches aborted=$aborted"
# Signature and tier B curve suites never run here, so tier_b stays incomplete.
echo "lang-libs: record coverage=partial tier_a=$tier_a_record tier_b=incomplete tier_a_status=$tier_a_status tier_a_declared=$tier_a_declared tier_a_executed=$tier_a_executed tier_a_skipped=$tier_a_skipped tier_a_aborted=$tier_a_aborted tier_a_mismatched=$tier_a_mismatched tier_a_obligations=$tier_a_ok/${#tier_a_suites[@]} tier_a_seed=$tier_a_seed suites=generated-vector-suites manifest_sha256=$manifest_sha library_hash=$library_sha vectors=$total_vectors mismatches=$mismatches aborted=$aborted public_hash_vectors=$public_status public_vectors=$public_executed public_skipped=$public_skipped public_mismatches=$public_mismatches public_aborted=$public_aborted"
notrun_public="wycheproof-ecdsa,wycheproof-ecdh,bip340,rfc8032-ed25519,wycheproof-ed25519"
if [ "$public" -eq 0 ]; then
    notrun_public="nist-cavp-sha3-256,nist-cavp-shake256,xkcp-keccak-f,keccak-shortmsgkat-256,$notrun_public"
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

#!/usr/bin/env bash
# check/run every example protocol (including the examples/groups twins) and diff attack verdicts against
# examples/goals/expected.txt, examples/concurrent/expected.txt (which also records RosLinear notes) and
# examples/timed/expected.txt (timed corruption, attack README §5) and examples/primitives/expected.txt
# (symmetric theories, attack README M15.8, whose schemes run from lib/lang, WS20 part a; signatures and
# KEMs, M15.9: a sig/kem example checks; `run` runs Ed25519, BIP-340 and DHKEM, WS20 part a M5, and
# refuses ML-KEM, which stays symbolic, and ECDSA, which has no fixed-length signature). examples/bytes/expected.txt holds
# the byte-string examples and examples/state/expected.txt the persistent-state ones (WS20 part b).
# Every VIOLATED must be confirmed by its VM replay.
# Record intended verdict changes with UPDATE_GOLDEN=1.
set -euo pipefail

export LC_ALL=C

cd "$(dirname "${BASH_SOURCE[0]}")/.."

bin=${MILKYBAR_BIN:-target/release/milkybar}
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

examine() {
    local file=$1 refusal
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
        if grep -qE '^ *(kem [A-Za-z_]+ *= *ml_kem_[0-9]+|sig [A-Za-z_]+ *= *ecdsa_[a-z0-9]+) *;' "$file"; then
            if refusal=$("$bin" run "$file" 2>&1); then
                echo "FAIL run accepted $file, whose ML-KEM or ECDSA scheme has no VM implementation"
                failures=$((failures + 1))
            elif ! grep -qF 'error[M1001]' <<<"$refusal"; then
                echo "FAIL run refused $file without M1001, the code of a scheme with no VM implementation:"
                printf '%s\n' "$refusal"
                failures=$((failures + 1))
            fi
        elif ! "$bin" run "$file" >/dev/null 2>&1; then
            echo "FAIL run failed on $file"
            failures=$((failures + 1))
        fi
    fi
}

for file in examples/*.mb examples/goals/*.mb examples/groups/*.mb examples/concurrent/*.mb examples/timed/*.mb examples/primitives/*.mb examples/bytes/*.mb examples/state/*.mb; do
    examine "$file"
done

verdicts=$(mktemp)
trap 'rm -f "$verdicts"' EXIT

for dir in examples/goals examples/concurrent examples/timed examples/primitives examples/bytes examples/state; do
    golden=$dir/expected.txt
    : >"$verdicts"
    for file in "$dir"/*.mb; do
        set +e
        report=$("$bin" scan "$file" 2>&1)
        code=$?
        set -e
        if [ "$code" -eq 1 ] || [ "$code" -gt 3 ]; then
            echo "FAIL scan exited $code on $file"
            failures=$((failures + 1))
        fi
        # The README quickstart expects exit 2 for unsound_no_challenge.mb, and schnorr.mb keeps its pin.
        case $file in
        examples/goals/schnorr.mb | examples/goals/unsound_no_challenge.mb)
            if [ "$code" -ne 2 ]; then
                echo "FAIL scan exited $code on $file, expected exit 2"
                failures=$((failures + 1))
            fi
            ;;
        esac
        rows=$(printf '%s\n' "$report" | grep -E '^ +line [0-9]+: |^  note: RosLinear: ' | sed -E 's/^ +line [0-9]+: +//; s/^ +//' || true)
        # A concurrent shape is HOLDS only where the guard lifts for it (attack README §4.5-4.7).
        holds=$(printf '%s\n' "$report" | grep -cE '^ +line [0-9]+: .*  HOLDS$' || true)
        lifted=$(printf '%s\n' "$report" | grep -A1 -E '^ +line [0-9]+: .*  HOLDS$' | grep -c 'the concurrency guard lifts for this shape' || true)
        if [ "$dir" = examples/concurrent ] && [ "$holds" -ne "$lifted" ]; then
            echo "FAIL $file: a concurrent example reported HOLDS without the guard lifting"
            failures=$((failures + 1))
        fi
        attacks=$(printf '%s\n' "$report" | grep -cE '^ +line [0-9]+: .*  VIOLATED$' || true)
        confirmed=$(printf '%s\n' "$report" | grep -c '^      vm: confirmed on ' || true)
        if [ "$attacks" -ne "$confirmed" ]; then
            echo "FAIL $file: $confirmed of $attacks VIOLATED goal(s) confirmed on the VM"
            failures=$((failures + 1))
        fi
        if [ -z "$rows" ]; then
            echo "FAIL scan reported no goals for $file"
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
        echo "FAIL attack verdicts changed in $dir (see the diff above)"
        echo "     if the new verdicts are intended: UPDATE_GOLDEN=1 scripts/check-examples.sh"
        failures=$((failures + 1))
    fi
done

if [ "$failures" -ne 0 ]; then
    echo "$failures example check(s) failed"
    exit 1
fi

echo "examples ok"

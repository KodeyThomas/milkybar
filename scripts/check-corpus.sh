#!/usr/bin/env bash
# Advisory differential corpus check (NOT wired into CI).
#
# Runs `milkybar check`, optionally `milkybar run`, and `milkybar attack` on every
# protocol in examples/corpus and compares the results with the hand-derived
# expectations in examples/corpus/expected-ground-truth.txt. Prints every mismatch
# (engine verdict differing from ground truth, unexpected/missing goals, missing or
# mismatching run status, or a check-expectation miss) and exits 1 if any mismatch is
# found, 0 if the engine agrees with all ground truth.
#
# Expectation kinds in expected-ground-truth.txt:
#   <file> | check  | accept|reject
#   <file> | attack | <goal description as printed> | HOLDS|ATTACK|UNKNOWN|UNSUPPORTED|VACUOUS
#   <file> | run    | pass|fail                      (optional)
# UNSUPPORTED/VACUOUS are expected diagnostics for inexpressible/vacuous goals, not
# security verdicts. Attack mismatches where ground truth is ATTACK and the engine says
# HOLDS are labelled P0-FALSE-HOLDS in the report; the reverse direction is FALSE-ATTACK.
#
# This script is deliberately advisory: mismatches are findings to classify in
# examples/corpus/RESULTS.md, not necessarily regressions.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

bin=${MILKYBAR_BIN:-target/release/milkybar}
expected=examples/corpus/expected-ground-truth.txt
corpus_dir=examples/corpus

if [ ! -x "$bin" ]; then
    echo "error: $bin is missing; run 'cargo build --release' first" >&2
    exit 2
fi
if [ ! -f "$expected" ]; then
    echo "error: $expected is missing" >&2
    exit 2
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# Normalize expectations: "<file>|<kind>|<goal>|<verdict>" with kind check|attack|run.
# For check and run lines the goal field is empty.
awk -F'|' '
    /^[[:space:]]*#/ { next }
    /^[[:space:]]*$/ { next }
    {
        n = split($0, f, "|")
        if (n < 3) { print "bad expectation line: " $0 > "/dev/stderr"; exit 2 }
        for (i = 1; i <= n; i++) {
            gsub(/^[[:space:]]+|[[:space:]]+$/, "", f[i])
        }
        if (f[2] == "check") {
            printf "%s|check||%s\n", f[1], f[3]
        } else if (f[2] == "run") {
            printf "%s|run||%s\n", f[1], f[3]
        } else if (f[2] == "attack") {
            if (n < 4) { print "bad expectation line: " $0 > "/dev/stderr"; exit 2 }
            printf "%s|attack|%s|%s\n", f[1], f[3], f[4]
        } else {
            print "bad expectation kind: " $0 > "/dev/stderr"
            exit 2
        }
    }
' "$expected" >"$tmp/expected"

# Unique files referenced by the expectations.
cut -d'|' -f1 "$tmp/expected" | LC_ALL=C sort -u >"$tmp/files"

: >"$tmp/actual"
: >"$tmp/report"
while IFS= read -r file; do
    path="$corpus_dir/$file"
    if [ ! -f "$path" ]; then
        echo "MISMATCH $file: file is listed in expected-ground-truth.txt but missing" >>"$tmp/report"
        continue
    fi

    set +e
    "$bin" check "$path" >"$tmp/check.out" 2>&1
    check_rc=$?
    set -e
    if [ "$check_rc" -eq 0 ]; then
        actual_check=accept
    elif [ "$check_rc" -eq 1 ]; then
        actual_check=reject
    else
        actual_check="check-error(exit=$check_rc)"
    fi
    printf '%s|check||%s\n' "$file" "$actual_check" >>"$tmp/actual"

    if awk -F'|' -v f="$file" '$1 == f && $2 == "run" { found = 1 } END { exit !found }' "$tmp/expected"; then
        set +e
        "$bin" run "$path" >"$tmp/run.out" 2>&1
        run_rc=$?
        set -e
        if [ "$run_rc" -eq 0 ]; then
            actual_run=pass
        else
            actual_run=fail
        fi
        printf '%s|run||%s\n' "$file" "$actual_run" >>"$tmp/actual"
    fi

    set +e
    "$bin" attack "$path" >"$tmp/attack.out" 2>&1
    attack_rc=$?
    set -e
    if [ "$attack_rc" -ne 0 ] && [ "$attack_rc" -ne 1 ]; then
        echo "MISMATCH $file: attack exited $attack_rc" >>"$tmp/report"
        continue
    fi
    # Goal lines look like:  "  line 12: secrecy Alice.x  HOLDS"
    sed -n -E 's/^ +line [0-9]+: (.*)  (HOLDS|ATTACK|UNKNOWN|UNSUPPORTED|VACUOUS)$/\1|\2/p' \
        "$tmp/attack.out" | while IFS='|' read -r goal verdict; do
        goal=${goal%"${goal##*[![:space:]]}"}
        printf '%s|attack|%s|%s\n' "$file" "$goal" "$verdict"
    done >>"$tmp/actual"
done <"$tmp/files"

while IFS='|' read -r file kind goal want; do
    if [ "$kind" = "check" ]; then
        got=$(awk -F'|' -v f="$file" '$1 == f && $2 == "check" { print $4; exit }' "$tmp/actual")
        if [ "$got" != "$want" ]; then
            echo "MISMATCH $file check: ground truth $want, engine $got" >>"$tmp/report"
        fi
    elif [ "$kind" = "run" ]; then
        got=$(awk -F'|' -v f="$file" '$1 == f && $2 == "run" { print $4; exit }' "$tmp/actual")
        if [ "$got" != "$want" ]; then
            echo "MISMATCH $file run: ground truth $want, engine $got" >>"$tmp/report"
        fi
    else
        got=$(awk -F'|' -v f="$file" -v g="$goal" '$1 == f && $2 == "attack" && $3 == g { print $4; exit }' "$tmp/actual")
        if [ -z "$got" ]; then
            echo "MISMATCH $file attack \"$goal\": ground truth $want, engine reported no such goal" >>"$tmp/report"
        elif [ "$got" != "$want" ]; then
            if [ "$want" = "ATTACK" ] && [ "$got" = "HOLDS" ]; then
                echo "P0-FALSE-HOLDS $file attack \"$goal\": ground truth ATTACK, engine HOLDS" >>"$tmp/report"
            elif [ "$want" = "HOLDS" ] && [ "$got" = "ATTACK" ]; then
                echo "FALSE-ATTACK $file attack \"$goal\": ground truth HOLDS, engine ATTACK" >>"$tmp/report"
            else
                echo "MISMATCH $file attack \"$goal\": ground truth $want, engine $got" >>"$tmp/report"
            fi
        fi
    fi
done <"$tmp/expected"

# Report engine goals absent from the ground-truth file (keeps the corpus in sync).
awk -F'|' 'NR == FNR { key = $1 "|" $2 "|" $3; seen[key] = 1; next }
    { key = $1 "|" $2 "|" $3; if (!seen[key]) print $0 }' \
    "$tmp/expected" "$tmp/actual" | while IFS='|' read -r file kind goal verdict; do
    if [ "$kind" = "attack" ]; then
        echo "MISMATCH $file attack \"$goal\": engine reported $verdict, but this goal is not in expected-ground-truth.txt"
    elif [ "$kind" = "run" ]; then
        echo "MISMATCH $file run: engine result $verdict, but run is not in expected-ground-truth.txt"
    else
        echo "MISMATCH $file check: engine result $verdict, but file is not in expected-ground-truth.txt"
    fi
done >>"$tmp/report"

cat "$tmp/report"
count=$(grep -cE '^(MISMATCH|P0-FALSE-HOLDS|FALSE-ATTACK) ' "$tmp/report" || true)
if [ "$count" -eq 0 ]; then
    echo "corpus matches ground truth ($(wc -l <"$tmp/files" | tr -d ' ') files, $(wc -l <"$tmp/expected" | tr -d ' ') expectations)"
    exit 0
fi
p0=$(grep -c '^P0-FALSE-HOLDS ' "$tmp/report" || true)
fa=$(grep -c '^FALSE-ATTACK ' "$tmp/report" || true)
echo "$count mismatch(es) against examples/corpus/expected-ground-truth.txt (P0 false-HOLDS: $p0, false-ATTACK: $fa)"
exit 1

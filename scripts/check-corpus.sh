#!/usr/bin/env bash
# Compare check/run/scan on examples/corpus with expected-ground-truth.txt, once through the legacy
# frontend and once with --unified. FRONTENDS-DIFFER marks a result that the two do not share, and
# always fails.
# Prints every mismatch and exits 1 if any; VIOLATED->HOLDS is labelled P0-FALSE-HOLDS.
# With --soundness-only (CI), exits 1 only on a false HOLDS, a false VIOLATED or a VIOLATED the VM
# does not reproduce (exit 4), and prints every other mismatch (UNKNOWN where truth is known,
# check/run drift, a VIOLATED whose VM replay is UNKNOWN or skipped) as ADVISORY.
set -euo pipefail

soundness_only=0
case "$#:${1:-}" in
    0:) ;;
    1:--soundness-only) soundness_only=1 ;;
    *) echo "usage: $0 [--soundness-only]" >&2; exit 2 ;;
esac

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

awk -F'|' '
    /^[[:space:]]*#/ { next }
    /^[[:space:]]*$/ { next }
    {
        n = split($0, f, "|")
        if (n < 3) { print "bad expectation line: " $0 > "/dev/stderr"; exit 2 }
        for (i = 1; i <= n; i++) {
            gsub(/^[[:space:]]+|[[:space:]]+$/, "", f[i])
        }
        if (f[2] == "check" || f[2] == "run") {
            printf "%s|%s||%s\n", f[1], f[2], f[3]
        } else if (f[2] == "attack") {
            if (n < 4) { print "bad expectation line: " $0 > "/dev/stderr"; exit 2 }
            printf "%s|attack|%s|%s\n", f[1], f[3], f[4]
        } else {
            print "bad expectation kind: " $0 > "/dev/stderr"
            exit 2
        }
    }
' "$expected" >"$tmp/expected"

cut -d'|' -f1 "$tmp/expected" | LC_ALL=C sort -u >"$tmp/files"

: >"$tmp/report"

# compare_frontend NAME [--unified]
compare_frontend() {
    local frontend=$1 option=${2:-}
    local actual=$tmp/actual.$frontend
    : >"$actual"
    while IFS= read -r file; do
        path="$corpus_dir/$file"
        if [ ! -f "$path" ]; then
            echo "MISMATCH $file ($frontend): file is listed in expected-ground-truth.txt but missing" >>"$tmp/report"
            continue
        fi

        set +e
        "$bin" check "$path" ${option:+"$option"} >"$tmp/check.out" 2>&1
        check_rc=$?
        set -e
        if [ "$check_rc" -eq 0 ]; then
            actual_check=accept
        elif [ "$check_rc" -eq 1 ]; then
            actual_check=reject
        else
            actual_check="check-error(exit=$check_rc)"
        fi
        printf '%s|check||%s\n' "$file" "$actual_check" >>"$actual"

        if awk -F'|' -v f="$file" '$1 == f && $2 == "run" { found = 1 } END { exit !found }' "$tmp/expected"; then
            set +e
            "$bin" run "$path" ${option:+"$option"} >"$tmp/run.out" 2>&1
            run_rc=$?
            set -e
            if [ "$run_rc" -eq 0 ]; then
                actual_run=pass
            else
                actual_run=fail
            fi
            printf '%s|run||%s\n' "$file" "$actual_run" >>"$actual"
        fi

        set +e
        "$bin" scan "$path" ${option:+"$option"} >"$tmp/attack.out" 2>&1
        attack_rc=$?
        set -e
        if [ "$attack_rc" -eq 4 ]; then
            echo "VM-NOT-REPRODUCED $file ($frontend): a VIOLATED does not reproduce on the VM" >>"$tmp/report"
            continue
        fi
        if [ "$attack_rc" -eq 1 ] || [ "$attack_rc" -gt 3 ]; then
            echo "MISMATCH $file ($frontend): scan exited $attack_rc" >>"$tmp/report"
            continue
        fi
        attacks=$(grep -cE '^ +line [0-9]+: .*  VIOLATED$' "$tmp/attack.out" || true)
        confirmed=$(grep -c '^      vm: confirmed on ' "$tmp/attack.out" || true)
        if [ "$attacks" -ne "$confirmed" ]; then
            echo "MISMATCH $file ($frontend): $confirmed of $attacks VIOLATED goal(s) confirmed on the VM" >>"$tmp/report"
        fi
        sed -n -E 's/^ +line [0-9]+: (.*)  (HOLDS|VIOLATED|UNKNOWN|UNSUPPORTED|VACUOUS)$/\1|\2/p' \
            "$tmp/attack.out" | while IFS='|' read -r goal verdict; do
            goal=${goal%"${goal##*[![:space:]]}"}
            printf '%s|attack|%s|%s\n' "$file" "$goal" "$verdict"
        done >>"$actual"
    done <"$tmp/files"

    while IFS='|' read -r file kind goal want; do
        if [ "$kind" != "attack" ]; then
            got=$(awk -F'|' -v f="$file" -v k="$kind" '$1 == f && $2 == k { print $4; exit }' "$actual")
            if [ "$got" != "$want" ]; then
                echo "MISMATCH $file ($frontend) $kind: ground truth $want, engine $got" >>"$tmp/report"
            fi
        else
            got=$(awk -F'|' -v f="$file" -v g="$goal" '$1 == f && $2 == "attack" && $3 == g { print $4; exit }' "$actual")
            if [ -z "$got" ]; then
                echo "MISMATCH $file ($frontend) attack \"$goal\": ground truth $want, engine reported no such goal" >>"$tmp/report"
            elif [ "$got" != "$want" ]; then
                if [ "$want" = "VIOLATED" ] && [ "$got" = "HOLDS" ]; then
                    echo "P0-FALSE-HOLDS $file ($frontend) attack \"$goal\": ground truth VIOLATED, engine HOLDS" >>"$tmp/report"
                elif [ "$want" = "HOLDS" ] && [ "$got" = "VIOLATED" ]; then
                    echo "FALSE-VIOLATED $file ($frontend) attack \"$goal\": ground truth HOLDS, engine VIOLATED" >>"$tmp/report"
                else
                    echo "MISMATCH $file ($frontend) attack \"$goal\": ground truth $want, engine $got" >>"$tmp/report"
                fi
            fi
        fi
    done <"$tmp/expected"

    awk -F'|' 'NR == FNR { key = $1 "|" $2 "|" $3; seen[key] = 1; next }
        { key = $1 "|" $2 "|" $3; if (!seen[key]) print $0 }' \
        "$tmp/expected" "$actual" | while IFS='|' read -r file kind goal verdict; do
        if [ "$kind" = "attack" ]; then
            echo "MISMATCH $file ($frontend) attack \"$goal\": engine reported $verdict, but this goal is not in expected-ground-truth.txt"
        elif [ "$kind" = "run" ]; then
            echo "MISMATCH $file ($frontend) run: engine result $verdict, but run is not in expected-ground-truth.txt"
        else
            echo "MISMATCH $file ($frontend) check: engine result $verdict, but file is not in expected-ground-truth.txt"
        fi
    done >>"$tmp/report"
}

compare_frontend legacy
compare_frontend unified --unified
if ! diff "$tmp/actual.legacy" "$tmp/actual.unified" >"$tmp/frontends"; then
    sed -n -e 's/^< /FRONTENDS-DIFFER only legacy: /p' -e 's/^> /FRONTENDS-DIFFER only unified: /p' "$tmp/frontends" >>"$tmp/report"
fi
differ=$(grep -c '^FRONTENDS-DIFFER ' "$tmp/report" || true)

if [ "$soundness_only" -eq 1 ]; then
    sed 's/^MISMATCH /ADVISORY /' "$tmp/report"
    p0=$(grep -c '^P0-FALSE-HOLDS ' "$tmp/report" || true)
    fa=$(grep -c '^FALSE-VIOLATED ' "$tmp/report" || true)
    vm=$(grep -c '^VM-NOT-REPRODUCED ' "$tmp/report" || true)
    advisory=$(grep -c '^MISMATCH ' "$tmp/report" || true)
    echo "corpus soundness, legacy and unified: P0 false-HOLDS: $p0, false-VIOLATED: $fa, VM not reproduced: $vm, frontends differ: $differ ($advisory advisory mismatch(es))"
    [ $((p0 + fa + vm + differ)) -eq 0 ]
    exit
fi

cat "$tmp/report"
count=$(grep -cE '^(MISMATCH|P0-FALSE-HOLDS|FALSE-VIOLATED|VM-NOT-REPRODUCED|FRONTENDS-DIFFER) ' "$tmp/report" || true)
if [ "$count" -eq 0 ]; then
    echo "corpus matches ground truth, legacy and unified ($(wc -l <"$tmp/files" | tr -d ' ') files, $(wc -l <"$tmp/expected" | tr -d ' ') expectations each)"
    exit 0
fi
p0=$(grep -c '^P0-FALSE-HOLDS ' "$tmp/report" || true)
fa=$(grep -c '^FALSE-VIOLATED ' "$tmp/report" || true)
echo "$count mismatch(es) against examples/corpus/expected-ground-truth.txt (P0 false-HOLDS: $p0, false-VIOLATED: $fa, frontends differ: $differ)"
exit 1

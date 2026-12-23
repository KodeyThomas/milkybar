#!/usr/bin/env bash
# Compare `milkybar scan` on examples/heldout with expected-ground-truth.txt, once through the
# legacy frontend and once with --unified.
# False HOLDS/VIOLATED, missing or unlisted goals, crashes, a VIOLATED its VM replay does not
# confirm and a verdict that the two frontends do not share fail; UNKNOWN is reported as open.
set -euo pipefail
export LC_ALL=C

cd "$(dirname "${BASH_SOURCE[0]}")/.."

bin=${MILKYBAR_BIN:-target/release/milkybar}
dir=examples/heldout
expected=$dir/expected-ground-truth.txt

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
        for (i = 1; i <= n; i++) {
            gsub(/^[[:space:]]+|[[:space:]]+$/, "", f[i])
        }
        if (n != 4 || f[2] != "attack" || (f[4] != "HOLDS" && f[4] != "VIOLATED")) {
            print "bad expectation line: " $0 > "/dev/stderr"
            exit 2
        }
        printf "%s|%s|%s\n", f[1], f[3], f[4]
    }
' "$expected" | sort >"$tmp/expected"

failures=0
: >"$tmp/report"

find "$dir" -maxdepth 1 -name '*.mb' -exec basename {} \; | sort >"$tmp/files"
cut -d'|' -f1 "$tmp/expected" | sort -u >"$tmp/listed"
while IFS= read -r file; do
    echo "FAIL $file: protocol has no entry in expected-ground-truth.txt" >>"$tmp/report"
    failures=$((failures + 1))
done < <(comm -23 "$tmp/files" "$tmp/listed")
while IFS= read -r file; do
    echo "FAIL $file: listed in expected-ground-truth.txt but missing" >>"$tmp/report"
    failures=$((failures + 1))
done < <(comm -13 "$tmp/files" "$tmp/listed")

total=$(wc -l <"$tmp/expected" | tr -d ' ')

# compare_frontend NAME [--unified]
compare_frontend() {
    local frontend=$1 option=${2:-} before=$failures
    local actual=$tmp/actual.$frontend
    : >"$actual"
    while IFS= read -r file; do
        set +e
        "$bin" scan "$dir/$file" ${option:+"$option"} >"$tmp/attack.out" 2>&1
        rc=$?
        set -e
        if [ "$rc" -eq 1 ] || [ "$rc" -gt 3 ]; then
            echo "FAIL $file ($frontend): scan exited $rc" >>"$tmp/report"
            failures=$((failures + 1))
            continue
        fi
        attacks=$(grep -cE '^ +line [0-9]+: .*  VIOLATED$' "$tmp/attack.out" || true)
        confirmed=$(grep -c '^      vm: confirmed on ' "$tmp/attack.out" || true)
        if [ "$attacks" -ne "$confirmed" ]; then
            echo "FAIL $file ($frontend): $confirmed of $attacks VIOLATED goal(s) confirmed on the VM" >>"$tmp/report"
            failures=$((failures + 1))
        fi
        sed -n -E 's/^ +line [0-9]+: (.*)  (HOLDS|VIOLATED|UNKNOWN|UNSUPPORTED|VACUOUS)$/\1|\2/p' \
            "$tmp/attack.out" | while IFS='|' read -r goal verdict; do
            goal=${goal%"${goal##*[![:space:]]}"}
            printf '%s|%s|%s\n' "$file" "$goal" "$verdict"
        done >>"$actual"
    done <"$tmp/files"
    sort -o "$actual" "$actual"

    local open=0 agree=0
    while IFS='|' read -r file goal want; do
        got=$(awk -F'|' -v f="$file" -v g="$goal" '$1 == f && $2 == g { print $3; exit }' "$actual")
        if [ -z "$got" ]; then
            echo "FAIL $file ($frontend) \"$goal\": ground truth $want, engine reported no such goal" >>"$tmp/report"
            failures=$((failures + 1))
        elif [ "$got" = "$want" ]; then
            agree=$((agree + 1))
        elif [ "$want" = "VIOLATED" ] && [ "$got" = "HOLDS" ]; then
            echo "FALSE-HOLDS $file ($frontend) \"$goal\": ground truth VIOLATED, engine HOLDS" >>"$tmp/report"
            failures=$((failures + 1))
        elif [ "$want" = "HOLDS" ] && [ "$got" = "VIOLATED" ]; then
            echo "FALSE-VIOLATED $file ($frontend) \"$goal\": ground truth HOLDS, engine VIOLATED" >>"$tmp/report"
            failures=$((failures + 1))
        elif [ "$got" = "UNKNOWN" ]; then
            echo "OPEN $file ($frontend) \"$goal\": ground truth $want, engine UNKNOWN" >>"$tmp/report"
            open=$((open + 1))
        else
            echo "FAIL $file ($frontend) \"$goal\": ground truth $want, engine $got" >>"$tmp/report"
            failures=$((failures + 1))
        fi
    done <"$tmp/expected"

    while IFS='|' read -r file goal verdict; do
        echo "FAIL $file ($frontend) \"$goal\": engine reported $verdict, but the goal is not in expected-ground-truth.txt" >>"$tmp/report"
        failures=$((failures + 1))
    done < <(awk -F'|' 'NR == FNR { seen[$1 "|" $2] = 1; next } !seen[$1 "|" $2]' "$tmp/expected" "$actual")
    echo "heldout ($frontend): $total goal(s), $agree agree, $open open (UNKNOWN), $((failures - before)) failure(s)" >>"$tmp/summary"
}

compare_frontend legacy
compare_frontend unified --unified
if ! diff "$tmp/actual.legacy" "$tmp/actual.unified" >"$tmp/frontends"; then
    sed -n -e 's/^< /FAIL only legacy: /p' -e 's/^> /FAIL only unified: /p' "$tmp/frontends" >>"$tmp/report"
    failures=$((failures + 1))
fi

cat "$tmp/report" "$tmp/summary"
echo "heldout: $failures failure(s)"
if [ "$failures" -ne 0 ]; then
    exit 1
fi

#!/usr/bin/env bash
# Held-out regression check for `milkybar attack`.
#
# Runs `milkybar attack` on every protocol in examples/heldout and compares each
# goal with the hand-derived truth in examples/heldout/expected-ground-truth.txt
# (format: `<file> | attack | <goal as printed> | HOLDS|ATTACK`).
#
# Policy:
#   * FALSE-HOLDS  (truth ATTACK, engine HOLDS)  fails the check;
#   * FALSE-ATTACK (truth HOLDS, engine ATTACK)  fails the check;
#   * OPEN         (engine UNKNOWN where the truth is definite) is reported and
#     counted, but does not fail;
#   * a missing goal, an unlisted goal, an unlisted or missing file, or an attack
#     run that crashes fails the check.
# See examples/heldout/README.md: a failure here is fixed by a general engine
# change, never by a gate for one file or by editing the set.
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

# Normalised expectations: "<file>|<goal>|<verdict>", sorted.
awk -F'|' '
    /^[[:space:]]*#/ { next }
    /^[[:space:]]*$/ { next }
    {
        n = split($0, f, "|")
        for (i = 1; i <= n; i++) {
            gsub(/^[[:space:]]+|[[:space:]]+$/, "", f[i])
        }
        if (n != 4 || f[2] != "attack" || (f[4] != "HOLDS" && f[4] != "ATTACK")) {
            print "bad expectation line: " $0 > "/dev/stderr"
            exit 2
        }
        printf "%s|%s|%s\n", f[1], f[3], f[4]
    }
' "$expected" | sort >"$tmp/expected"

failures=0
: >"$tmp/actual"
: >"$tmp/report"

# Every protocol in the directory must be listed, and every listed file must exist.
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

while IFS= read -r file; do
    set +e
    "$bin" attack "$dir/$file" >"$tmp/attack.out" 2>&1
    rc=$?
    set -e
    if [ "$rc" -ne 0 ] && [ "$rc" -ne 1 ]; then
        echo "FAIL $file: attack exited $rc" >>"$tmp/report"
        failures=$((failures + 1))
        continue
    fi
    # Goal lines look like:  "  line 12: secrecy Alice.x  HOLDS"
    sed -n -E 's/^ +line [0-9]+: (.*)  (HOLDS|ATTACK|UNKNOWN|UNSUPPORTED|VACUOUS)$/\1|\2/p' \
        "$tmp/attack.out" | while IFS='|' read -r goal verdict; do
        goal=${goal%"${goal##*[![:space:]]}"}
        printf '%s|%s|%s\n' "$file" "$goal" "$verdict"
    done >>"$tmp/actual"
done <"$tmp/files"
sort -o "$tmp/actual" "$tmp/actual"

open=0
agree=0
while IFS='|' read -r file goal want; do
    got=$(awk -F'|' -v f="$file" -v g="$goal" '$1 == f && $2 == g { print $3; exit }' "$tmp/actual")
    if [ -z "$got" ]; then
        echo "FAIL $file \"$goal\": ground truth $want, engine reported no such goal" >>"$tmp/report"
        failures=$((failures + 1))
    elif [ "$got" = "$want" ]; then
        agree=$((agree + 1))
    elif [ "$want" = "ATTACK" ] && [ "$got" = "HOLDS" ]; then
        echo "FALSE-HOLDS $file \"$goal\": ground truth ATTACK, engine HOLDS" >>"$tmp/report"
        failures=$((failures + 1))
    elif [ "$want" = "HOLDS" ] && [ "$got" = "ATTACK" ]; then
        echo "FALSE-ATTACK $file \"$goal\": ground truth HOLDS, engine ATTACK" >>"$tmp/report"
        failures=$((failures + 1))
    elif [ "$got" = "UNKNOWN" ]; then
        echo "OPEN $file \"$goal\": ground truth $want, engine UNKNOWN" >>"$tmp/report"
        open=$((open + 1))
    else
        echo "FAIL $file \"$goal\": ground truth $want, engine $got" >>"$tmp/report"
        failures=$((failures + 1))
    fi
done <"$tmp/expected"

# Engine goals absent from the ground truth keep the set in sync.
while IFS='|' read -r file goal verdict; do
    echo "FAIL $file \"$goal\": engine reported $verdict, but the goal is not in expected-ground-truth.txt" >>"$tmp/report"
    failures=$((failures + 1))
done < <(awk -F'|' 'NR == FNR { seen[$1 "|" $2] = 1; next } !seen[$1 "|" $2]' "$tmp/expected" "$tmp/actual")

cat "$tmp/report"
total=$(wc -l <"$tmp/expected" | tr -d ' ')
echo "heldout: $total goal(s), $agree agree, $open open (UNKNOWN), $failures failure(s)"
if [ "$failures" -ne 0 ]; then
    exit 1
fi

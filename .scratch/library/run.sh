#!/usr/bin/env bash
# Run from the repository root: mb=target/release/milkybar dir=<copy of this directory> bash run.sh
set -u
mb=${mb:-target/release/milkybar}
dir=${dir:-$(dirname "$0")}
sha=a5fab258dd8d9a935d06675ad0f1a2045f96da79
page=docs/single-language/14b-library-reference.md
work=$(mktemp -d)
fail=0

# expect CODE COMMAND... -- SUBSTRING...
expect() {
    local want=$1 cmd=() out code s
    shift
    while [ $# -gt 0 ] && [ "$1" != -- ]; do cmd+=("$1"); shift; done
    shift
    echo "\$ ${cmd[*]}"
    out=$("${cmd[@]}" 2>&1)
    code=$?
    echo "$out" | grep -v L0428 | head -60
    echo "exit $code"
    [ "$code" -eq "$want" ] || { echo "MISMATCH: exit $code, want $want"; fail=1; }
    for s in "$@"; do
        grep -qF -- "$s" <<<"$out" || { echo "MISMATCH: missing: $s"; fail=1; }
    done
}

git show "$sha:$page" >"$work/page.md" || exit 1
awk -v d="$work" '/^```milkybar$/ { n++; f = d "/block" n ".mb"; on = 1; next } /^```$/ { on = 0 } on { print > f }' "$work/page.md"
blocks=$(ls "$work"/block*.mb | wc -l | tr -d ' ')
[ "$blocks" = 3 ] || { echo "MISMATCH: $blocks milkybar blocks, want 3"; fail=1; }

expect 0 "$mb" test "$work/block1.mb" -- "ok: three of four votes approve" "summary: 1 test(s) passed, 0 failed"
expect 0 "$mb" test "$work/block2.mb" -- "ok: the clock wraps" "summary: 1 test(s) passed, 0 failed"
expect 0 "$mb" test "$work/block3.mb" -- "ok: a marker byte separates failure from an empty message" "summary: 1 test(s) passed, 0 failed"
expect 0 "$mb" test examples/unified/quorum.mb -- "summary: 1 test(s) passed, 0 failed"
expect 0 "$mb" test "$dir/empty.mb" -- "summary: 1 test(s) passed, 0 failed"
expect 0 "$mb" test "$dir/zero.mb" -- "summary: 2 test(s) passed, 0 failed"
expect 1 "$mb" test "$dir/moduli.mb" -- "type mismatch" "Residue<12>" "Residue<24>"
expect 1 "$mb" check "$dir/labels.mb" -- L0409 labels.mb:7: labels.mb:8: labels.mb:9: labels.mb:12: labels.mb:13: labels.mb:14:
if "$mb" check "$dir/labels.mb" 2>&1 | grep -E 'labels\.mb:(10|11):'; then
    echo "MISMATCH: ecdsa_sign and bip340_key results should be public"
    fail=1
fi
expect 1 "$mb" check "$dir/enc.mb" -- L0409
expect 1 "$mb" check "$dir/counter.mb" -- "is not supported"
expect 1 "$mb" check "$dir/none.mb" -- "is not supported"

# Report only: which module tests fit the interpreter's default budget.
echo "=== default interpreter budget, per module"
for f in $(find lib/lang -name '*.mb' -not -path 'lib/lang/unified/*' | sort); do
    out=$("$mb" test "$f" --interpreter 2>&1)
    code=$?
    echo "BUDGET $f exit=$code $(grep -E '^summary' <<<"$out" | head -1)"
    [ "$code" -eq 0 ] || grep -vE 'L0428|^ok: |^ |^$|^warning' <<<"$out" | head -12 | sed 's/^/    /'
done
exit "$fail"

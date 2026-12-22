#!/usr/bin/env bash
# Run the Preview acceptance sequence of docs/single-language/10-release.md on both Approval
# fixtures: check, test, build and run the tracked root, then change its helper in a temporary copy.
# A false rule must fail the test and the server's assertion separately, a type error must fail the
# rebuild at both callers and leave the previous build byte-identical and runnable, and a helper
# without `pub` must be private to the importing root. Then check, test and build every root through
# the project file: each target must give the output and the build of its explicit command. Exit 1 on
# any difference.
# Usage: scripts/check-preview.sh [milkybar-binary]
set -euo pipefail
export LC_ALL=C

cd "$(dirname "${BASH_SOURCE[0]}")/.."

bin=${1:-${MILKYBAR_BIN:-target/release/milkybar}}
fixtures=examples/unified

if [ ! -x "$bin" ]; then
    echo "error: $bin is missing; run 'cargo build --release --locked -p milkybar-cli' first" >&2
    exit 2
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
git status --porcelain >"$work/tree"

failures=0
fail() {
    echo "FAIL $*"
    failures=$((failures + 1))
}

ran=
mb() {
    local want=$1 code=0
    shift
    ran="milkybar $*"
    "$bin" "$@" >"$work/stdout" 2>"$work/stderr" || code=$?
    if [ "$code" -ne "$want" ]; then
        fail "$ran: exit $code, want $want"
        cat "$work/stdout" "$work/stderr"
    fi
}

prints() {
    if ! diff -u <([ $# -eq 0 ] || printf '%s\n' "$@") "$work/stdout"; then
        fail "$ran: unexpected output"
    fi
}

prints_line() {
    if ! grep -qE "$1" "$work/stdout"; then
        fail "$ran: no output line matches $1"
        cat "$work/stdout"
    fi
}

reports() {
    if ! grep -A1 -F "$1" "$work/stderr" | grep -xF "  --> $2" >/dev/null; then
        fail "$ran: no '$1' at $2"
        cat "$work/stderr"
    fi
}

change() {
    sed "$2" "$fixtures/$1" >"$copy/$1"
    if cmp -s "$fixtures/$1" "$copy/$1"; then
        fail "$fixtures/$1: '$2' changes nothing"
    fi
}

transcript=("protocol Approval" "  [submit] Client -> Server send enabled: 01")
stages=(parse resolve type effects secrecy lower verify)

# Arguments: root, file that defines the helper, then the sites of the test's assertion, the
# server's assertion, and the helper's argument in the test and in the role. An imported helper
# adds the sites of its two calls.
accept() {
    local name=$1 helper=$2 test_site=$3 verify_site=$4 test_argument=$5 role_argument=$6
    local root=$fixtures/$name out=$work/$name.out before=$failures
    copy=$work/$name.copy
    mkdir "$copy"
    cp "$fixtures"/*.mb "$copy"

    mb 0 check "$root" --unified --all --profile default
    prints "${stages[@]/%/: passed}"
    mb 0 test "$root" --unified
    prints_line '^ok: enabled requests pass \('
    prints_line '^summary: 1 test\(s\) passed, 0 failed$'
    mb 0 build "$root" --unified --out "$out"
    prints_line "^built Approval: $out/Approval/builds/[0-9a-f]{64}$"
    mb 0 run "$root" --unified
    prints "${transcript[@]}" "  verify Server: PASS"
    mb 0 run "$out/Approval" --unified
    prints "${transcript[@]}" "  verify Server: PASS"
    mb 0 build "$copy/$name" --unified --out "$out"
    if [ ! -f "$out/Approval/current" ]; then
        return
    fi
    cp -R "$out" "$out.saved"

    change "$helper" 's/return enabled;/return false;/'
    mb 1 test "$copy/$name" --unified
    prints_line '^FAIL enabled requests pass \('
    prints_line '^summary: 0 test\(s\) passed, 1 failed$'
    reports 'error[V0002]: the assertion is false' "$copy/$name:$test_site"
    mb 1 run "$copy/$name" --unified
    prints "${transcript[@]}" "  verify Server: FAIL"
    # shellcheck disable=SC2016
    reports 'error[V0002]: `Server_verify` rejected' "$copy/$name:$verify_site"

    change "$helper" 's/enabled: bool/enabled: u8/'
    mb 1 build "$copy/$name" --unified --out "$out"
    prints
    reports 'error[L0204]: type mismatch' "$copy/$name:$test_argument"
    reports 'error[L0204]: type mismatch' "$copy/$name:$role_argument"
    if ! diff -r "$out.saved" "$out"; then
        fail "$ran: the failed build changed the previous one"
    fi
    mb 0 run "$out/Approval" --unified
    prints "${transcript[@]}" "  verify Server: PASS"

    if [ "$helper" != "$name" ]; then
        change "$helper" 's/^pub fn/fn/'
        mb 1 check "$copy/$name" --unified
        # shellcheck disable=SC2016
        reports 'error[L0445]: `accepted` is private' "$copy/$name:$7"
        # shellcheck disable=SC2016
        reports 'error[L0445]: `accepted` is private' "$copy/$name:$8"
    fi

    if [ "$failures" -eq "$before" ]; then
        echo "ok $root"
    fi
}

accept approval.mb approval.mb 19:5 15:21 19:21 12:36
accept approval_imported.mb rules.mb 17:5 13:21 17:28 10:43 17:11 10:27

project=$work/project
mkdir "$project"
cp "$fixtures"/*.mb "$fixtures"/milkybar.json "$project"
before=$failures
targets=$(sed -n 's/.*{ "name": "\([a-z_]*\)", "root": "\1\.mb".*/\1/p' "$project/milkybar.json")
if ! diff -u <(printf '%s\n' "$targets" rules | sort) \
    <(cd "$project" && printf '%s\n' *.mb | sed 's/\.mb$//' | sort); then
    fail "$fixtures/milkybar.json: every file but rules.mb is the root of a target"
fi
for command in check test build; do
    options=(--unified)
    if [ "$command" = check ]; then
        options+=(--all)
    fi
    : >"$work/explicit"
    for target in $targets; do
        explicit=("${options[@]}")
        if [ "$command" = build ]; then
            explicit+=(--out "$work/builds/$target")
            if [ "$target" = small_cap ]; then
                explicit+=(--entry cap)
            fi
        fi
        mb 0 "$command" "$project/$target.mb" "${explicit[@]}"
        echo "target $target: $project/$target.mb" >>"$work/explicit"
        sed "s|$work/builds/|$project/build/|" "$work/stdout" >>"$work/explicit"
    done
    mb 0 "$command" --project "$project/milkybar.json" "${options[@]}"
    if ! diff -u "$work/explicit" "$work/stdout"; then
        fail "$ran: not the output of the explicit commands"
    fi
done
if ! diff -r "$work/builds" "$project/build"; then
    fail "$ran: not the builds of the explicit commands"
fi
if [ "$failures" -eq "$before" ]; then
    echo "ok $fixtures/milkybar.json"
fi

if ! git status --porcelain | diff -u "$work/tree" -; then
    fail "the checkout changed"
fi

if [ "$failures" -ne 0 ]; then
    echo "$failures preview check(s) failed"
    exit 1
fi
echo "preview ok"

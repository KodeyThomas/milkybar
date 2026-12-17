#!/usr/bin/env bash
# Offline conformance floor check for the first user libraries:
#
#   * verify every committed vector file against conformance/vectors/MANIFEST.sha256;
#   * run the release conformance test (--locked) which checks every public
#     upstream vector, every fixed-seed generated vector and every manifest
#     hash against the independent reference oracle;
#   * require the printed suite reports and total to have zero mismatches;
#   * require the auditable result record (manifest_sha256, suites_sha256,
#     per-suite policy and fixed seeds) and check its manifest hash against
#     the manifest on disk;
#   * require the recorded counts to equal the pinned floor below, so a suite
#     cannot shrink or disappear while still passing.
#
# Run from anywhere; the repository root is derived from this script's path.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

vectors_dir=conformance/vectors
manifest="$vectors_dir/MANIFEST.sha256"

# Pinned size and fingerprint of the committed vector set (16 suites).
# `expected_suites_sha256` covers every suite's name, content hash, counts,
# declared policy and fixed seed, so an offsetting change (one suite shrinking
# while another grows) fails even when the totals match. Update all three, in
# the same commit that intentionally changes the vectors or a suite's declared
# policy, from the record the runner prints.
expected_vectors=4237
expected_checks=4269
expected_suites_sha256=04b4bfec5db1b1efa2b0b6b6eb021ef0bf9edbc55e816a944d94dede43fc5396

if [ ! -f "$manifest" ]; then
    echo "error: missing $manifest" >&2
    exit 1
fi

sha256_file() {
    local file=$1
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$file" | awk '{print $1}'
    else
        shasum -a 256 "$file" | awk '{print $1}'
    fi
}

tmpdir=$(mktemp -d)
trap 'rm -rf "$tmpdir"' EXIT
manifest_list="$tmpdir/manifest.paths"
actual_list="$tmpdir/actual.paths"
: >"$manifest_list"

manifest_files=0
manifest_mismatches=0
while IFS= read -r line; do
    if [ -z "$line" ]; then
        continue
    fi
    case "$line" in
    \#*) continue ;;
    esac
    if ! read -r expected relative <<<"$line"; then
        echo "FAIL: malformed manifest line: $line" >&2
        manifest_mismatches=$((manifest_mismatches + 1))
        continue
    fi
    path="$vectors_dir/$relative"
    printf '%s\n' "$relative" >>"$manifest_list"
    manifest_files=$((manifest_files + 1))
    if [ ! -f "$path" ]; then
        echo "FAIL: missing vector file $relative" >&2
        manifest_mismatches=$((manifest_mismatches + 1))
        continue
    fi
    got=$(sha256_file "$path")
    if [ "$got" != "$expected" ]; then
        echo "FAIL: $relative sha256 got $got want $expected" >&2
        manifest_mismatches=$((manifest_mismatches + 1))
    fi
done <"$manifest"

if [ "$manifest_mismatches" -ne 0 ]; then
    echo "FAIL: $manifest_mismatches manifest mismatch(es)" >&2
    exit 1
fi

if ! (cd "$vectors_dir" && find generated upstream -type f | LC_ALL=C sort) >"$actual_list"; then
    echo "FAIL: could not enumerate vector files under $vectors_dir" >&2
    exit 1
fi
LC_ALL=C sort -o "$manifest_list" "$manifest_list"
if ! cmp -s "$manifest_list" "$actual_list"; then
    echo "FAIL: vector files under generated/ or upstream/ do not match MANIFEST.sha256:" >&2
    diff -u "$manifest_list" "$actual_list" >&2 || true
    exit 1
fi
manifest_sha=$(sha256_file "$manifest")
echo "conformance: manifest: $manifest_files files verified, 0 mismatches"
echo "conformance: manifest_sha256 $manifest_sha"

output="$tmpdir/test.out"

if ! cargo test --release --locked --manifest-path conformance/Cargo.toml \
    --test conformance -- --nocapture 2>&1 | tee "$output"; then
    echo "FAIL: conformance test failed" >&2
    exit 1
fi

if grep -Eq '^conformance: .*mismatches=[1-9][0-9]*$' "$output"; then
    echo "FAIL: conformance suite reported mismatches" >&2
    exit 1
fi
if ! grep -Eq '^conformance: total vectors=[0-9]+ checks=[0-9]+ mismatches=0$' "$output"; then
    echo "FAIL: conformance total did not report 0 mismatches" >&2
    exit 1
fi
if ! grep -Eq "^conformance: result tier=B manifest_sha256=${manifest_sha} suites_sha256=[0-9a-f]{64} suites=16 vectors=${expected_vectors} checks=${expected_checks} mismatches=0$" "$output"; then
    echo "FAIL: conformance result record is missing, disagrees with $manifest, or reports counts other than the pinned floor" >&2
    echo "      expected vectors=${expected_vectors} checks=${expected_checks}; update expected_* in scripts/check-conformance.sh only with an intentional vector change" >&2
    exit 1
fi
if ! grep -Fq "suites_sha256=${expected_suites_sha256} " "$output"; then
    echo "FAIL: conformance suites_sha256 does not match the pinned fingerprint" >&2
    echo "      expected ${expected_suites_sha256}; a suite changed name, content, count, policy or seed" >&2
    exit 1
fi
if ! grep -Eq '^conformance: record tier=B tier_a=adapter-obligation library_hash=unavailable model_hash=unavailable note=reference-oracle-only$' "$output"; then
    echo "FAIL: conformance result record is missing its tier or library/model hash fields" >&2
    exit 1
fi
if ! grep -Eq '^  policy: .+' "$output"; then
    echo "FAIL: no suite printed a declared policy" >&2
    exit 1
fi
if [ "$(grep -Ec '^  seed: 0x[0-9a-f]{16}$' "$output")" -lt 6 ]; then
    echo "FAIL: generated suites did not print their fixed seeds" >&2
    exit 1
fi

echo "conformance ok"

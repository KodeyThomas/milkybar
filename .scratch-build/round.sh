#!/usr/bin/env bash
# round.sh TARGETS FILTER ROUNDS NAME:PATCHES:CONFIG ...  CONFIG keys come from cfg() below
set -uo pipefail
export CARGO_TERM_COLOR=never
out=$RUNNER_TEMP/out; mkdir -p "$out"
targets=$1; filter=$2; rounds=$3; shift 3
cargo fetch --locked > /dev/null 2>&1
nproc; grep -m1 'model name' /proc/cpuinfo
cfg() {
    for k in $1; do
        case $k in
            ltooff) echo 'profile.release.lto = "off"' ;;
            opt1) echo 'profile.release.opt-level = 1' ;;
            deps1) echo 'profile.release.package."*".codegen-units = 1' ;;
            deps3) echo 'profile.release.package."*".opt-level = 3' ;;
            one-*) echo "profile.release.package.${k#one-}.codegen-units = 1" ;;
            o3-*) echo "profile.release.package.${k#o3-}.opt-level = 3" ;;
        esac
    done
}
for r in $(seq "$rounds"); do
    for spec in "$@"; do
        IFS=: read -r name patches keys <<< "$spec"
        src=$RUNNER_TEMP/src; rm -rf "$src" "$RUNNER_TEMP/t"; cp -a "$GITHUB_WORKSPACE" "$src"; cd "$src" || exit 1
        for p in $patches; do python3 ".scratch-build/$p.py" . > /dev/null; done
        mkdir -p .cargo; cfg "$keys" > .cargo/config.toml
        export CARGO_TARGET_DIR=$RUNNER_TEMP/t
        s=$(date +%s.%N)
        cargo test --no-run --workspace --release --locked --timings $targets > "$out/$name.$r.build.log" 2>&1 || { tail -30 "$out/$name.$r.build.log"; continue; }
        m=$(date +%s.%N)
        cp "$CARGO_TARGET_DIR/cargo-timings/cargo-timing.html" "$out/$name.$r.html"
        rc=-; e=$m
        if [ "$filter" != none ]; then
            cargo nextest run ${NEXTEST_ARGS:-} --workspace --release --locked --no-fail-fast $targets -E "$filter" > "$out/$name.$r.run.log" 2>&1; rc=$?
            e=$(date +%s.%N)
        fi
        printf 'RESULT %-12s r%s build %.0f run %.0f total %.0f rc %s size %sMB %s\n' "$name" "$r" "$(echo "$m-$s" | bc)" "$(echo "$e-$m" | bc)" "$(echo "$e-$s" | bc)" "$rc" "$(du -sm "$CARGO_TARGET_DIR" | cut -f1)" "$(grep Summary "$out/$name.$r.run.log" 2>/dev/null | cut -c1-90)"
        [ "$rc" = 0 ] || grep -E '^ +(FAIL|SIG|TIMEOUT)' "$out/$name.$r.run.log" 2>/dev/null | sort -u | head
    done
done

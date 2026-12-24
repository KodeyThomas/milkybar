#!/usr/bin/env bash
# variants.sh TARGETS NAME=ENV,ENV ...   compile then run, each in its own target directory
set -uo pipefail
export CARGO_TERM_COLOR=never
out=$RUNNER_TEMP/out; mkdir -p "$out"
targets=$1; shift
cargo fetch --locked
filter='not (binary_id(milkybar-proto::differential) | binary_id(milkybar-symvm::lockstep) | binary_id(milkybar-core::attack_replay) | binary_id(milkybar-host::differential) | binary_id(milkybar-fuzz::secp256k1) | binary_id(milkybar-lower::prims))'
for spec in "$@"; do
    name=${spec%%=*}; envs=${spec#*=}
    (
        IFS=';'; for e in $envs; do [ -n "$e" ] && export "${e?}"; done; unset IFS
        export CARGO_TARGET_DIR=$RUNNER_TEMP/t; rm -rf "$CARGO_TARGET_DIR"
        s=$(date +%s.%N)
        cargo test --no-run --workspace --release --locked --timings $targets > "$out/$name.build.log" 2>&1 || { tail -30 "$out/$name.build.log"; exit; }
        m=$(date +%s.%N)
        cp "$CARGO_TARGET_DIR/cargo-timings/cargo-timing.html" "$out/$name.html"
        cargo nextest run --workspace --release --locked --no-fail-fast $targets -E "$filter" > "$out/$name.run.log" 2>&1; rc=$?
        e=$(date +%s.%N)
        echo "RESULT $name build $(echo "$m-$s" | bc) run $(echo "$e-$m" | bc) rc $rc size $(du -sm "$CARGO_TARGET_DIR" | cut -f1)MB $(grep Summary "$out/$name.run.log" | cut -c1-90)"
        [ $rc = 0 ] || grep -E '^ +(FAIL|SIG|TIMEOUT)' "$out/$name.run.log" | sort -u | head
    )
done

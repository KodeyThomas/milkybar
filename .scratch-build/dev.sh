#!/usr/bin/env bash
set -uo pipefail
export CARGO_TERM_COLOR=never
out=$RUNNER_TEMP/out; mkdir -p "$out"
cargo fetch --locked > /dev/null 2>&1
grep -m1 'model name' /proc/cpuinfo
sudo apt-get install -y mold > /dev/null 2>&1; mold --version
ulimit -s 8192
now() { date +%s.%N; }
diff() { echo "$2-$1" | bc; }
T="-p milkybar-cli -p milkybar-lang -p milkybar-proto --test nesting --test frontend_smoke --test check_time --test generics --test preview_syntax --test expansion --test deep_types --test typed --test curve --test group"
F='not test(=j7_a_proof_over_functions_keeps_its_verdicts)'
export CARGO_TARGET_DIR=$RUNNER_TEMP/dev
devcfg() {
    mkdir -p .cargo; : > .cargo/config.toml
    for k in $1; do case $k in
        lt) echo 'profile.dev.debug = "line-tables-only"' ;;
        d0) echo 'profile.dev.debug = 0' ;;
        deps3) echo 'profile.dev.package."*".opt-level = 3' ;;
        o1) echo 'profile.dev.opt-level = 1' ;;
    esac; done >> .cargo/config.toml
}
for r in 1 2 3; do for v in base lt d0 "lt deps3" "lt o1"; do
    devcfg "$v"; rm -rf "$CARGO_TARGET_DIR"
    a=$(now); cargo nextest run --no-run --locked $T > "$out/dev.log" 2>&1 || tail "$out/dev.log"
    b=$(now); cargo nextest run --locked --no-fail-fast $T -E "$F" > "$out/dev-run.log" 2>&1; rc=$?
    c=$(now); touch crates/milkybar-lang/src/lib.rs; cargo nextest run --no-run --locked $T > /dev/null 2>&1; d=$(now)
    echo "RESULT dev[$v] r$r build $(diff $a $b) run $(diff $b $c) touch-lang $(diff $c $d) rc $rc size $(du -sm "$CARGO_TARGET_DIR" | cut -f1)MB"
    [ $rc = 0 ] || grep -E '^ +(FAIL|SIG|TIMEOUT)' "$out/dev-run.log" | sort -u | head -5
done; done
devcfg ""; cargo build --locked -p milkybar-cli > /dev/null 2>&1
for r in 1 2 3; do for l in lld bfd mold; do
    case $l in lld) f= ;; bfd) f="-Clinker-features=-lld" ;; mold) f="-Clink-arg=-fuse-ld=mold" ;; esac
    rm -rf "$RUNNER_TEMP/link"; [ $r = 1 ] || cp -a "$RUNNER_TEMP/link-$l" "$RUNNER_TEMP/link"
    export CARGO_TARGET_DIR=$RUNNER_TEMP/link-$l RUSTFLAGS=$f
    [ $r = 1 ] && { cargo build --locked -p milkybar-cli 2>&1 | grep -E '^error' ; }
    touch crates/milkybar-cli/src/main.rs; a=$(now); cargo build --locked -p milkybar-cli > /dev/null 2>&1; rc=$?; b=$(now)
    echo "RESULT link[$l] r$r touch-cli $(diff $a $b) rc $rc"
done; done
unset RUSTFLAGS; rm -rf "$RUNNER_TEMP"/link* "$RUNNER_TEMP/dev"
src=$RUNNER_TEMP/dyn; cp -a "$GITHUB_WORKSPACE" "$src"; (cd "$src" && python3 .scratch-build/dynload.py . > /dev/null)
for r in 1 2 3; do for v in base dynload; do
    [ $v = base ] && cd "$GITHUB_WORKSPACE" || cd "$src"
    export CARGO_TARGET_DIR=$RUNNER_TEMP/rel-$v
    if [ $r = 1 ]; then cargo build --release --locked -p milkybar-cli > /dev/null 2>&1; fi
    touch crates/*/src/lib.rs crates/milkybar-cli/src/main.rs
    a=$(now); cargo build --release --locked -p milkybar-cli > /dev/null 2>&1; rc=$?; b=$(now)
    echo "RESULT release-cli[$v] r$r build $(diff $a $b) rc $rc binary $(stat -c %s "$CARGO_TARGET_DIR/release/milkybar")"
done; done
"$RUNNER_TEMP/rel-dynload/release/milkybar" --version
cd "$src" && scripts/check-ct-asm.sh "$RUNNER_TEMP/rel-dynload/release/milkybar" | tail -3
gzip -k9 -c "$RUNNER_TEMP/rel-base/release/milkybar" | wc -c

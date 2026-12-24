#!/usr/bin/env bash
set -uo pipefail
export CARGO_TERM_COLOR=never
out=$RUNNER_TEMP/out; mkdir -p "$out"
nproc; free -g | head -2; rustc -vV; ld --version | head -1
cargo fetch --locked
/usr/bin/time -v cargo test --no-run --workspace --release --locked --timings 2> "$out/full.log"; tail -25 "$out/full.log"
cp target/cargo-timings/cargo-timing.html "$out/full.html"
du -sh target target/release/deps
ls -lS target/release/deps | awk '$1 ~ /x/' | head -5
export RUSTC_BOOTSTRAP=1
passes() { # label, args
    local label=$1; shift
    touch crates/*/src/lib.rs crates/*/tests/*.rs crates/milkybar-cli/src/main.rs
    cargo rustc --release --locked "$@" -- -Ztime-passes -Ztime-passes-format=json > "$out/passes-$label.log" 2>&1
    cargo rustc --release --locked "$@" -- -Zself-profile="$out/prof-$label" -Zself-profile-events=default > /dev/null 2>&1
}
RUSTC_BOOTSTRAP=1
passes lang-lib -p milkybar-lang --lib
passes core-lib -p milkybar-core --lib
passes proto-lib -p milkybar-proto --lib
passes cli-bin -p milkybar-cli --bin milkybar
passes core-unit -p milkybar-core --lib --profile release
passes lang-wide -p milkybar-lang --test wide
passes lang-resolution -p milkybar-lang --test preview_resolution
passes lang-check-time -p milkybar-lang --test check_time
passes proto-typed -p milkybar-proto --test typed
passes cli-unified -p milkybar-cli --test unified_cli
passes lower-modules -p milkybar-lower --test modules
for f in "$out"/passes-*.log; do
    echo "== $f"
    python3 - "$f" <<'P'
import json,sys,re
rows=[]
for l in open(sys.argv[1]):
    l=l.strip()
    if l.startswith("time: "): l=l[6:]
    try: d=json.loads(l)
    except Exception: continue
    if "time" in d: rows.append((d["time"],d["pass"]))
for t,p in sorted(rows,reverse=True)[:14]: print(f"{t:8.2f} {p}")
P
    grep -m3 -E '^error' "$f"
done
cargo install --locked cargo-llvm-lines > /dev/null 2>&1
unset RUSTC_BOOTSTRAP
for a in "-p milkybar-lang --lib" "-p milkybar-core --lib" "-p milkybar-proto --lib" "-p milkybar-lang --test wide" "-p milkybar-lang --test check_time" "-p milkybar-cli --test unified_cli" "-p milkybar-proto --test typed"; do
    echo "== llvm-lines $a"; cargo llvm-lines --release --locked $a 2>/dev/null | head -22
done
cargo install --locked --git https://github.com/rust-lang/measureme --branch stable summarize > /dev/null 2>&1
for d in "$out"/prof-*; do for f in "$d"/*.mm_profdata; do echo "== $f"; summarize summarize "$f" | head -16; done; done
rm -rf "$out"/prof-*

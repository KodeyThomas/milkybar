#!/usr/bin/env bash
# vm-isa-2 rework baseline (crates/milkybar-vm/README.md, "vm-isa-2 rework and isa-1 removal
# (design)", R9 and R13 M1). Measures only; changes nothing. At isa 2 it lowers every lib/lang
# test block (labelled as check-lower-libs.sh labels them) and every protocol under examples/
# with a plan (one honest session each, of the roles that `milkybar scan` replays), and writes to
# OUT-DIR:
#   gas.tsv      per test block and protocol artifact: gas, K, CALLs, bytes arguments and
#                results passed, peak frame and total memory, and the gas R9 projects;
#   census.tsv   per function body: distinct compiled variants across all artifacts, raw and
#                with R1 drift sources a, b and e removed in milestone order, then with K held
#                fixed (c/d); `unexplained` counts variants none of a-e explains;
#   summary.txt  the headline numbers, also printed.
# Every later milestone re-runs it and reports measured against projected (R9).
# Code: crates/milkybar-proto/examples/measure_isa2_pic.rs.
# Usage: scripts/measure-isa2-pic.sh [OUT-DIR] [THREADS]
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
out=${1:-$(mktemp -d)}
threads=${2:-$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 4)}
cargo run --release --locked --quiet --manifest-path "$root/Cargo.toml" -p milkybar-proto \
    --example measure_isa2_pic -- "$root" "$out" "$threads"
echo "# written to $out"

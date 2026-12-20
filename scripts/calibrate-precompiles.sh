#!/usr/bin/env bash
# Calibrate the vm-isa-2 precompile prices (crates/milkybar-vm/README.md, section 6): measure
# the vm-isa-2 bytecode throughput k and every precompile's worst-case time t, print each case's
# ceil(1.5 k t) beside its price and the schedule 2 constants derived from them, and exit 1 if
# any price is below its ceil(1.5 k t). Each run waits for the one-minute load average to fall
# below --max-load; the worst time of each case over --runs runs counts, and over the last report
# in each --prior FILE (an earlier run's output), so runs from several sessions combine.
# Usage: scripts/calibrate-precompiles.sh [--runs N] [--max-load L] [--prior FILE]...
set -euo pipefail
cd "$(dirname "$0")/.."
runs=5
max_load=1
prior=
while [ $# -gt 0 ]; do
    case "$1" in
        --runs) runs=${2:?--runs needs a count}; shift ;;
        --max-load) max_load=${2:?--max-load needs a load average}; shift ;;
        --prior) prior=${prior:+$prior,}$(cd "$(dirname "${2:?--prior needs a file}")" && pwd)/$(basename "$2"); shift ;;
        *) echo "usage: $0 [--runs N] [--max-load L] [--prior FILE]..." >&2; exit 2 ;;
    esac
    shift
done
echo "machine: $(uname -sm); $( (sysctl -n machdep.cpu.brand_string 2>/dev/null || grep -m1 'model name' /proc/cpuinfo 2>/dev/null || echo unknown) | sed 's/^model name[[:space:]]*: //')"
echo "date: $(date -u +%Y-%m-%dT%H:%M:%SZ); runs: $runs; max load: $max_load"
CALIBRATION_RUNS=$runs CALIBRATION_MAX_LOAD=$max_load CALIBRATION_PRIOR=$prior \
    cargo test --release --locked -q -p milkybar-precompile-oracle --test calibration -- --ignored --nocapture

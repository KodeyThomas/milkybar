#!/usr/bin/env bash
# Execution-engine measurement (crates/milkybar-vm/README.md, "Execution engine (design)").
# Measures only; changes nothing. It runs one honest session of every protocol under examples/
# that generates, and chosen lib/lang and examples/lang test blocks, and prints as Markdown:
#   - where compile time goes (generate, type-check, lower, verify) and how many of the lowered
#     functions are distinct by function hash;
#   - the wall time of the reference loop (VerifiedArtifact::execute) against a register
#     prototype that translates the verified stack code once and must return the same Outcome,
#     gas included, on every call;
#   - the reference loop's dynamic instruction mix and the precompiles' share of time and gas;
#   - the register code's size and mix.
# Times are best of REPS on the machine it runs on; run it on an idle one.
# Code: crates/milkybar-proto/examples/measure_vm_engine/.
# Usage: scripts/measure-vm-engine.sh [REPS]
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cargo run --release --locked --quiet --manifest-path "$root/Cargo.toml" -p milkybar-proto \
    --example measure_vm_engine -- "$root" "${1:-5}"

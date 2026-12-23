#!/usr/bin/env bash
# Run the generative false-HOLDS test (crates/milkybar-core/tests/false_holds_gen.rs)
# on a fresh seed, and check that the unified frontend gives the engine the same protocols
# (crates/milkybar-proto/tests/core_inputs.rs). Usage: false-holds-nightly.sh [seed-hex] [cases].
# The seed defaults to 32 random bytes and the case count to 3000; both are printed
# first so a failing run can be reproduced. A failure prints each offending protocol.
set -euo pipefail
export LC_ALL=C

cd "$(dirname "${BASH_SOURCE[0]}")/.."

seed=${1:-$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')}
cases=${2:-3000}
echo "false-holds: MILKYBAR_FALSE_HOLDS_SEED=$seed MILKYBAR_FALSE_HOLDS_CASES=$cases"
MILKYBAR_FALSE_HOLDS_SEED=$seed MILKYBAR_FALSE_HOLDS_CASES=$cases \
    cargo test --release --locked -p milkybar-core --test false_holds_gen -- --nocapture
MILKYBAR_FALSE_HOLDS_SEED=$seed MILKYBAR_FALSE_HOLDS_CASES=$cases \
    cargo test --release --locked -p milkybar-proto --test core_inputs generated -- --nocapture

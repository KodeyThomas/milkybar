# Conformance floor

Pinned public vectors (`vectors/upstream/`, see `vectors/PROVENANCE.md`) and fixed-seed generated vectors (`vectors/generated/`) checked against independent reference oracles built from audited crates (`tests/support/oracle.rs`). It is a standalone Cargo workspace with its own `Cargo.lock`. The exception is `generated/mb_protocol.vec`, which is emitted by running the protocol runtime (`milkybar-core`, a path dev-dependency) under a scripted RNG and checked against an independent restatement of its hash, generator and scalar constructions.

```sh
scripts/check-conformance.sh                    # verify manifest, run every suite, require mismatches=0
cargo run --release --locked --manifest-path conformance/Cargo.toml --example emit_generated_vectors
scripts/fetch-conformance-vectors.sh [--write]  # re-fetch upstream sources (network)
```

Declared policies are documented on `ConformanceOracle` in `src/lib.rs`. Results are evidence over these inputs only, not a proof.

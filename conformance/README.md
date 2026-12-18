# Conformance floor

Pinned public vectors (`vectors/upstream/`, see `vectors/PROVENANCE.md`) and fixed-seed generated vectors (`vectors/generated/`) checked against independent reference oracles built from audited crates (`tests/support/oracle.rs`). It is a standalone Cargo workspace with its own `Cargo.lock`. The exceptions are `generated/mb_protocol.vec` (the legacy Ristretto255 profile) and `generated/mb_protocol_secp256k1.vec` (`Secp256k1 encoding sec1_compressed hash sha256`, the `milkybar-v2` domain), which are emitted by running the protocol runtime (`milkybar-core`, a path dev-dependency) under a scripted RNG and checked against an independent restatement of its hash, generator, scalar and point-codec constructions.

```sh
scripts/check-conformance.sh                    # verify manifest, run every suite, require mismatches=0
cargo run --release --locked --manifest-path conformance/Cargo.toml --example emit_generated_vectors
scripts/fetch-conformance-vectors.sh [--write]  # re-fetch upstream sources (network)
```

Declared policies are documented on `ConformanceOracle` in `src/lib.rs`. Results are evidence over these inputs only, not a proof.

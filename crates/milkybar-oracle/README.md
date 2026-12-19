# milkybar-oracle

The AST runtime as a test oracle (WS18 M5, `crates/milkybar-symvm/README.md` C4). Every product
path runs protocols on the VM; the differential tests check the VM against the runtime here.

- `run`: one randomized session with `--tamper`/`--drop` faults, re-exported from
  `milkybar_core::runtime` behind core's `oracle` feature. This crate is the only one that enables
  the feature, so no binary links `run`.
- `runtime_output`: `milkybar run`'s text for a runtime report, printed with the host's line
  formats so `crates/milkybar-host/tests/differential.rs` can diff it against `host_output`.
- `generator_points`: each declared generator's reference point, which
  `crates/milkybar-proto/tests/labels.rs` compares with the manifest's.

Name it only under `[dev-dependencies]`.

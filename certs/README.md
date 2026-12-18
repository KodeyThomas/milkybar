# Model-check certificates

`paired_echo.cert.json` is the committed `mb-model-check-cert-v1` record for
`examples/checks/paired_echo.mb` (goal 0, `secrecy Initiator.n`). It is a static
review artifact: the offline checker validates it and its bindings rather than
regenerating it. `paired_echo.cert.json.sha256` carries the detached SHA-256 of
the exact certificate bytes.

## Limits

This is **model-relative AST evidence, not proof**. The record binds one
producer run of the AST attack engine under the pinned built-in `legacy-v1`
model, a passive one-session threat, and the `mb-search-menu-v1` menu. It is
**not compiled** (`compiled_code: false`: no bytecode, VM, gas, or profile
coverage) and **not a real-world assurance** (`real_world: false`,
`proof: false`). Acceptance means the record is well-formed and correctly
scoped, never that the claim is true. See `crates/milkybar-cert/README.md` for
the full contract.

## Pinned inputs

The certificate binds the SHA-256 of `Cargo.lock` at the recording commit
(`inputs.toolchain.cargo_lock`), so it cannot be checked against the live
repository root once dependencies move. `paired_echo.inputs/` is the pinned
input root for the golden record: `Cargo.lock` there is the exact lock file at
the certificate's `engine.source_commit` (`git show <commit>:Cargo.lock`), and
the other files are copies of every input the certificate references
(`examples/checks/paired_echo.mb`, `models/legacy-v1.json`,
`models/legacy-v1/evidence.json`, `models/legacy-v1/review.json`). The checker's
lock-hash check is unchanged; the golden tests and CI check against this root,
and `crates/milkybar-cert` tests fail if any copied source or model file drifts
from its live repository version, which means the certificate must be
re-recorded.

Verify offline:

```text
cargo run --locked -p milkybar-cert -- check certs/paired_echo.cert.json \
  --root certs/paired_echo.inputs \
  --expect-digest "$(cat certs/paired_echo.cert.json.sha256)"
```

Regenerate only from a clean, reviewed engine commit with `milkybar-record`
(see `crates/milkybar-record/README.md`); read the recorded `engine.source_commit`
and `check.scope.search.budget` in the certificate. After re-recording, refresh
`paired_echo.inputs/`: copy `Cargo.lock` from the recorded commit and the
referenced source and model files from the repository.

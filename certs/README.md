# Model-check certificates

`paired_echo.cert.json` is the `mb-model-check-cert-v1` record for goal 0 (`secrecy Initiator.n`) of `examples/checks/paired_echo.mb`; `.sha256` is its detached digest. It is model-relative AST evidence under the pinned `legacy-v1` model, not proof: acceptance by `milkybar-cert` means the record is well-formed and correctly scoped, never that the claim is true.

`paired_echo.inputs/` is the pinned input root: `Cargo.lock` from the recorded `engine.source_commit` plus copies of every referenced source and model file. The cert tests fail if a copy drifts from the live file.

```text
cargo run --locked -p milkybar-cert -- check certs/paired_echo.cert.json \
  --root certs/paired_echo.inputs --expect-digest "$(cat certs/paired_echo.cert.json.sha256)"
cargo run --release --locked -p milkybar-record -- --root . --source examples/checks/paired_echo.mb \
  --out certs/paired_echo.cert.json --engine-binary target/release/milkybar --commit <engine-commit>
```

Re-record only from a clean engine commit, then refresh `paired_echo.inputs/`.

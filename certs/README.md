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

Verify offline:

```text
cargo run --locked -p milkybar-cert -- check certs/paired_echo.cert.json --root . \
  --expect-digest "$(cat certs/paired_echo.cert.json.sha256)"
```

Regenerate only from a clean, reviewed engine commit with `milkybar-record`
(see `crates/milkybar-record/README.md`); read the recorded `engine.source_commit`
and `check.scope.search.budget` in the certificate.

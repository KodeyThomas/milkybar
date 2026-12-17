# PairedEcho model-check example

`paired_echo.mb` is a benign, abstract protocol used as a smoke test for one
model-relative AST check. It is not a security protocol and does not demonstrate
an attack.

The protocol declares one group (`Ristretto255`), two roles, two messages, and a
single session on a passive network. `Initiator` draws a nonce `n`, publishes
`N = n * G`, and sends `N`; `Responder` echoes it. The goal is
`secrecy Initiator.n`.

## Reproduce

From the repository root:

```text
cargo build -p milkybar-cli
./target/debug/milkybar check examples/checks/paired_echo.mb
./target/debug/milkybar attack examples/checks/paired_echo.mb
```

Validation baseline: `17c1a76395c36e3caa73b568c9049bd5ed30c808`. The example file
is added by this change; the engine at that baseline produces:

```text
$ ./target/debug/milkybar check examples/checks/paired_echo.mb
ok: `PairedEcho` passes static analysis

$ ./target/debug/milkybar attack examples/checks/paired_echo.mb
protocol PairedEcho
  line 31: secrecy Initiator.n  HOLDS
      no attack found within bounds: 1 session(s), passive network, 1 input strategies/slot, 1 configuration(s) (exhaustive)
```

The default budget is 20000. There are two send slots and one session, so the
passive menu has one strategy per slot, the product is one configuration, and
the search is exhaustive. `report.notes` is empty. No closure or work cut
applies.

## Scope and limitations

This is one example of a model-relative AST check. `HOLDS` is relative to the
fixed built-in Ristretto255 model and the engine's point one-wayness model; it
is not a proof and not a real-world security claim. The example does not
exercise compiled bytecode, the VM, gas or profile accounting, a user-declared
model, an official certificate or checker, or ATTACK replay. It is not R2
completion.

The original proposal for this fixture declared `knows Initiator.N;` in
`Responder`. That binding collides with the `hello` delivery of `N` under the
receiver-overwrite rule in `docs/language.md`, so the proposed fixture failed
static analysis. This version removes the redundant import; `hello` still
delivers `N` before `echo` uses it, and the wire, goal, session count, and
attacker options are unchanged.

# milkybar-xop

The `vm-isa-2` precompile math, moved out of `milkybar-vm` (owner decision
M6c, 2026-12-20) so that `milkybar-vm` and `milkybar-lang` can share it:

- `F_*` field ops over a public modulus (`src/field.rs`),
- `EC_*` curve ops on short Weierstrass and twisted Edwards descriptors,
  with constant- and variable-time scalar multiplication and MSM
  (`src/curve.rs`),
- the SHA-256, SHA-512 and Keccak-f[1600] compressions (`src/hash.rs`),
- the 256-bit `U256` word type (`src/u256.rs`) and SHA-256 (`src/sha256.rs`).

`run`, `run_op` and `run_hash` take an op's input slots and return its
output slots and status, exactly as `XOP op mode` does; the semantics, the
constant-time rules and the formulas are specified in
`crates/milkybar-vm/README.md` (the precompile design, sections 2 to 7). The
operand layouts, gas and the opcode table stay in
`crates/milkybar-vm/src/precompile.rs`.

The crate has no dependencies, internal or external; it is the one exception
to the rule that `milkybar-vm` and `milkybar-lang` take no new dependencies.

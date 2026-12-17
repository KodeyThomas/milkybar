# milkybar-vm

Reference implementation of `vm-isa-1`, the locked-down 256-bit stack VM
specified in [`design/vm-isa-spec.md`](../../design/vm-isa-spec.md). This crate
is the semantic reference: it is not wired into the attack/verdict engine and
there is no compiler from the language producing bytecode for it yet.

## What it is

- A pure 256-bit stack machine with no program-addressable registers, no
  precompiles, no ambient IO (no network, filesystem, clock, environment,
  calldata or logs), no code copying and no self-modifying execution.
- Gas-metered with schedule `mb-vm-gas-v1` (id 1). Gas is not
  program-introspectable: opcode `0x5A` (`GAS`) is reserved and rejected by the
  verifier, and metering is exposed only to the host.
- Bounded by a named resource profile: `stack_words_per_frame`,
  `call_depth`, `memory_bytes` (total live memory across frames) and
  `gas_limit`, with hard ceilings enforced by the core. Defaults are the spec's
  unmeasured defaults: 1,024 words, 256 frames, 64 MiB, 10^10 gas.
- Deterministic: outputs, gas, traps and rejection bytes are functions of the
  artifact, the inputs, the profile and the gas schedule.
- Zero dependencies.

## Outcomes

| Outcome | Class | Meaning |
|---|---|---|
| `Success` | accept | `STOP`, `RETURN` or a top-level `RET` |
| `Revert` | decidable non-accept | an executing `REVERT` (declared rejection) |
| `Trap { kind }` | `UNKNOWN` | sticky structural or resource failure |
| `OutOfGas` | `UNKNOWN` | sticky gas exhaustion, consumes the whole limit |

Any limit exhaustion (`StackOverflow`, `CallDepth`, `MemoryLimit`) and any trap
aborts the whole invocation: there is no catch, no stipend, no status word and
no partial effect. `Outcome::class()` maps the first to `Accept`, the second to
`NormalRejection` and the last two to `Unknown`; `Outcome::is_exhaustion()` is
true only for the sticky-limit classes. Nothing in this crate can turn a
sticky failure into a rejection or an accept.

## Layout

| Module | Role |
|---|---|
| `u256` | 256-bit words: wrapping arithmetic, wide multiply, exact division, signed ops |
| `gas` | schedule constants, memory-expansion and copy formulas |
| `profile` | resource profiles, hard ceilings, override recording, admission |
| `opcode` | opcode table: lengths, validity, base gas, stack arity |
| `verifier` | container parsing, linear decode, jump/CFG/stack-height checks, artifact identity |
| `vm` | the interpreter: per-frame stack, private linear memory, returndata, gas |
| `outcome` | outcome taxonomy and verdict mapping |
| `asm` | host-side assembler (tooling, not trusted semantics) |
| `programs` | hand-assembled Keccak-f[1600] and modmul-chain workloads |
| `sha256` | in-crate SHA-256 for artifact identity |

## Tests

```
cargo test -p milkybar-vm
```

| Test file | Spec section |
|---|---|
| `tests/opcodes.rs` | opcode unit vectors against an exact big-integer oracle |
| `tests/gas.rs` | gas exactness, charge/trap ordering, zero-length carve-outs |
| `tests/verifier.rs` | malformed-artifact corpus and verifier reason classes |
| `tests/limits.rs` | one adversarial case per resource limit |
| `tests/calls.rs` | `CALL`/`RET`/`REVERT` protocol, sticky-failure abort |
| `tests/profiles.rs` | profile limits, hard ceilings, admission, boundaries |
| `tests/keccak.rs` | Keccak-f[1600] bytecode against the repo's conformance vectors |
| `tests/differential.rs` | agreement with the independent reference interpreter |
| `src/vm.rs` unit tests | defensive runtime traps for unverified machine state |

`tests/support/reference.rs` is the second, deliberately simple implementation
required by spec §10.1: byte-array words, bitwise long division, its own
decoder and gas counter, no shared helpers with the VM.

## Measurement

```
cargo run --release -p milkybar-vm --bin vm-bench
```

Timing follows the MILK-15 study harness (calibrated call count, warmups,
median of seven samples). The workloads are hand-assembled bytecode, not
compiler output, so the numbers are throughput of this interpreter on those
programs and nothing more.

## Not implemented

- Certificate (`ATTACK`) parsing and replay, spec §9: owned by the engine
  thread, and this crate is not wired into it.
- Paged-mode admission budgets: in-memory admission only.
- A compiler from the language.

# Precompile proposal template (future work — not part of the initial design)

Status: process template for a **future** precompile proposal, aligned with the
MILK-14 north-star process. The initial design has **zero precompiles**: Keccak,
SHA-2, bignums, curves and signatures are ordinary library code compiled to the
base bytecode. The `PRECOMPILE_KECCAK_F` / `PRECOMPILE_SECP256K1_MULMOD` opcodes
in this spike are **evidence-only prototypes** for measuring the kind of numbers
a future proposal must present; they are not a recommendation and are excluded
from the base VM result.

One PR proposes **one** fixed-domain pure operation. A proposal that does not
fill every section below is incomplete; CI should fail it if required evidence
files are missing.

## 1. Proposal identity and exact semantics

- Opcode mnemonic, byte value (proposed), gas name/version, spec version.
- Fixed input domain and output range, including canonicality rules (for
  example `0 <= a,b < p`, or raw 200-byte state); exact bit/byte layout and
  endianness; how the operation composes with the VM's 256-bit words.
- Input/output memory ranges (exact offsets/lengths), whether output memory may
  overlap input memory, whether the operation is in-place, alignment rules, and
  what happens for every out-of-domain input (trap vs defined value).
- Behavior on every boundary: all-zero, all-ones, modulus boundary, canonical
  maximum, non-canonical encodings, zero-length (if any), partial ranges,
  addresses whose upper 192 bits are non-zero, access crossing the memory cap.
- Effect on stack height/limits, call depth, and control flow; no hidden state.
- Explicit statement that the base opcode set can express the operation without
  the precompile (the reference bytecode in §2 proves it).

## 2. Canonical reference bytecode implementation (in repo)

- Check in a runnable reference implementation in the base VM/compiler under
  `experiments/…` or `stdlib/…`, with the exact build command and a stable
  content hash (source/IR/bytecode/compiler/VM/gas schedule).
- The reference must run with zero precompiles enabled and be production-quality
  enough to serve as the gas oracle and differential baseline. It must not call
  the proposed opcode or any other precompile.
- Document which library source produces it and how to reproduce the bytecode
  bytes; include bytecode size, static memory, and per-call gas counted by the
  pure VM.

## 3. Differential tests and KAT vectors

- Official/standard KAT vectors (if the operation has a published standard),
  boundary vectors, and seeded random vectors; include exact source of every
  vector and expected outputs.
- Bit-exact differential test that runs the precompile and the reference
  bytecode on the same inputs and compares **(value, trap/outcome, gas used)**
  and, where applicable, memory bytes after execution. Disagreement on any
  input in the declared domain fails.
- Out-of-domain inputs: prove the declared trap/value behavior matches on both
  paths or explicitly document a domain restriction enforced by the compiler
  before the opcode can be emitted.
- Cross-platform determinism evidence: same vectors on at least two target
  platforms/architectures or a bit-exact software fallback path; no dependence
  on host word width, endianness, signed overflow, host `long double`, or
  unspecified crypto-library behavior.
- Gating tests: invalid opcode rejected when precompiles are disabled; malformed
  input ranges trapped consistently; opcode cannot be reached via a jump into an
  immediate; stack/static verification tests.

## 4. Measured speedup on named workloads (with and without)

- Named workloads and exact parameters (e.g. W1 Keccak-f permutation count,
  W1 SHA3-256("abc"), W2 secp256k1 modmul chain, W2 scalar mult, W3 chain
  length), with the current VM/compiler and **no** precompile as the baseline.
- Per-operation and end-to-end speedup, both **wall-clock** (median/spread,
  machine, build profile, warmups/repeats) and **gas** (pure gas vs proposed
  gas). Include gas-counter/metering overhead measured with metering enabled and
  disabled.
- Raw CSV data and reproduction command checked into the PR; environment file
  with OS/architecture/CPU/rustc/cargo versions. Mark sampled values and
  extrapolations clearly; do not hide overhead outside the opcode (argument
  copying, memory expansion, call overhead) — report both opcode-only and
  end-to-end.
- A short note on why the remaining pure-bytecode gap matters for the named
  workloads and whether compiler/opcode optimizations could close it first.

## 5. Proposed gas formula / constant and derivation

- Default rule: **equal gas on the fixed domain to the reference bytecode**
  (so outputs and out-of-gas verdicts cannot change). If deviating, derive the
  formula/constant from the reference bytecode's measured gas (counting actual
  opcodes and memory expansion) and from the measured host cost; show the
  arithmetic and bounds.
- Define the full formula for every input size/cost dependence (constant,
  per-word, quadratic memory term, etc.), including overflow bounds in 256-bit
  arithmetic and behavior at the maximum memory size / huge claimed lengths.
- Under-pricing analysis: demonstrate worst-case host work per gas unit cannot
  be amplified into a DoS (including large inputs, memory expansion, trap
  paths, repeated calls, and worst-case inputs for the native kernel).
- Over-pricing analysis: compare to pure bytecode gas so normal programs do not
  become needlessly expensive; report the worst-case deviation for all domain
  sizes.
- State how gas metering is hidden from program semantics (no opcode to read
  gas/remaining budget) and how gas used is reported for certificates/replays.

## 6. Trusted-core impact and implementation surface

- Native kernel implementation (language, exact lines/files, dependencies with
  versions, unsafe/FFI, build flags), and whether a pure-bytecode fallback is
  included or the kernel is mandatory.
- Spec manifestation: opcode table, gas schedule version, module manifest flag
  (`precompiles_allowed` is not enough in production; needs hash/version gates),
  validator rules, compiler emission rules and domain checks.
- Inventory of every new trusted-core item (T1..Tn list style), reviewer
  checklist/checklist diff, and size estimate.
- Versioning and gating: how old modules remain replayable, how a future
  gas-schedule change affects verdicts/certificates, and how the precompile can
  be disabled while keeping bytecode validation deterministic.
- Cross-platform reproducibility: exact integer/endianness rules; host library
  determinism; whether the operation is bit-exact across platforms or gated to
  a canonical software kernel.

## 7. Adversarial reviewer attack classes (must be tried and documented)

A reviewer must attempt at least these classes and record concrete attempts and
results in the PR review:

1. **Non-equivalence on edge/domain inputs** — non-canonical encodings, all-zero,
   all-ones, modulus boundary, inputs near limb boundaries, aliasing values,
   huge shift/length, trap-vs-value divergence from reference bytecode.
2. **Gas under-pricing DoS / formula mismatch / overflow** — worst-case native
   work per gas, large claimed ranges, quadratic-memory cost mismatch, 256-bit
   overflow in length/offset arithmetic, repeated-call amplification, trap paths
   that consume less/more gas than priced.
3. **Out-of-bounds memory reads/writes/ranges** — address upper 192 bits
   non-zero, `addr + len` overflow, exactly-at-cap and one-past-cap, size not
   aligned, partial output writes, prewrite visibility.
4. **Overlapping/aliased input/output ranges** — in-place operation, partial
   overlap, identical ranges, output overlapping input after read vs before
   read, and behavior when memory expands during the opcode.
5. **Cross-platform nondeterminism** — host integer width, endianness,
   unaligned loads, signed overflow, crypto-library version/CPU dispatch,
   floating point, different stack/word sizes.
6. **Version/cache/manifest mismatch** — opcode enabled in one build/path but
   not another, stale cache/module accepted, gas schedule hash mismatch,
   precompile module run with verifier expecting pure bytecode.
7. **Invalid-input trap divergence** — precompile returns a value where
   reference traps (or vice versa), pressure on validator to allow malformed
   stack/CFG around the opcode, trap-class mismatch.
8. **Interaction with compiler/verifier/stack typing** — opcode emitted without
   domain check, stack effect declared wrong, jump target into immediate,
   compiler constant-folding through precompile, optimizer/rewriter mismatch.
9. **Gas undercount in metering** — memory expansion not charged, gas counter
   overflow, step count not incremented, metering disabled path differs,
   precompile gas charged twice/not at all.
10. **Bytecode-vs-precompile disagreement on certificates/replays** — a
    certificate/replay accepted under one path and rejected under the other, or
    gas used differing between the two paths for the same input.

For each attack class: what was tried, exact command/test or input, observed
result, and whether it is a blocker or accepted residual risk.

## 8. CI and evidence checklist

- [ ] Pure reference implementation present and runnable without precompiles.
- [ ] Differential + KAT test suite passes and is wired into CI.
- [ ] Out-of-domain/validator/gating tests pass.
- [ ] Measured speedup CSV + environment + reproduction command in PR.
- [ ] Gas formula derivation and under-pricing/DoS analysis present.
- [ ] Trusted-core inventory and spec diff present.
- [ ] Cross-platform determinism evidence or declared restriction present.
- [ ] Raw results and extrapolations clearly labeled; no unmeasured claim
      presented as measured.
- [ ] Base opcode set/tests unchanged or explicitly justified; no regression in
      pure-bytecode baseline.

## 9. Independent adversarial review gate

- The author of the implementation may not be the sole approver. Acceptance
  requires an **independent reviewer** (separate thread/agent or person) with a
  read-only charter to attack the proposal using §7 and inspect §2–§6 evidence.
- Reviewer output must end with an explicit verdict (`APPROVE` / `REJECT`) and
  list blockers with file/line or command evidence. A REJECT blocks merge until
  blockers are fixed and re-reviewed on the new head.
- Merge additionally requires green CI, mergeable state, and the repository's
  standing merge rules; gas-schedule/spec version changes require the same gate
  again even for a follow-up tweak.

## Example evidence format in this spike

`results/precompile_equivalence.csv`, `results/counters.csv`,
`results/timings.csv`, `results/s3_compile.csv` show the raw evidence shape used
for the spike's evidence-only opcodes: bit-exact differential checks against
pure bytecode and native Rust (`keccak` 61 states + SHA3-256("abc") KAT;
`fp_mul` 156 canonical/boundary/random pairs, 0 mismatches), pure-vs-precompile
gas per op (Keccak `740,366` vs `658`; secp256k1 `31,106` vs `345` gas per
op), and measured end-to-end timings in `results/timings.csv`. These are
prototype numbers with arbitrary gas constants, not a proposal for adoption.

# compile-spike: compilation vs interpretation measurements for Milkybar (MILK-15)

Standalone Cargo project (`[workspace]`, no root manifest changes) measuring a
toy implementation language on five execution tiers, with a focus on sizing
the decided **compiled EVM-style stack VM** (S2b) with **zero precompiles**.
All measured numbers and raw CSVs are checked in under `results/` and analyzed
in [`../../design/compile-vs-interpret-analysis.md`](../../design/compile-vs-interpret-analysis.md).

Status: spike / evidence only. Nothing here is verdict-authoritative; the
owner decision (2026-12-17) is a compiled language targeting a locked-down
EVM-style VM with no initial precompiles, and this project sizes that target
and keeps S1/S2/S3/S4 as comparison/differential references only.

## What is measured

| Tier | Implementation | Purpose |
|---|---|---|
| S0 | Plain Rust in `src/native/` | Native baseline for W1/W2/W3 and reference vectors |
| S1 | `src/s1_interp.rs` tree-walking typed-AST interpreter, fuel `const FUEL` | Interpreter baseline + reference semantics for differential tests |
| S2 | `src/s2_vm.rs` typed register bytecode VM, fuel `const FUEL` | Register-VM comparison and compiler differential reference |
| S2b | `src/s2b_vm.rs` + `src/s2b_compiler.rs` 256-bit EVM-style stack VM | Primary candidate: 256-bit words, validated immediate jumps, bounded sparse memory, gas metering, resource profiles; pure bytecode. Optional `precompiles_evidence` variant is labeled separately and excluded from the recommendation |
| S2b_opt | `src/s2b_opt.rs` (peephole pass over validated S2b bytecode) | Fair stack-VM optimization point: fused decoded superinstructions (push+op, push+load/store, load+op, push+load+op, dup+op, swap+store), cached top-of-stack, precomputed per-instruction gas, basic-block gas prepayment with exact slow-path fallback; same locked-down feature set, no precompiles; **gas_used is bit-identical to S2b pure on all measured workloads** |
| S2r | `src/s2r.rs` (+ shared static layout from `s2b_compiler`) | Fair 256-bit register VM: same 256-bit words, gas weights, memory/profile/trap/validator discipline and no precompiles; compiler allocates scalar locals, scalar parameters and expression temporaries to a fixed per-frame register file; arrays and function ABI stay in the same static linear-memory layout |
| S3 | `src/s3_transpile.rs` toy AST -> Rust source (`core_code` unchecked + `core_checked` fuel-injected), rustc cdylib, content-addressed cache, dlopen | Transpile-to-Rust comparison: runtime, compile time, binary size, per-call overhead |
| S4 | `src/s4_jit.rs` optional Cranelift JIT (`--features s4`) | Comparison-only ambient-JIT prototype (production excludes JIT). Supports u8/u32/u64/bool and arrays, rejects u256, no fuel/gas metering |

Workloads (toy language programs in `programs/`):

- **W1** `w1.mbt`: Keccak-f[1600] permutation and SHA3-256 (single permutation
  for messages `<=135` bytes, two for 136). Also `w1_perm(a, n)` for n
  permutations and `w1_sha3_64` chain.
- **W2** `w2.mbt`: secp256k1 field arithmetic on `u32[8]` limbs (shift/subtract
  reduction, `fp_mul`, `fp_inv`), `w2_modmul_chain`, and Jacobian double-and-add
  `w2_scalarmult` on `k*G`.
- **W3** `w3.mbt`: WOTS+-like 10^5 chain of `sha3_256_32` (32-byte hash chain).
- **SLH_proxy** `slh_proxy.mbt`: SLH-DSA-128s-scale static-buffer footprint
  proxy (not a signature implementation or full FIPS 205 encoding) used only
  for memory/stack high-water sizing.

### Toy language (shared by every tier)

- Types: `u8`, `u32`, `u64`, `u256`, `bool`, fixed arrays `T[N]` (`1..=4096`).
- Functions are non-recursive (call graph acyclic); parameters and arrays are
  copy-by-value; arrays pass/return by value; local variables are assignable.
- Arithmetic wraps modulo 2^width. Shifts and rotates mask the amount to the
  low `log2(width)` bits (for `u256`, low 8 bits). `/` and `%` exist for
  `u8/u32/u64` only; division/remainder by zero traps. Array index out of
  bounds traps. `if/else`, `while`, `for i in a..b` (bounds evaluated once),
  `let`, assignment, array element assignment, casts `as`, `rotl`/`rotr`.
- `u256` has no division/remainder. There is no recursion, closure, pointer,
  ambient IO, randomness, or host heap.

Every tier is tested against W1/W2/W3 known vectors, and S1/S2/S2b/S3 are
differentially tested on random programs and hand-computed directed cases.

### Resource profiles (S2b)

Stack depth, call depth, memory cap and gas are parameters of a named
`ResourceProfile`, not VM constants:

| Profile | Stack words/frame | Call frames | Linear memory | Gas limit |
|---|---:|---:|---:|---:|
| `default` (conservative, used by all measurements) | 1,024 | 256 | 64 MiB | 10^15 |
| `researcher-large` (explicit selection) | 65,536 (2 MiB) | 1,024 | 4 GiB | 10^15 |
| Trusted-core hard ceilings | 65,536 | 1,024 | 4 GiB | u64 |

Notes:

- The validator's static stack-height bound is computed against the selected
  profile, and runtime stack/call/memory/gas limits are checked against it.
- Logical memory is sparse 4 KiB zero pages: logical expansion is gas-charged,
  untouched address space is not allocated, and page allocation failure returns
  a resource trap instead of aborting the host. There is no paging/swapping;
  profiles above host RAM must be refused/UNKNOWN by a driver.
- `ExecResult` from `run_with_profile` reports `peak_stack_words`,
  `peak_call_frames`, `peak_memory_bytes` high-water marks. For S2r the same
  `max_stack_words` profile field bounds the per-frame register file, and
  `peak_stack_words` reports max register-file words per frame. Every result CSV
  records `profile=default`; production verdicts/certificates must record the
  complete profile and replay under it, and exceeding any limit is `UNKNOWN`,
  never `HOLDS` (see `design/compile-vs-interpret-analysis.md`).
- The S2b prototype compiler spills source locals/arrays to linear memory, so
  measured operand-stack high-water marks are 4-6 words across W1/W2/W3 and the
  SLH-sized proxy, far below the 1024-word default and 64K-word researcher cap.

### Precompiles

The base S2b opcode set and the default compiled modules contain **no
precompiles** (no Keccak-f, SHA-2, bignum, curve opcodes). Two evidence-only
opcodes (`0xF0 KECCAK_F`, `0xF1 SECP256K1_MULMOD`) exist behind an explicit
`compile_s2b(..., precompiles=true)` switch and `precompiles_allowed=true` module
flag so the spike can cite measured evidence for a possible future proposal.
They are labeled `precompiles_evidence` everywhere and are excluded from the
recommendation. The future proposal process/template is in
[`spec/precompile-proposal-template.md`](spec/precompile-proposal-template.md).
The VM spec is in [`spec/s2b-vm.md`](spec/s2b-vm.md).

The measured precompile-candidate study is in
[`../../design/precompile-candidates.md`](../../design/precompile-candidates.md).
It adds study-gated candidate opcodes and harnesses (`bench cand`) on
`S2b_opt` gas on: scalar width-64 ALU (`L64_ALU`), lane-array vector ops
(`LANE_VEC`), 32-bit limb add/sub-with-carry (`LIMB32_ADDSUB`), widening
64x64 multiply (`MUL64_128`), existing wide `MULMOD` compiler lowering
(`WIDE_MULMOD_OPCODE`), bulk byte copy (`MEMCOPY`), and combined sets, with
the two existing evidence precompiles measured as algorithm-sized upper
bounds. Fair `S2b_opt` still rejects precompile/candidate modules and the
base opcode set is unchanged. Raw evidence is in
`results/precompile_{timings,counters,correctness,environment}.csv`; the
study reported 761/761 correctness checks passing and does not claim a
measured low-level set reaches the Keccak R1 bar (see the design doc for the
full honest verdict and the filled proposal template for the top candidate).

## Reproduce

From `experiments/compile-spike/` (offline flags assume deps are cached; drop
`--offline` on a fresh machine; S4 needs the `s4` feature and Cranelift 0.138.1):

```sh
# Default build/tests (no external crates)
cargo test --release --offline

# Include the optional Cranelift JIT (S4) tests
cargo test --release --offline --features s4

# Full benchmark run (timings, counters, high-water marks, profiles, S3/S4 compile)
cargo run --release --offline --features s4 --bin bench -- bench --out results

# Directed semantic edge cases + precompile bit-exactness
cargo run --release --offline --bin bench -- edge --out results

# Differential test: N random programs x K inputs on S1/S2/S2b/S3
cargo run --release --offline --bin bench -- diff --programs 128 --inputs 5 --out results

# Standalone cold/warm S3 compile measurement (also run by `bench`)
cargo run --release --offline --bin bench -- s3 --out results

# Fair stack-vs-register comparison (fresh same-build base S2b + S2b_opt + S2r):
# timings, counters, native workload checks, profile/trap/gas equivalence
cargo run --release --offline --features s4 --bin bench -- fair --out results

# Fair differential: 128 programs x 5 inputs across S1/S2b/S3-native-transpiled/S2b_opt/S2r
cargo run --release --offline --features s4 --bin bench -- fairdiff --programs 128 --inputs 5 --out results

# Precompile candidate study on S2b_opt (gas on): timings, counters, correctness,
# differential/boundary/trap checks. Study-only candidate opcodes; fair path untouched.
cargo run --release --offline --features s4 --bin bench -- cand --out results
```

`--fast` on `bench` skips the full 10^5 W3 rows. Machine info used for the
checked-in results is in `results/environment.csv` (Apple M5 Pro, 18 cores,
48 GB, macOS arm64, rustc/cargo 1.100.1, release opt-level 3).

## Results files (`results/`)

| File | Contents |
|---|---|
| `timings.csv` | Median/min/max host wall-clock per unit for every tier/workload, with gas-on/off where applicable, gas-mediated vs unchecked, calls per sample, profile, notes. Slow pure-bytecode W3 rows are labeled as n=100 samples; extrapolations are only in the analysis document. |
| `counters.csv` | Steps/fuel/gas, S2 instruction counts, S2b bytecode bytes/static memory, SLH proxy counters, profile column. |
| `high_water_marks.csv` | S2b operand-stack words, call frames and logical-memory byte high-water marks on the default profile, including SLH_proxy. |
| `profiles.csv` | Built-in default and researcher-large profiles plus trusted-core hard ceilings. |
| `s3_compile.csv` | Per-attempt S3 cold rustc compile time (µs), warm cache hit time, source bytes/lines, dylib size. |
| `s4_compile.csv` | Per-attempt Cranelift JIT compile time (µs) when built with `--features s4`. |
| `differential.csv` + `differential_summary.csv` | Raw outcomes for every program/input on S1/S2/S2b/S3 and the summary counts. |
| `directed_equivalence.csv` | 15 directed semantic cases with hand-computed expected outcomes/traps across S1/S2/S2b/S3. |
| `precompile_equivalence.csv` | Evidence-only precompile differential counts/gas vs pure bytecode on randomized + KAT inputs. |
| `environment.csv` | Host/rustc/cargo/time metadata. |
| `fair_timings.csv` | Fresh apples-to-apples stack-base / optimized-stack / 256-bit-register timings on W1_perm, W2_modmul, W2_scalarmult and W3_chain (n=100 sample), same tuned U256/memory/gas/build. |
| `fair_counters.csv` | Bytecode bytes (actual bytes for S2b; encoded-size model for new VMs), static memory, module instruction count, steps, steps/unit, gas, gas/unit and high-water marks for all three fair tiers incl. SLH_proxy. |
| `fair_correctness.csv` | Native vector matches, all-tier agreement, profile validation, optimized-stack exact base-gas checks, researcher-profile execution (all true). |
| `fair_differential.csv` + `fair_differential_summary.csv` | 640-run differential outcomes across S1, S2b, S3 native-transpiled oracle, optimized stack and 256-bit register (0 mismatches, 125 traps, 0 S3 errors). |
| `fair_environment.csv` | Host/toolchain metadata for the fair run. |
| `precompile_timings.csv` | S2b_opt gas-on candidate-study medians/rates/speedups for low-level candidates, combinations and algorithm upper bounds on W1_perm, W2_modmul, W2_scalarmult and W3_chain. |
| `precompile_counters.csv` | Per-candidate/workload bytecode bytes, static memory, instructions, steps, gas, gas/unit and profile high-water marks. |
| `precompile_correctness.csv` | Study correctness rows: workload native matches, profile validations, random/boundary differential checks, scalar ops, VPERM trap/domain tests, OOG/replay and fair-gating checks (761/761 true). |
| `precompile_environment.csv` | Host/toolchain metadata for the precompile candidate study run. |

## Test/evidence coverage in the spike

- `cargo test --release --offline --features s4`: 26 tests covering U256
  parse/shift/rotate/mod arithmetic, W1/W2/W3 vectors on S1/S2/S2b/S3/S4,
  S2b validator rejections and VM limits (gas, memory cap, call depth, stack
  profile bound, ADDMOD/MULMOD), directed edge cases with expected values/traps,
  random precompile equivalence (61 Keccak states incl. KAT SHA3-256("abc") and
  156 fp_mul pairs, 0 mismatches), a 24-program × 3-input differential smoke
  test, optimized-stack/register native vectors and gas equality, low-gas
  OutOfGas/trap parity, fair workload + 4×2 differential smoke tests, and the
  precompile-candidate study correctness/trap/differential tests.
- Last fair comparison run: fresh same-build S2b/S2b_opt/S2r timings and
  counters in `results/fair_*.csv`; workload vectors match native on all three
  tiers, S2b_opt `gas_used` equals S2b pure exactly on all measured workloads,
  and both new VMs validate under default and researcher-large profiles.
- Fair differential run: 128 programs × 5 inputs = **640 runs** across S1, S2b,
  S3 native-transpiled Rust, S2b_opt and S2r: **125 traps, 0 mismatches, 0 S3
  errors** (`results/fair_differential_summary.csv`).
- Last full differential run: 128 programs × 5 inputs = **640 runs**, 125 trap
  outcomes, **0 mismatches**, 0 S3 compile errors (see
  `results/differential_summary.csv` and raw outcomes in
  `results/differential.csv`).
- Directed cases: 15 cases (shift/rotate widths, u256 parse/wrap/casts,
  Keccak fold regression, array copy/call staging, short-circuit both paths,
  division/casts, nested scalar calls, loops/mutations, five trap classes) all
  match expected outcomes on S1/S2/S2b/S3.
- Precompile evidence: 61 Keccak-f states + SHA3-256("abc") KAT (0 mismatches vs
  pure bytecode/native), 156 fp_mul pairs (0 mismatches); gas per op pure vs
  precompile as reported in `precompile_equivalence.csv` (arbitrary prototype
  gas constants, not a design proposal).

## Intentionally not measured / limitations

- **S2b full pure-bytecode 10^5 W3 chain**: measured at n=100 and extrapolated
  in the analysis document (per-hash cost is loop-independent; ~100 s projected
  at prototype throughput). Full 10^5 was measured for S0, S3 (checked and
  unchecked), S4, and the precompile evidence variant only.
- **Ed25519/Ristretto scalar multiplication**: not implemented in the toy
  language; the 8000-config Schnorr job model uses measured secp256k1 scalar
  multiplication as a labeled proxy, with the curve difference stated.
- **SLH-DSA**: no signature implementation; `slh_proxy.mbt` is an SLH-DSA-128s-scale
  footprint proxy (FORS-scale 2912 B array, two 1974 B HT-scale arrays, plus
  pk/sk/WOTS/working/tree buffers; it is not a full FIPS 205 encoding). Hash-call
  wall-clock estimates use measured SHA3-256 per-hash costs from W1/W3 and are
  labeled proxies for SHAKE256/SHA-256 calls and multi-block hashing.
- **S4 JIT** is a comparison-only subset: no u256, no fuel/gas metering, uses
  host LLVM-free Cranelift codegen (speed opt), and runs in-process with host
  privileges. It is not a candidate for production.
- **S2b compiler** uses one static frame region per function (legal because toy
  functions are non-recursive) and no bytecode manifest/version/hash verifier
  yet; production M5 must add per-frame memory/call discipline, manifests,
  hashes and gas-schedule gating. Gas weights are placeholder prototype values,
  not calibrated cycle costs.
- **Resource profiles**: the Rust API implements both built-in profiles and
  hard ceilings; there is no `--mem/--stack/--frames` CLI in this spike (the
  production CLI must expose and record them). Sparse memory allocates touched
  4 KiB pages fallibly; no paging/swapping and no OS-memory-aware refusal logic
  beyond the 4 GiB hard ceiling.
- **Precompile gas constants** (200 / 60) are arbitrary spike values, not
  derived; the precompile template requires a derivation or equality to
  reference bytecode gas before adoption.
- **Fair VMs are prototype instruction-stream designs:** S2b_opt and S2r
  validate decoded instruction streams and compute bytecode size with an
  explicit encoded-size model (opcode family encodes sub-op/immediate width;
  register operands 1 byte when <=256 registers else 2); no standalone
  byte-stream encoder/decoder is implemented yet. S2b_opt's superinstructions
  assume an expanded opcode table for fused operations; register semantics are
  not covered by the stack-height analysis (the compiler's allocator/ABI setup
  is trusted, while the verifier checks register bounds, call/return ABI, jump
  targets, reachability and gas metadata).
- Existing repo files outside the spike were modified only by updating
  `design/compile-vs-interpret-analysis.md`; the shared U256/memory/gas helpers
  were tuned for the fair comparison.

## Layout

```
experiments/compile-spike/
  Cargo.toml            standalone workspace, optional `s4` feature
  src/lang/             U256, lexer, parser, AST, checker
  src/native/           S0 baselines
  src/s1_interp.rs      S1
  src/s2_vm.rs          S2
  src/s2b_vm.rs         S2b VM, validator, memory, resource profiles
  src/s2b_compiler.rs   toy AST -> S2b bytecode + shared static layout pass
  src/s2b_opt.rs        optimized 256-bit stack VM (peephole superinstructions, cached top, block gas)
  src/s2r.rs            256-bit register VM (compiler register allocation, verifier, interpreter)
  src/fair.rs           fair stack-vs-register benchmark/correctness/differential harness
  src/precompile_study.rs precompile candidate study compiler/variants/correctness/benchmark harness
  src/keccak_opt_study.rs Keccak lane-vector headroom tiers (interpreter/decode/program) harness
  programs/study/       study-gated candidate workload variants (lane-vec Keccak, limb32/mul64 W2)
  src/s3_transpile.rs   S3 Rust generation, rustc cdylib, cache, FFI
  src/s4_jit.rs         S4 Cranelift JIT prototype (`--features s4`)
  src/diffgen.rs        random typed program generator + differential harness
  src/edge.rs           directed edge cases, precompile equivalence, validator tests
  src/bin/bench.rs      benchmark/diff/edge/s3/kopt CLI
  scripts/aggregate_kopt.py  per-campaign aggregation for the Keccak headroom study
  programs/             W1, W2, W3, slh_proxy toy programs
  spec/                 S2b VM specification and precompile proposal template
  results/              raw CSV evidence
```

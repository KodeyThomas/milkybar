# Compilation vs interpretation: measured analysis for the Milkybar implementation tier

Date: 2026-12-17
Status: MILK-15 sizing spike — evidence for the decided compiled direction, not the final yellow paper.
Owner decision (2026-12-17): the implementation tier is a **compiled language targeting a locked-down EVM-style 256-bit stack VM with zero initial precompiles**. This document therefore sizes that target (opcode-set cost, pure-bytecode Keccak/curve baselines, metering overhead, memory/stack high-water marks) and keeps the AST interpreter, register VM, transpile-to-Rust and JIT tiers as measurement/differential references only.

Raw evidence, code, and exact reproduction commands live in
[`experiments/compile-spike/`](../experiments/compile-spike/). The S2b VM
specification is in
[`experiments/compile-spike/spec/s2b-vm.md`](../experiments/compile-spike/spec/s2b-vm.md),
and the future precompile proposal process is in
[`experiments/compile-spike/spec/precompile-proposal-template.md`](../experiments/compile-spike/spec/precompile-proposal-template.md).

## 1. Bottom line

- **Fair stack-vs-register update (new separate PR; §4.8):** a controlled same-build comparison with the same locked-down 256-bit feature set, same tuned 4×u64 word core, same gas weights/memory/profiles/validator discipline and zero precompiles shows that **both optimized VMs still miss the north-star targets by a wide margin**. Fresh same-build numbers (gas on, default profile): optimized stack (peephole superinstructions + cached top-of-stack + basic-block gas prepayment) reaches **1,338 Keccak-f perms/s, 32.4k modmuls/s, 85.4 ms/scalarmult and 1,325 hashes/s** (~75.5 s extrapolated for a 10^5 hash chain); the 256-bit register VM (scalar register allocation + same shared core) reaches **1,586 perms/s, 38.8k modmuls/s, 70.6 ms/scalarmult and 1,579 hashes/s** (~63.3 s extrapolated). Against ≥10^5 perms/s and ≥10^6 modmuls/s, optimized stack is **~75× / ~31× short** and register is **~63× / ~26× short**. Register is only **1.18–1.21× faster than optimized stack** (1.46–1.85× vs the fresh same-build base), while using 40–46% more bytecode than optimized stack on W1/W2/W3 and a much larger trusted register allocator (compiler ~694 LOC vs ~325 optimizer LOC; verifier ~148 vs ~194 LOC). Optimized stack preserves the baseline gas total exactly on every measured workload (`gas_used` bit-identical), and both new tiers passed a 128×5 = 640-run differential against S1/S2b/S3-native-transpiled code with 0 mismatches and 125 traps. **Recommendation from the fair comparison:** keep the optimized stack VM as the near-term pure-bytecode shape (register's ~18–20% throughput edge does not justify its bytecode/compiler/verifier/register-file cost, and neither shape comes close to the targets); if ≥10^5 perms/s and ≥10^6 modmuls/s are hard gates, escalate for an architecture decision on out-of-current-scope metered JIT/native specialization, width-specialized opcodes, future precompiles under the adversarial template, or target revision. See §4.8 and the updated decision section §10.
- **Native compilation shows the large raw-throughput win; the EVM-style stack prototype as written does not yet beat the AST interpreter.** On one-block SHA3-256 (one Keccak-f[1600] permutation), metered/compiled S3 reaches 1.49M hashes/s checked (4.07M/s unchecked) versus 4.0k/s for the S1 AST interpreter and 9.1k/s for the S2 typed-register interpreter. On 256-bit secp256k1 field multiplication, S3 checked reaches 19.6M modmuls/s versus 82k/s (S1) and 204k/s (S2). **However, the S2b pure-bytecode stack VM prototype is 4.1–5.3× slower than S1 on every workload (e.g., 757 vs 4,000 one-block SHA3/s; 19.9k vs 82k modmuls/s) and ~1,000–2,600× slower than S3 checked.** The naive stack VM's compiler round-trips locals/arrays through memory and emits ~216k VM instructions per Keccak-f permutation, so its 256-bit generic-word interpreter overhead outweighs AST dispatch savings. Compilation is the right direction, but the M5 VM/compiler must be optimized substantially.
- **The S2b prototype is far below the north-star sizing targets.** With gas on it measures **927 Keccak-f perms/s** (757/s for one-block SHA3-256) and **19.9k field modmuls/s**; north-star §1.5/§8 targets are ≥10^5 perms/s and ≥10^6 modmuls/s on one core. The prototype is roughly **108× short on permutations** and **50× short on field multiplications**. S2 register VM (9.2k/204k) also misses both targets (11×/5× short), while S3 checked exceeds them by ~23×/20× and S4 by ~5.6×/10.4×, showing machine headroom exists but a naive interpreter/compiler does not capture it.
- **Stack vs typed-register VM:** the S2b stack prototype is ~10–12× slower than the S2 typed-register prototype on the same workloads. The comparison is not isolated to stack vs register alone: S2b also uses 256-bit words for all arithmetic, memory-backed locals/spills, gas metering and a deliberately simple compiler, while S2 uses width-typed instructions. The evidence makes the stack/register performance gap a real risk to track in M5, not a controlled natural-register measurement.
- **Resource defaults are comfortably above measured needs for these workloads.** On the default profile, peak operand stack was 4–6 words (limit 1,024), peak call frames 2–4 (limit 256) and peak logical memory 2,624–10,752 bytes (limit 64 MiB). The SLH-DSA-128s-sized static-buffer footprint proxy used 10,752 B of memory, 4 stack words, 2 call frames and 632,957 gas steps. The compiler spills source locals/arrays to linear memory, so stack depth does not grow with source complexity. Named profiles remain necessary: researchers need explicit larger limits (`researcher-large`: 65,536 stack words/frame, 1,024 frames, 4 GiB memory), with the profile recorded and replayed in every verdict/certificate.
- **Gas/fuel metering is cheap relative to the performance gaps.** S1 fuel overhead is ~2–7%; S2 fuel is within measurement noise (~±5%); S2b gas overhead is ~5–13% on the long workloads (with noisier short rows). S3's loop/function-entry fuel checks cost 1.06–3.11× depending on workload. Metering must stay deterministic and profile-recorded; exhaustion/traps map to `UNKNOWN`, never `HOLDS`.
- **S2b's base opcode set expresses all workloads with zero precompiles.** Evidence-only precompile opcodes (explicitly excluded from the recommendation) are bit-exact against pure bytecode/native (61 Keccak states incl. SHA3-256("abc") KAT, 156 fp_mul pairs, 0 mismatches) and show a large but future-process-gated upside: ~499× wall-clock and ~535× gas for one Keccak-f permutation, ~74×/~67× for a field multiplication, ~6.8×/~6.7× for scalar multiplication, and ~63×/~70× for the W3 chain.
- **S3 and S4 are comparison-only, not production candidates.** S3 compiles untrusted source via a `rustc` subprocess + `dlopen` (232–321 ms cold for these tiny programs, 440–442 KiB dylib, 131–310 µs warm cache-hit including hash+dlopen) and has a much larger trust/sandboxing surface. S4 compiles in-process with Cranelift (1.12–3.54 ms) and is fast, but runs unmetered host-native code, rejects `u256`, and has no fuel/gas or profile semantics. The prototype S2b VM + compiler is ~2.1k lines and has no runtime code generation.

**Recommendation:** keep the owner-decided compiled 256-bit stack VM with zero initial precompiles, treat S1/S2/S3/S4 as differential/reference benchmarks, and make optimized pure-bytecode throughput the M5 gate. Before shipping, re-run W1/W2/W3 on the production VM/compiler; if the optimized stack VM still misses the ≥10^5 perms/s and ≥10^6 modmuls/s targets (or cannot even beat S1), the measured headroom in S3/S4 says to optimize compiler/opcode lowering and gas implementation first, and only then evaluate one-at-a-time future precompile proposals under the checked-in adversarial template. Do not ship S3 or S4 as the implementation tier. **Updated by §4.8:** the controlled optimized-stack vs 256-bit-register comparison still misses both targets by 26–75×; retain optimized stack as the near-term pure-bytecode shape, and if targets are hard gates escalate the architecture decision (metered native/JIT specialization, width-specialized/extended opcodes, future precompiles under the template, or target revision).

## 2. Question, scope, and governing decisions

The original MILK-15 question was whether the implementation tier should be compiled rather than interpreted. The owner has since decided the direction: a compiled language targeting a locked-down EVM-style VM with no initial precompiles. The spike therefore answers both the historical comparison and the sizing question:

| Item | Decision reflected in this spike |
|---|---|
| Direction | Compiled language → locked-down 256-bit EVM-style stack VM (S2b); production does not interpret, transpile to Rust, or JIT |
| Precompiles | **None initially.** All workloads must be expressible in the base opcode set. Evidence-only `0xF0 KECCAK_F` / `0xF1 SECP256K1_MULMOD` variants exist behind an explicit compile/validator switch and are excluded from the recommendation |
| Basic arithmetic | `ADD/SUB/MUL/DIV/MOD`, `ADDMOD/MULMOD`, bitwise/shift/rotate, comparisons, memory load/store, validated jumps, calls/returns/trap. `ADDMOD/MULMOD` are ordinary EVM-style word arithmetic, not crypto precompiles |
| VM shape | Pure stack machine with no program-addressable registers, no general heap/pointers/ambient IO; 256-bit words; sparse bounded linear memory; compiler spills locals/arrays to memory |
| Resource limits | Named `ResourceProfile` parameters (stack depth, call depth, memory cap, gas), profile recorded in every verdict/certificate and replayed identically; exceeding any limit or gas is a trap mapped to `UNKNOWN`, never `HOLDS` |
| Comparison tiers | S1 AST interpreter with fuel, S2 typed-register VM with fuel, S3 transpile-to-Rust (unchecked/checked), S4 optional Cranelift JIT — reference/differential only |

The toy language implemented for the spike has `u8/u32/u64/u256/bool` and fixed arrays `T[N]` (1..=4096), non-recursive functions, copy-by-value arrays, wrapping arithmetic, masked shift/rotate amounts, `/`/`%` only for `u8/u32/u64` (divide-by-zero traps), bounds-checked indexing (OOB traps), `if/while/for`, casts, `rotl/rotr`. There are no macros, closures, pointers, heap, IO, clocks or randomness.

## 3. Methodology and reproducibility

### 3.1 Machine and build

| Property | Value (from `experiments/compile-spike/results/environment.csv`) |
|---|---|
| Machine | Apple M5 Pro, 18 cores, 48 GiB RAM (51,539,607,552 bytes) |
| OS / arch | macOS, arm64 |
| Toolchain | rustc 1.100.1 (`20ddd0171`, 2026-11-25), cargo 1.100.1 (`3acc79c0c`, 2026-11-05) |
| Build | Cargo release profile (`opt-level = 3`), single-threaded benchmark process, no CPU pinning or turbo control |
| Optional JIT | Cranelift 0.138.1 crates cached locally, built with `--features s4`; default build has zero external dependencies |
| Spike package | `experiments/compile-spike/` standalone `[workspace]`; no root workspace manifest change |

Timings are host wall-clock with `std::time::Instant`, one calibration call to choose the call count, warmup calls, repeated samples, and median/min/max recorded. Most rows target ~20 ms per sample (slow scalar multiplication or full 10^5 W3 rows target 50–100 ms), with calls capped at 20,000. Rows under 100 ms use 2 warmups and 7 repeats; 100 ms–1 s use 1 warmup and 3 repeats; over 1 s use 1 warmup and 2 repeats. The raw CSV records `calls_per_sample`, `repeats`, `median_sample_ns`, `min_sample_ns`, `max_sample_ns`, and `profile=default` for every row.

**Spread and noise.** Across all 73 timing rows of the original run, the median `(max-min)/median` spread is 5.7%; across the 12 fresh fair-comparison rows (`results/fair_timings.csv`) the median spread is 1.0% and the maximum 4.0%. The largest original spreads are the sub-microsecond S0 call-overhead row (82% around 6.5 ns), a short S3 SHA3 row (69%), S4 call-overhead (53%), and a short S2b SHA3 row (35%); many main workload rows are under 10–15%. Slower rows have fewer repeats. Conclusions below rely on order-of-magnitude gaps far larger than these spreads, and the rounded numbers here are medians from `results/timings.csv` or `results/fair_timings.csv` respectively (CSVs have full precision).

**Fair comparison build note.** The fair comparison (`src/s2b_opt.rs`, `src/s2r.rs`, `src/fair.rs`, results `fair_*.csv`) was built in the same release build on the same machine after tuning the shared `lang/u256.rs` core (fixed 4×u64 limbs, unrolled add/sub/shifts, low-limb fast path for multiply). To keep the ablation apples-to-apples, the fair harness re-benchmarks base S2b in that same build; e.g. fresh base S2b W1_perm is 1,020 perms/s versus 927 in the historical `timings.csv`, and all ratios in §4.8 use the fresh same-build base. The merged baseline results files outside `fair_*.csv` are retained unchanged as historical evidence.

### 3.2 Workloads

Programs are in `experiments/compile-spike/programs/`; native baselines in `src/native/`.

| Workload | Program / unit measured | Notes |
|---|---|---|
| **W1_perm** | `w1.mbt`, `w1_perm(a, 5)` per Keccak-f[1600] permutation | 24 rounds; all 25 lanes; `u64` arithmetic in toy code |
| **W1_sha3_abc** | `w1.mbt`, `sha3_256("abc", len=3)` per hash | One block / one 24-round Keccak-f permutation; same code path as a 64-byte message (one block) |
| **W1_call_n0** | `w1_perm(a, 0)` per call | Zero-permutation call / FFI / gas overhead |
| **W2_modmul** | `w2.mbt`, `w2_modmul_chain(p-1, p-1, 10)` per field multiplication | secp256k1 field `p = 2^256 - 2^32 - 977`, 8×`u32` limbs, shift/subtract reduction |
| **W2_scalarmult** | `w2.mbt`, `w2_scalarmult(k=0xdeadbeef, Gx, Gy)` per multiplication | Full Jacobian double-and-add loop over 256 bit positions + final inversion; not constant-time |
| **W3_chain** | `w3.mbt`, `w3_chain(seed, n)` per hash | SHA3-256 of 32 bytes, one Keccak-f permutation; full `n=100000` measured for S0/S3/S4/evidence-precompile; `n=100` sample for slow pure interpreter rows |
| **SLH_proxy** | `slh_proxy.mbt`, `seed=0` | **Footprint proxy only** (not a signature): FIPS 205 SLH-DSA-128s-sized static buffers, touches every byte; used only for memory/stack/call/gas sizing |

`W3_chain` pure S1/S2/S2b rows are sampled at n=100 and extrapolated per hash in §7 (the chain loop cost is independent of `n`); all full-100k claims in this document are marked measured vs extrapolated. `W1_sha3_abc` is one block; the hardware/native numbers are from plain Rust mirrors, not optimized crypto libraries.

### 3.3 Semantics, equivalence, and tests

- **Differential:** 128 seeded random typed programs × 5 inputs = **640 runs** across S1, S2, S2b (pure) and S3: **125 traps**, **0 mismatches**, 0 S3 compile/load errors (`results/differential.csv`, `results/differential_summary.csv`). The generator cycles trap-prone modes (divide by zero, OOB reads/writes, etc.).
- **Directed edge cases:** 15 hand-computed cases with expected values or expected traps (shift/rotate width masking, full-width u256 parse/wrap/casts, Keccak fold regression, arrays/calls copy semantics, short-circuit paths, division/casts, nested scalar calls, loops/mutations, five trap classes) all match across S1/S2/S2b/S3 (`results/directed_equivalence.csv`, all `ok=true`).
- **Precompile differential:** 61 Keccak-f states including SHA3-256("abc") KAT and 156 secp256k1 `fp_mul` pairs, **0 mismatches** between evidence-precompile opcodes and pure bytecode/native (`results/precompile_equivalence.csv`).
- **Fair stack-vs-register differential:** 128 seeded programs × 5 inputs = **640 runs** across S1, S2b base, S3 native-transpiled Rust (native oracle), optimized stack S2b_opt and 256-bit register S2r: **125 traps, 0 mismatches, 0 S3 errors** (`results/fair_differential.csv`, `fair_differential_summary.csv`). Workload outputs match native on all three fair tiers (W1 perm/sha3, W2 modmul/scalarmult, W3 chain), SLH_proxy agrees across tiers (footprint proxy, not a signature), optimized-stack `gas_used` equals base S2b exactly on all six measured workloads, and all three tiers validate and execute under default and researcher-large profiles (`results/fair_correctness.csv`, 43 checks all true).
- **Unit tests:** 23 tests under `cargo test --release --offline --features s4`, covering U256 shifts/rotates/mod arithmetic, W1/W2/W3 vectors on S1/S2/S2b/S3/S4, validator rejections, gas/memory/call/stack profile limits, ADDMOD/MULMOD, directed cases, precompile equivalence, a 24×3 differential smoke test, optimized-stack/register native vectors and gas equality, 23-point low-gas OutOfGas/trap parity for the optimized stack, register exact-gas-limit/trap/profile/validator-tamper guards, and fair workload + 4×2 differential smoke tests. S4 has its own vector tests and is not part of the random differential because it rejects `u256` and has no fuel/gas.
- **Limit of equivalence evidence:** matching values/traps on 640 random + 15 directed programs is strong regression evidence, not a proof of compiler correctness or of gas equivalence across tiers. Each tier has its own fuel/gas units (S1 AST nodes, S2 fuel, S2b gas schedule, S3 loop/function ticks), so step counts are not comparable across tiers; only values/traps are compared cross-tier.

### 3.4 Reproduce

From `experiments/compile-spike/`:

```sh
cargo test --release --offline
cargo test --release --offline --features s4
cargo run --release --offline --features s4 --bin bench -- bench --out results
cargo run --release --offline --bin bench -- edge --out results
cargo run --release --offline --bin bench -- diff --programs 128 --inputs 5 --out results
# Fair same-build stack-vs-register comparison and differential
cargo run --release --offline --features s4 --bin bench -- fair --out results
cargo run --release --offline --features s4 --bin bench -- fairdiff --programs 128 --inputs 5 --out results
```

The S3 compile measurement invokes `rustc` directly on generated standalone crates (no network); the warm-cache row includes content hash + `dlopen`, while cold compile is a fresh directory with no cache. The `--features s4` build needs Cranelift 0.138.1 in the local cargo cache; without it the default spike builds/tests everything except S4.

## 4. Measured tier throughput

### 4.1 Headline comparison (metering on / checked path unless noted)

| Tier | Mode | W1_perm perms/s | W2_modmul modmuls/s | W2_scalarmult ms/mult | W3 full-10^5 perms/s | Notes |
|---|---|---:|---:|---:|---:|---|
| S0 native Rust | none | 6,502,708 | 23,413,605 | 0.0877 | 6,933,997 | Plain Rust mirrors, no host crypto libraries |
| S1 AST interpreter | fuel on | 4,036 | 82,382 | 32.18 | 4,037 (n=100 sample) | Tree-walking interpreter |
| S2 typed-register VM | fuel on | 9,248 | 203,606 | 14.02 | 9,664 (n=100 sample) | Typed 64-bit register instructions |
| S2b stack VM, pure bytecode | gas on | **927** | **19,939** | **150.54** | **914 (n=100 sample)** | Primary target; zero precompiles |
| S2b stack VM, precompiles evidence | gas on | 462,631 | 1,474,058 | 22.12 | 57,649 | **EVIDENCE ONLY, excluded from design** |
| S3 transpile to Rust | fuel checked | 2,287,552 | 19,569,483 | 0.1149 | 2,350,341 | rustc cdylib + dlopen |
| S3 transpile to Rust | unchecked | 6,508,219 | 20,800,775 | 0.1047 | 7,313,225 | No fuel checks |
| S4 Cranelift JIT | none (no metering) | 563,045 | 10,398,551 | 0.3037 | 547,568 | Comparison only; no u256/fuel/gas |

Raw per-workload tables follow. Each value is median ns/unit; ops/s is the reciprocal. `off` disables fuel/gas, `on` enables it; `precompiles_evidence` is explicitly separated from `pure`.

### 4.2 W1_perm (n=5, per permutation)

| Tier | Variant | Gas/fuel | ns/perm | perms/s |
|---|---|---|---:|---:|
| S0_native | standard | none | 153.78 | 6,502,708 |
| S1_ast | standard | off | 240,290 | 4,161.7 |
| S1_ast | standard | on | 247,780 | 4,035.8 |
| S2_bytecode | standard | off | 113,410 | 8,817.5 |
| S2_bytecode | standard | on | 108,130 | 9,248.0 |
| S2b_stack_vm | pure | off | 1,020,000 | 980.0 |
| S2b_stack_vm | pure | on | 1,079,000 | 926.9 |
| S2b_stack_vm | precompiles_evidence | off | 1,870 | 535,633.7 |
| S2b_stack_vm | precompiles_evidence | on | 2,160 | 462,630.7 |
| S3_transpile | standard | off | 153.65 | 6,508,219 |
| S3_transpile | standard | on | 437.15 | 2,287,552 |
| S4_cranelift_jit | standard | none | 1,780 | 563,045 |

### 4.3 W1_sha3_abc (one-block SHA3-256, per hash)

| Tier | Variant | Gas/fuel | ns/hash | hashes/s |
|---|---|---|---:|---:|
| S0_native | standard | none | 146.01 | 6,848,825 |
| S1_ast | standard | off | 245,570 | 4,072.2 |
| S1_ast | standard | on | 250,010 | 3,999.8 |
| S2_bytecode | standard | off | 108,180 | 9,244.2 |
| S2_bytecode | standard | on | 109,380 | 9,142.2 |
| S2b_stack_vm | pure | off | 1,050,000 | 952.0 |
| S2b_stack_vm | pure | on | 1,321,000 | 757.2 |
| S2b_stack_vm | precompiles_evidence | off | 37,950 | 26,351.2 |
| S2b_stack_vm | precompiles_evidence | on | 49,110 | 20,361.6 |
| S3_transpile | standard | off | 245.78 | 4,068,670 |
| S3_transpile | standard | on | 670.93 | 1,490,475 |
| S4_cranelift_jit | standard | none | 2,590 | 385,628 |

The S2b pure `on` row here has a 35% max-min spread (and is about 1.26× its off median); do not over-read the gas-overhead percentage from this short row. Across repeated benchmark runs the S2b pure SHA3 gas overhead was in the roughly 5–25% range, consistent with the other S2b long-row overheads.

### 4.4 W2_modmul (n=10, per field multiplication)

| Tier | Variant | Gas/fuel | ns/modmul | modmuls/s |
|---|---|---|---:|---:|
| S0_native | standard | none | 42.71 | 23,413,605 |
| S1_ast | standard | off | 11,800 | 84,727.1 |
| S1_ast | standard | on | 12,140 | 82,381.9 |
| S2_bytecode | standard | off | 5,040 | 198,603.9 |
| S2_bytecode | standard | on | 4,910 | 203,606.1 |
| S2b_stack_vm | pure | off | 47,950 | 20,853.1 |
| S2b_stack_vm | pure | on | 50,150 | 19,939.4 |
| S2b_stack_vm | precompiles_evidence | off | 659.40 | 1,516,529.5 |
| S2b_stack_vm | precompiles_evidence | on | 678.40 | 1,474,058.4 |
| S3_transpile | standard | off | 48.08 | 20,800,775 |
| S3_transpile | standard | on | 51.10 | 19,569,483 |
| S4_cranelift_jit | standard | none | 96.17 | 10,398,551 |

### 4.5 W2_scalarmult (secp256k1 G·0xdeadbeef, per scalar multiplication)

| Tier | Variant | Gas/fuel | ns/scalar-mult | scalar-mults/s |
|---|---|---|---:|---:|
| S0_native | standard | none | 87,660 | 11,407.7 |
| S1_ast | standard | off | 30,650,000 | 32.6 |
| S1_ast | standard | on | 32,175,000 | 31.1 |
| S2_bytecode | standard | off | 13,718,000 | 72.9 |
| S2_bytecode | standard | on | 14,017,000 | 71.3 |
| S2b_stack_vm | pure | off | 133,063,000 | 7.5 |
| S2b_stack_vm | pure | on | 150,542,000 | 6.6 |
| S2b_stack_vm | precompiles_evidence | off | 20,509,000 | 48.8 |
| S2b_stack_vm | precompiles_evidence | on | 22,123,000 | 45.2 |
| S3_transpile | standard | off | 104,700 | 9,551.1 |
| S3_transpile | standard | on | 114,850 | 8,706.7 |
| S4_cranelift_jit | standard | none | 303,650 | 3,293.3 |

The scalar multiplication is a 256-iteration Jacobian double-and-add in toy code with a fixed inversion; it is deliberately simple, not constant-time, and not an optimized production secp256k1 implementation. It is a controlled workload and a proxy for curve-scalar work, not an Ed25519/Ristretto implementation.

### 4.6 W3_chain (per hash; sample n=100 and full n=100,000)

| Tier | Variant | Param | Gas/fuel | ns/hash | hashes/s |
|---|---|---|---:|---:|---:|
| S0_native | standard | n=100 | none | 146.11 | 6,844,347 |
| S0_native | standard | n=100,000 | none | 144.22 | 6,933,997 |
| S1_ast | standard | n=100 | off | 231,310 | 4,323.2 |
| S1_ast | standard | n=100 | on | 247,690 | 4,037.3 |
| S2_bytecode | standard | n=100 | off | 104,520 | 9,567.5 |
| S2_bytecode | standard | n=100 | on | 103,480 | 9,663.5 |
| S2b_stack_vm | pure | n=100 | off | 1,014,000 | 985.9 |
| S2b_stack_vm | pure | n=100 | on | 1,095,000 | 913.6 |
| S2b_stack_vm | precompiles_evidence | n=100 | off | 14,730 | 67,898.3 |
| S2b_stack_vm | precompiles_evidence | n=100 | on | 17,180 | 58,202.6 |
| S2b_stack_vm | precompiles_evidence | n=100,000 | off | 14,700 | 68,010.3 |
| S2b_stack_vm | precompiles_evidence | n=100,000 | on | 17,350 | 57,648.9 |
| S3_transpile | standard | n=100 | off | 136.58 | 7,321,721 |
| S3_transpile | standard | n=100 | on | 425.94 | 2,347,743 |
| S3_transpile | standard | n=100,000 | off | 136.74 | 7,313,225 |
| S3_transpile | standard | n=100,000 | on | 425.47 | 2,350,341 |
| S4_cranelift_jit | standard | n=100 | none | 1,790 | 557,251 |
| S4_cranelift_jit | standard | n=100,000 | none | 1,830 | 547,568 |

Full 10^5 chain wall-clock time from the measured full rows: S0 14.42 ms; S3 unchecked 13.67 ms; S3 checked 42.55 ms; S4 182.63 ms; S2b evidence-precompile gas on 1.73 s, off 1.47 s. Extrapolated from the measured n=100 sample for pure rows: S1 24.77 s, S2 10.35 s, S2b pure gas on 109.5 s (gas off ~101.4 s). The full 10^5 pure interpreter rows were intentionally not run (sample n=100); all other full-10^5 entries in that sentence are measured.

### 4.7 Ratios and metering overhead

Checked/metered S3 relative to other metered tiers (same workload, gas/fuel on, W3 also n=100 sample): S3 checked is **567×** S1 and **247×** S2 on W1_perm, **373×** S1 and **163×** S2 on W1_sha3, **238×** S1 and **96×** S2 on W2_modmul, **280×** S1 and **122×** S2 on W2_scalarmult, and **582×** S1 and **243×** S2 on W3. **S2b pure is 4.1–5.3× slower than S1** (W1_perm 4.36×, W1_sha3 5.29×, W2_modmul 4.13×, W2_scalarmult 4.68×, W3 4.42×), **9.98–12.07× slower than S2**, and **981–2,570× slower than S3 checked** (W2_modmul lowest, W3 highest). S2 register VM is ~2.3–2.5× faster than S1 (W1 2.29×, sha3 2.29×, modmul 2.47×, scalarmult 2.30×, W3 2.39×).

| Workload | S1 fuel overhead (off→on) | S2 fuel overhead (off→on) | S2b pure gas overhead (off→on) | S3 checked vs unchecked |
|---|---:|---:|---:|---:|
| W1_perm | +3.1% | −4.7% (noise) | +5.7% | +184.5% (2.85×) |
| W1_sha3_abc | +1.8% | +1.1% | +25.7%* | +173.0% (2.73×) |
| W2_modmul | +2.8% | −2.5% (noise) | +4.6% | +6.3% (1.06×) |
| W2_scalarmult | +5.0% | +2.2% | +13.1% | +9.7% (1.10×) |
| W3 n=100 | +7.1% | −1.0% (noise) | +7.9% | +211.9% (3.12×) |
| W3 n=100,000 | not measured full | not measured full | not measured full | +211.2% (3.11×) |

`*` Short S2b SHA3 row with 35% spread; repeated runs were in the 5–25% range. S2b evidence-precompile gas overhead was +15.8% (W1_perm), +29.4% (W1_sha3), +2.9% (W2_modmul), +7.9% (W2_scalarmult), +16.7% (W3 n=100), +18.0% (W3 full).

Interpretation: S1's per-expression fuel is low overhead; S2's fuel is effectively free relative to noise; S2b's gas metering costs a few percent to low-teens on substantial workloads; S3's loop-back-edge/function-entry fuel checks are much heavier on loop-dense Keccak code (2.7–3.1× on W1/W3) but small on modmul/scalarmult (6–10%). The gas/fuel unit definitions are tier-local; the ratios measure overhead, not equivalent gas amounts.

### 4.8 Fair optimized stack vs 256-bit register comparison (new separate PR)

This comparison was requested as a controlled follow-up on a new branch from current main; it does not modify or reuse the merged PR #14 branch. All new code is standalone under `experiments/compile-spike/` with raw evidence in `results/fair_*.csv`.

#### 4.8.1 Fairness contract: same feature set, same core, matched budget

Both new VMs implement the **same locked-down feature set** as S2b: fixed 256-bit words, explicit GAS metering, sparse bounded linear memory, named `ResourceProfile`s (default 1,024 stack/register words, 256 frames, 64 MiB; researcher-large 65,536 / 1,024 / 4 GiB; hard ceilings unchanged), validated immediate jumps, deterministic trap/OutOfGas semantics, and **no precompiles** (precompile opcodes are rejected in both new VMs). Neither VM uses native code, JIT, `rustc`, ambient IO or host allocation beyond the sparse-page/profile discipline.

Fresh same-build measurements use one shared core for all three fair tiers: the tuned `lang/u256.rs` (4×u64 limbs, unrolled add/sub/bitwise/shifts, low-limb fast path for multiply), shared sparse `Memory`, shared `ResourceProfile`s, shared trap enum, shared gas weights per semantic operation (`ADD`-class 3, `MUL/DIV/MOD` 5, `ADDMOD/MULMOD` 8, memory 3 + expansion, `PUSH`/`CONST` 2 for zero/3 otherwise, `JUMP` 8, `JUMPI` 10, `CALL` 10, `RET` 5, `TRAP` 0), and shared basic-block gas-prepayment state machine. Base S2b is compiled and timed in the same binary; ratios below use that fresh base, not the historical pre-U256-tuning rows.

What each VM gets (documented optimization budget):

- **(A) Optimized stack VM (`src/s2b_opt.rs`):** peephole pass over validated S2b bytecode fusing adjacent operations into decoded superinstructions: `PUSH + binop`, `PUSH + unop`, `PUSH addr + load`, `PUSH addr + store`, `load + binop`, `PUSH addr + load + binop`, `DUP + unop`, `DUP + binop`, `SWAP1 + store`; cached top-of-stack with a compact word array; precomputed per-instruction gas (fused instructions carry the exact sum of constituent base gas); basic-block gas prepayment with exact per-instruction slow-path fallback when dynamic memory expansion consumes reserved gas; jump targets remapped to validated `JUMPDEST` instruction indices; stack-height/transient-peak CFG validator; no per-op allocation and no extra bounds checks beyond the shared sparse-memory/core path.
- **(B) 256-bit register VM (`src/s2r.rs`):** per-frame fixed register file for scalar locals, scalar parameters (loaded in a prologue from the same static parameter memory layout) and expression temporaries via a stack temp allocator; 3-address register instructions (`Bin {op,dst,a,b}`, `Un`, `Mov`, `Const`, `Load/Store`, `LoadImm/StoreImm`, jumps, call/ret/trap, `AddMod/MulMod`); arrays, copy-by-value array arguments/returns, call staging offsets and the parameter/return ABI stay in the same static linear-memory layout as S2b; direct immediate-address load/store for copy loops; same shared basic-block gas-prepayment state machine; validator checks register bounds vs profile, call/return ABI, jump-target range, reachability, block metadata and gas metadata.
- **What neither gets:** no precompiles, no JIT/native specialization, no width-specialized u64/u32 opcodes (all arithmetic is 256-bit), no scalar-local-on-stack fusion in (A), no superinstruction fusion/immediate-binop selection/bounds-check elimination/constant folding in (B), no array-in-register promotion. Both share the tuned U256 core. This is a budget-matched ablation of optimized stack bytecode vs register-allocated 256-bit bytecode, not the best possible compiler for either shape.

**Fairness caveats (honest accounting):**
- Both new VMs operate on validated decoded instruction streams and compute bytecode size with an explicit encoded-size model: the opcode family encodes the sub-operation and immediate width (as EVM `PUSHn` does), register operands are 1 byte when a function has ≤256 registers (measured programs use ≤39) else 2 bytes, function ids are 2 bytes, jump targets 4 bytes. S2b_opt superinstructions assume an expanded opcode table; no standalone byte-stream encoder/decoder exists yet for the new VMs (S2b baseline uses real bytecode and its actual decoder). The model is stated so bytecode-size claims can be audited; production needs real encoders/decoders and gas-schedule/manifest binding.
- Optimized stack's verifier checks each instruction's gas metadata against the exact expected fused base-gas sum and checks stack-height equality/transient peak; register's verifier checks register bounds/ABI/reachability/gas metadata but not stack analysis (and cannot prove register-allocation semantic correctness). The register compiler/allocator and the stack peephole/jump-remap pass are both part of the trusted compilation pipeline, not verified by the runtime verifier.

#### 4.8.2 Throughput (fresh same-build, default profile, gas on)

Raw rows: `results/fair_timings.csv`; every tier is measured in one process/build on the same Apple M5 Pro with the same harness (calibration call, warmups, repeated samples, median; spread noted below). Metering is on for both new VMs and the fresh base row.

| Tier | W1_perm perms/s (ns/perm) | W2_modmul modmuls/s (ns/modmul) | W2_scalarmult ms/mult (mult/s) | W3_chain n=100 hashes/s (ns/hash) | Speedup vs fresh S2b base |
|---|---:|---:|---:|---:|---:|
| Fresh S2b stack base | 1,020.1 (980,270) | 21,485.0 (46,544) | 130.35 ms (7.67/s) | 995.3 (1,004,740) | 1.00× |
| **S2b_opt stack** | **1,338.4 (747,164)** | **32,422.3 (30,843)** | **85.44 ms (11.70/s)** | **1,324.8 (754,811)** | **1.31× / 1.51× / 1.53× / 1.33×** |
| **S2r register256** | **1,585.8 (630,600)** | **38,777.8 (25,788)** | **70.64 ms (14.16/s)** | **1,578.8 (633,388)** | **1.55× / 1.80× / 1.85× / 1.59×** |
| North-star target | ≥100,000 | ≥1,000,000 | — | — | — |
| Shortfall to target | stack **74.7×**, register **63.1×** (base 98.0×) | stack **30.8×**, register **25.8×** (base 46.5×) | — | — | — |

- Register is only **1.18–1.21× faster than optimized stack** across all four workloads. Optimized stack improves the fresh base by **31–53%**; the register VM improves it by **55–85%** depending on workload.
- W3_chain is sampled at **n=100** (same convention as §4.6); per-hash cost is loop-independent, so extrapolations to the SLH-DSA-scale 10^5-hash chain are: fresh base **100.5 s**, optimized stack **75.5 s**, register **63.3 s** (labeled extrapolation, not a measured full 10^5 run for these tiers).
- Median `(max-min)/median` spread across the 12 fair rows is **1.0%** (max 4.0%, for W2_scalarmult register); the order-of-magnitude shortfalls are far larger than noise. No CPU pinning/turbo control; single-threaded release build.
- Timing is gas-on only for the comparison (same gas model requirement); gas-off timings for the new VMs were not separately measured, so these rows include metering cost in both shapes and must not be compared directly to the gas-off column of the historical table.

#### 4.8.3 Instructions, steps, gas, bytecode, memory and high-water marks

Raw rows: `results/fair_counters.csv` (exact counters under default profile, one metered execution; bytecode/memory are whole-module). `peak_stack_words` for S2r is the maximum register-file words per frame (the register-file analogue of stack words), not an operand-stack depth.

| Workload (unit) | Tier | Bytecode B | Module instrs | Steps/unit | Gas/unit | Peak words | Peak frames | Peak mem B |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| W1_perm (per perm, n=5) | base | 7,881 | 3,989 | 216,157.4 | 741,063.4 | 6 | 2 | 4,064 |
| | opt stack | 6,215 | 2,323 | 132,609.2 (−38.6%) | 741,063.4 (**equal**) | 6 | 2 | 4,064 |
| | register | 8,991 | 2,288 | 156,106.4 (−27.8%) | 568,889.4 (−23.2%) | 29 regs | 2 | 4,032 |
| W2_modmul (per mult, n=10) | base | 18,888 | 9,561 | 9,837.6 | 33,145.8 | 5 | 3 | 3,360 |
| | opt stack | 14,593 | 5,266 | 5,700.8 (−42.1%) | 33,145.8 (**equal**) | 4 | 3 | 3,360 |
| | register | 20,417 | 5,245 | 6,443.4 (−34.5%) | 23,097.7 (−30.3%) | 39 regs | 3 | 3,328 |
| W2_scalarmult (per mult) | base | 18,888 | 9,561 | 27,392,988 | 91,964,847 | 5 | 4 | 5,920 |
| | opt stack | 14,593 | 5,266 | 15,823,071 (−42.2%) | 91,964,847 (**equal**) | 4 | 4 | 5,920 |
| | register | 20,417 | 5,245 | 17,752,320 (−35.2%) | 63,374,989 (−31.1%) | 39 regs | 4 | 5,920 |
| W3_chain (per hash, n=100) | base | 3,995 | 1,990 | 218,981.5 | 750,448.1 | 6 | 3 | 2,624 |
| | opt stack | 3,233 | 1,228 | 134,310.3 (−38.7%) | 750,448.1 (**equal**) | 6 | 3 | 2,624 |
| | register | 4,709 | 1,181 | 157,990.2 (−27.8%) | 575,539.3 (−23.3%) | 29 regs | 3 | 2,592 |
| SLH_proxy (seed=0; not a signature) | base | 50,025 | 29,943 | 632,957 total | 2,149,863 total | 4 | 2 | 10,752 |
| | opt stack | 40,006 | 19,924 | 384,949 total | 2,149,863 total | 3 | 2 | 10,752 |
| | register | 40,588 | 10,213 | 359,734 total | 1,351,123 total | 20 regs | 2 | 10,400 |

Additional W1_sha3_abc counters (len=3, one block): base 222,715 steps / 762,827 gas; opt stack 136,577 / 762,827 (equal gas); register 160,641 / 584,791. Static memory is identical across tiers per program because all three use the same static layout: W1 4,488 B, W2 5,896 B, W3 2,624 B, SLH_proxy 10,752 B.

Reading the table:
- **Bytecode size:** optimized stack shrinks bytecode **19–23%** vs base (more fused ops). Register bytecode is **+8–18% vs base** and **40–46% larger than optimized stack on W1/W2/W3** (3-address operands, extra moves/consts per source op and direct-address forms); on SLH_proxy its many array/loop operations make register bytecode nearly equal to optimized stack (+1.5%). Register has slightly fewer module instructions than optimized stack (2,288 vs 2,323 on W1; 5,245 vs 5,266 on W2; 1,181 vs 1,228 on W3; 10,213 vs 19,924 on SLH_proxy) but each encoded instruction is wider.
- **Steps are not a throughput proxy across shapes:** register executes more decoded instructions than optimized stack on W1/W2/W3 (because the stack peephole fuses pushes/loads/address constants) yet is ~18–20% faster in wall-clock; register moves fewer bytes through memory and each instruction is simpler, while optimized-stack superinstructions bundle multiple memory/U256 operations per step. On SLH_proxy register executes the fewest steps and is fastest; the step gap is explained by the simple scalar-heavy structure.
- **Gas:** optimized stack preserves the exact base gas total on every measured workload (W1_perm, sha3_abc, W2_modmul, W2_scalarmult, W3 n=100, SLH_proxy) — fusion only regroups ops, and basic-block prepayment falls back exactly on dynamic memory expansion. Register uses the same semantic gas weights but executes fewer memory/stack ops and therefore reports **23–31% lower gas on W1/W2/W3** and **37% lower on SLH_proxy**; its gas totals are not required to equal base and should be treated as a different schedule/work mix gas total, not evidence of cheaper metering.
- **Profiles/high-water:** both new VMs keep the same default/researcher profiles and hard ceilings; stack high-water is 3–6 words (far below 1,024), register file high-water is 20–39 words (≈2–4% of the default 1,024-word cap and ≪ the 65,536-word researcher cap), frames 2–4 (limit 256), memory ≤10,752 B logical (limit 64 MiB). Register touches 32 B less on W1/W3/SLH_proxy because scalar parameters/locals avoid some memory slots; W2 peaks are identical. Static profiles need no enlargement for these workloads; profile recording/replay and limit-trap→`UNKNOWN` rules are unchanged.

#### 4.8.4 Verifier, compiler complexity and trust split

Line counts are physical lines in the current spike (excluding tests for modules without embedded tests; `fair.rs` is benchmark/correctness harness, not trusted core).

| Component | LOC | Role / trust |
|---|---:|---|
| `src/lang/u256.rs` | 507 | Shared tuned 4×u64 word semantics; trusted by all tiers |
| `src/s2b_vm.rs` | 1,300 | Baseline S2b VM/memory/profiles/gas; decoder + stack-height/call/jump validator ≈245 lines, interpreter/memory remainder |
| `src/s2b_compiler.rs` | 936 | Baseline AST lowering into S2b; includes shared static layout pass (~180 lines) reused by both new compilers; baseline emitter ≈700 lines |
| `src/s2b_opt.rs` | 1,412 | Optimized stack VM: definitions/op-gas/encoding ≈383 lines, **compiler/peephole optimizer ≈273 lines**, **verifier + gas-metadata checks ≈244 lines** (incl. `opt_gas`), stack/GState/memory runtime + interpreter ≈565 lines |
| `src/s2r.rs` | 1,373 | 256-bit register VM: definitions/gas/encoding/module ≈223 lines, **compiler/register allocator/ABI lowering ≈694 lines**, **verifier ≈148 lines**, shared-GState runtime/interpreter ≈308 lines |
| `src/fair.rs` | 990 | Fair benchmark, correctness, profile/gas/trap checks and differential harness (not trusted core) |

Trust split and compiler/verifier observations:

- **Shared trusted core:** both new VMs execute only decoded 256-bit instructions validated before execution; no user native code, no `rustc`, no JIT, no `dlopen`, no filesystem/ambient IO from programs, no precompiles. They share sparse bounded memory, profiles, gas weights, trap enum and the basic-block gas-prepayment implementation; both reject tampered gas metadata and out-of-range jump targets/registers in tests. Production still lacks manifest/version/gas-schedule hashes, an actual byte-stream decoder for the new encoding model, fuzz/adversarial validation and host-memory admission beyond the 4 GiB hard cap.
- **Verifier complexity:** baseline S2b validator has stack-height dataflow + jump-target `JUMPDEST` + call/return effect checks (~245 lines). Optimized stack verifier is similar size (~244 lines including expected-gas function) and adds per-instruction gas-metadata verification, transient peak-height checks for fused stack growth and block-metadata recomputation; jump targets are validated against `JUMPDEST` instruction indices. Register verifier is smaller (~148 lines): it checks register-file bound vs profile, per-op register indices, call/return scalar/array ABI, jump-target range, reachability/falloff, block metadata and expected gas metadata, but has no stack-height analysis. Smaller verifier does not mean lower total trust: the register compiler (~694 lines of full lowering/allocator/ABI logic) is substantially larger than the stack peephole pass (~273 lines), and the verifier does not prove the allocator's semantic correctness; both rely on the 640-run differential + native workload vectors and directed/low-gas tests, not formal verification.
- **Compiler complexity/LOC:** optimized stack adds a ~273-line peephole pass over the existing 936-line S2b compiler (which still holds the AST emitter and shared layout); the register direction has a ~694-line compiler replacing the AST lowering/emitter while reusing the ~180-line shared layout, plus ~223 lines of ISA/encoding definitions. In both cases the source compiler remains trusted; the fair harness reports actual LOC rather than treating generated-code size as compiler effort. The register VM also carries per-frame register-file state (bounded by `profile.max_stack_words`) and wider encoded operands; optimized stack keeps the EVM-style single operand stack and smaller bytecode on W1/W2/W3.
- **Evidence:** `results/fair_differential.csv` / `fair_differential_summary.csv`: 128 generated programs × 5 inputs = **640 runs**, **125 traps**, **0 mismatches**, **0 S3 compile errors** across S1, S2b, S3 native-transpiled Rust oracle, S2b_opt and S2r. `results/fair_correctness.csv`: 43/43 checks true (native workload vectors on all tiers, all-tier agreement, default/researcher validation, exact base gas on optimized stack, researcher execution). `fair_extra_tests`: 23-limit low-gas OutOfGas/trap parity for optimized stack, exact-gas-limit/one-less-gas and profile/tamper guards for register. Full test suite: 23 tests pass with `--features s4`.

#### 4.8.5 Recommendation vs north-star targets, honest misses, implications

**Measured outcome vs targets:** the north-star sizing targets (§8/§1.5) remain **≥100,000 Keccak-f perms/s** and **≥1,000,000 256-bit modmuls/s** pure bytecode on one core.

| Tier | W1_perm perms/s | Miss factor | W2_modmul modmuls/s | Miss factor | W2_scalarmult ms | W3_chain hashes/s (extrapolated 10^5) |
|---|---:|---:|---:|---:|---:|---:|
| Fresh S2b base | 1,020 | 98.0× | 21,485 | 46.5× | 130.35 | 995 (100.5 s) |
| S2b_opt stack | 1,338 | 74.7× | 32,422 | 30.8× | 85.44 | 1,325 (75.5 s) |
| S2r register256 | 1,586 | 63.1× | 38,778 | 25.8× | 70.64 | 1,579 (63.3 s) |

- **Both miss both targets by more than 25×; neither reaches 5% of either target.** This is not a marginal tuning gap; even the best measured tier would need more than an order-of-magnitude additional throughput to enter the target band. The earlier typed/64-bit S2 register prototype (9.25k perms/s, 204k modmuls/s) also misses both targets (11×/4.9× short) and has a different (width-typed) feature set; checked S3 native-transpiled Rust exceeded the targets in the prior run (2.29M perms/s, 19.6M modmuls/s), and S4 JIT was also above (563k/10.4M) but is unmetered, rejects u256 and is not a locked-down VM, showing the gap is execution-model/compiler specialization rather than M5 hardware.
- **Recommendation:** (1) **Do not switch the VM shape to standalone 256-bit register on these numbers:** register's measured edge is only ~18–20% over optimized stack (1.18–1.21×), while it has 40–46% larger bytecode than optimized stack on W1/W2/W3, a ~2.5× larger incremental compiler (~694 vs ~273 lines), a smaller but semantically weaker verifier, and per-frame register-file state; both are >25× short of targets. Keep **optimized stack (peephole superinstructions + cached top + basic-block gas prepayment) with zero precompiles and exact base-gas preservation** as the near-term pure-bytecode prototype shape; it preserves the owner-decided EVM-style stack model and gives a real ~1.3–1.5× throughput gain with 19–23% smaller bytecode and small verifier/compiler increment. (2) **If the north-star targets are hard gates, escalate for an explicit architecture decision** rather than declaring victory on these measurements: viable options are (a) a metered native/JIT or compile-time-specialized execution path (out of the current locked-down VM/PR scope; requires solving metering, determinism and S3/S4 trust/sandbox issues), (b) width-specialized or extended basic opcodes (changes the locked-down 256-bit feature-set premise; still far from targets in the earlier typed S2 prototype), (c) future precompiles one at a time under `spec/precompile-proposal-template.md` and independent adversarial review (excluded from the initial design; evidence from PR #14 shows big upside but it is a soundness/trust change), or (d) revising the targets/job-size expectations. A hybrid stack VM with a small scalar-local cache/register file could recover part of the modest register edge (~18–20%) while staying EVM-shaped, but it adds register-file state/verifier complexity and does **not** close the >25–75× target gap; it is a post-decision micro-optimization, not a rescue.
- **Honest job implications at these measured rates (no target met):** a SLH-DSA-scale 10^5-hash chain proxy would take **63–76 s extrapolated** (register/opt stack) versus **~1 s at the 10^5 hashes/s target**; lower-bound SLH-DSA-128s work of 2×10^6 hash calls is roughly **21 min (register) / 25 min (opt stack)** versus **20 s at target** (using measured hashes/s and the prior hash-call model; still a labeled lower bound, not a full signature). A secp256k1 scalar multiplication proxy is **70.6 ms (register) / 85.4 ms (opt stack)**; an 8,000-configuration exhaustive Schnorr attack modeled at 16k–56k scalar mults would be roughly **19–66 min (register)** or **23–80 min (opt stack)** of lower-bound scalar-multiplication work, far from practical seconds. Hash-heavy and curve-heavy jobs remain minutes-to-tens-of-minutes lower bounds until either targets are reached by a different execution approach or scope/targets change.
- **What is not claimed:** these results do not prove the register or stack shape is optimal; both have plausible further optimizations (scalar cache in stack shape, constant folding/bounds-check elimination, immediate operand selection, array/register promotion, width fast paths) and no precompiles were used. They do establish a clean same-budget ablation: the modest ~1.2× register advantage is real but small compared with the ~25–75× target gap, so VM-shape choice alone cannot deliver the north-star throughput under the locked 256-bit interpreted feature set.

## 5. S2b bytecode, gas, resource profiles, and high-water marks

### 5.1 Bytecode size and work counters

S2b bytecode is compact: 1,851–18,888 B across W1/W2/W3, and 50,025 B for the SLH-sized footprint proxy. Static memory metadata is 2,624–10,752 B; the runtime starts at logical size 0 and expands sparse pages on demand. Counters below are from gas-enabled single executions (steps are executed instructions in the prototype gas path; precompile rows are evidence-only).

| Workload | Variant | Bytecode B | Static mem B | Steps (per unit) | Gas (per unit) |
|---|---|---:|---:|---:|---:|
| W1_perm n=5 | pure | 7,881 | 4,488 | 216,157.4 / perm | 741,063.4 / perm |
| W1_perm n=5 | precompiles_evidence | 5,737 | 4,488 | 362.4 / perm | 1,384.4 / perm |
| W1_sha3_abc | pure | 7,881 | 4,488 | 222,715 / hash | 762,827 / hash |
| W1_sha3_abc | precompiles_evidence | 5,737 | 4,488 | 6,920 / hash | 23,148 / hash |
| W2_modmul n=10 | pure | 18,888 | 5,896 | 9,837.6 / modmul | 33,145.8 / modmul |
| W2_modmul n=10 | precompiles_evidence | 16,677 | 5,896 | 128.1 / modmul | 494.3 / modmul |
| W2_scalarmult | pure | 18,888 | 5,896 | 27,392,988 / mult | 91,964,847 / mult |
| W2_scalarmult | precompiles_evidence | 16,677 | 5,896 | 4,095,400 / mult | 13,807,339 / mult |
| W3 n=100 | pure | 3,995 | 2,624 | 218,981.5 / hash | 750,448.1 / hash |
| W3 n=100 | precompiles_evidence | 1,851 | 2,624 | 3,186.5 / hash | 10,769.1 / hash |
| W3 n=100,000 | precompiles_evidence | 1,851 | 2,624 | 3,186.0 / hash | 10,765.0 / hash |
| SLH_proxy | pure | 50,025 | 10,752 | 632,957 / call | 2,149,863 / call |

For comparison, S1 fuel steps (per whole call) were: W1_perm 276,137; W1_sha3 56,890; W2_modmul 26,327; W2_scalarmult 7,225,645; W3 n=100 5,597,807. S2 whole-module static instructions and fuel steps: W1_perm 815 instr / 255,002 steps; W1_sha3 815 / 52,605; W2_modmul 1,113 / 22,632; W2_scalarmult 1,113 / 6,246,890; W3 n=100 630 / 5,181,807. S2b pure W1_perm executes ~216k VM instructions per permutation — the naive stack lowering round-trips locals/arrays through memory and performs bounds/gas checks — which is why the pure stack prototype is ~10× slower than S2 and ~4× slower than S1 despite a compact bytecode.

### 5.2 Resource profiles (owner feedback incorporated)

Stack depth, call depth, memory cap and gas are profile parameters, not VM constants:

| Profile | Stack words per frame | Call frames | Linear memory cap | Gas limit |
|---|---:|---:|---:|---:|
| `default` (all measurements) | 1,024 | 256 | 64 MiB | 10^15 |
| `researcher-large` (explicit selection) | 65,536 (2 MiB) | 1,024 | 4 GiB | 10^15 |
| Prototype hard ceilings | 65,536 | 1,024 | 4 GiB | u64 |

Implemented behavior in the spike:

- The validator computes its static stack-height/underflow/overflow bound against the selected profile (`profile.max_stack_words`), not a fixed constant; the runtime enforces stack, call-depth, memory and gas limits against the same profile and returns a resource trap (`StackOverflow`, `CallDepth`, `MemoryOutOfBounds`, `OutOfGas`, etc.).
- Memory is logically byte-addressed, little-endian in this prototype (an explicit EVM deviation; production must pick and test one convention), zero-initialized, and backed by sparse 4 KiB zero pages. Logical expansion is charged deterministically with `3w + floor(w²/512)` gas words; untouched address space is not allocated; page allocation failure is fallible and returns a resource trap instead of aborting the host. There is **no paging/swapping** in the prototype. Profiles whose memory cap exceeds available committed host memory must be refused as `UNKNOWN` by a driver; scanning/admission logic beyond the 4 GiB hard ceiling is not implemented yet.
- The complete profile is recorded in every result CSV and `ExecResult` high-water output; production verdicts/certificates must record the profile name and effective limits, and the checker must replay under the identical profile. A mismatch rejects the certificate or yields `UNKNOWN`. Exceeding any limit or gas is a trap → non-accept/`UNKNOWN`, never `HOLDS`.
- The spiking compiler spills source locals/arrays to linear memory, so operand-stack depth is tiny (4–6 words). The 1,024-word default per-frame stack is therefore ample for these workloads; the owner's concern about 1,024 words being low for intense post-quantum code is addressed by (a) compiler spilling so stack need not grow unboundedly, (b) profile-aware validator bounds, and (c) the explicit larger profile for researchers.
- **Gaps against the north-star M5 shape to close in production:** north-star §1.5 specifies default limits as 64 MiB **total live memory** (operand stacks + frames + linear memory), researcher-selectable overrides such as `--mem 4GiB --stack 64K --call-depth 2048 --gas <n>`, and hard default ceilings of 4 GiB total live memory, 2^20 stack words/frame and 2^16 call frames with an explicit recorded `--allow-over-hard-cap` override, host admission checks before execution, and optional bounded paging. The spike implements the two built-in profiles and a tighter hard ceiling (65,536 stack words, 1,024 frames, 4 GiB linear memory), with no CLI flags, no combined live-memory counter, no over-hard-cap flag, and no paging/admission. These are M5 implementation obligations, not measured capabilities of this spike.

### 5.3 High-water marks (default profile, gas on)

| Workload | Variant | Peak stack words | Peak call frames | Peak memory B | Static mem B | Gas used |
|---|---|---:|---:|---:|---:|---:|
| W1_perm n=5 | pure | 6 | 2 | 4,064 | 4,488 | 3,705,317 |
| W1_perm n=5 | precompiles_evidence | 2 | 2 | 4,064 | 4,488 | 6,922 |
| W1_sha3_abc | pure | 6 | 2 | 2,976 | 4,488 | 762,827 |
| W1_sha3_abc | precompiles_evidence | 5 | 2 | 2,976 | 4,488 | 23,148 |
| W2_modmul n=10 | pure | 5 | 3 | 3,360 | 5,896 | 331,458 |
| W2_modmul n=10 | precompiles_evidence | 2 | 2 | 3,360 | 5,896 | 4,943 |
| W2_scalarmult | pure | 5 | 4 | 5,920 | 5,896 | 91,964,847 |
| W2_scalarmult | precompiles_evidence | 4 | 3 | 5,920 | 5,896 | 13,807,339 |
| W3 n=100 | pure | 6 | 3 | 2,624 | 2,624 | 75,044,810 |
| W3 n=100 | precompiles_evidence | 5 | 3 | 2,624 | 2,624 | 1,076,910 |
| W3 n=100,000 | precompiles_evidence | 5 | 3 | 2,624 | 2,624 | 1,076,500,410 |
| **SLH_proxy** | pure | **4** | **2** | **10,752** | **10,752** | **2,149,863** |

Prewritten arguments can push peak memory slightly above static metadata in some rows (e.g., W2_scalarmult 5,920 vs 5,896 B); in other rows the whole-module static metadata is an upper bound above the actually touched peak. Even the SLH-DSA-128s-sized footprint proxy uses 10.5 KiB and 4 stack words—about 0.016% of the default 64 MiB memory cap and 0.4% of the 1,024-word stack. This validates the conservative default for these workloads and shows the compiler's memory-backed locals make stack depth small; it does **not** prove that every future library/attack will fit 64 MiB or 1,024 words, which is why explicit resource profiles and an admission check are required.

The `slh_proxy` program is a resource-sizing proxy only: it declares SLH-DSA-128s-scale static buffers (n=16, len=35; FORS-scale 2,912 B array; two 1,974 B HT-scale arrays; pk 32 B; sk 64 B; WOTS signature 560 B; working/hash/tmp/tree buffers totalling 10,752 B touched) and computes no hashes or signature. It is not a full FIPS 205 signature encoding. Real SLH-DSA code will need additional working memory and stack; keep the larger profile selectable.

### 5.4 Evidence-only precompile opcodes (not initial design)

The base S2b module compiler and validator have **no precompiles** (`precompiles_allowed=false`; `0xF0 KECCAK_F` and `0xF1 SECP256K1_MULMOD` are rejected). The spike also contains an explicitly enabled evidence variant (`compile_s2b(..., precompiles=true)`) so future proposal work can cite measured numbers. It is labeled `precompiles_evidence` in every CSV row and is **excluded from the design recommendation**.

Differential equivalence: 61 Keccak-f states including the SHA3-256("abc") KAT (`3a985da7...`) and 156 secp256k1 `fp_mul` canonical/boundary/random pairs were compared bit-for-bit against pure bytecode and native Rust: **0 mismatches** (`results/precompile_equivalence.csv`). The gas constants used by these evidence opcodes (200 for Keccak-f + memory expansion, 60 for fp_mul) are arbitrary prototype values, not derived and not a proposal.

| Workload | Pure bytecode rate (gas on) | Evidence-precompile rate (gas on) | Time speedup | End-to-end pure gas/unit | End-to-end precompile gas/unit | Gas factor |
|---|---:|---:|---:|---:|---:|---:|
| W1_perm (n=5) | 926.9 /s | 462,630.7 /s | 499.1× | 741,063.4 / perm | 1,384.4 / perm | 535.3× |
| W1_sha3_abc | 757.2 /s | 20,361.6 /s | 26.9× | 762,827 / hash | 23,148 / hash | 33.0× |
| W2_modmul (n=10) | 19,939.4 /s | 1,474,058.4 /s | 73.9× | 33,145.8 / modmul | 494.3 / modmul | 67.1× |
| W2_scalarmult | 6.6 /s | 45.2 / s | 6.8× | 91,964,847 / mult | 13,807,339 / mult | 6.7× |
| W3_chain | 913.6 /s (n=100 sample) | 57,648.9 /s (full 10^5) | 63.1× (sample vs full) | 750,448.1 / hash (sample) | 10,765.0 / hash (full) | 69.7× |

Opcode-only differential gas from `results/precompile_equivalence.csv` is 740,366 gas/perm pure vs 658 precompile (1,125×), and 31,106 gas/fp_mul pure vs 345 precompile (90.2×). End-to-end W1_perm precompile gas/perm (1,384.4) is higher than opcode-only 658 because the module wrapper, argument staging, and loop overhead remain bytecode. These numbers are evidence for a future proposal's required sections (reference implementation, KAT/differential, measured speedup with/without, gas formula, trusted-core impact, adversarial attack classes); the checked-in template requires an independent adversarial review before any precompile can be adopted.

## 6. S3 and S4 compile/load comparison

### 6.1 S3 transpile-to-Rust

Generated crates are standalone Rust source (closed subset: no macros, no user build scripts, `#[forbid(unsafe_code)]` on generated user-code modules; a small generated C-ABI shim uses unsafe for array copy/trap catching). `rustc --crate-type cdylib -C opt-level=3` is run directly; the resulting dylib is loaded with `dlopen` and called through FFI. Each generated crate has an unchecked `core_code` module and a `core_checked` module whose loop back-edges and function entries charge 1 fuel.

| Program | Source size | Source lines | Dylib size | Cold compile attempts (µs) | Cold median | Warm cache-hit attempts (µs) | Warm median |
|---|---:|---:|---:|---|---:|---|---:|
| w1 | 30,063 B | 618 | 441,360 B | 317,967 / 321,392 / 321,724 | **321.4 ms** | 190 / 188 / 182 / 177 / 176 | **182 µs** |
| w2 | 45,745 B | 1,096 | 441,648 B | 234,029 / 232,284 / 225,525 | **232.3 ms** | 322 / 313 / 309 / 310 / 308 | **310 µs** |
| w3 | 20,977 B | 438 | 440,416 B | 301,322 / 293,601 / 300,665 | **300.7 ms** | 137 / 131 / 130 / 132 / 127 | **131 µs** |

- Cold compile is **232–321 ms** for these small programs; the resulting dylibs are ~440–442 KiB regardless of source size (dominated by runtime/libstd boilerplate). Warm cache hit is **131–310 µs** (750–2,300× faster than cold) and includes content hashing plus `dlopen`.
- Per-call overhead (`w1_perm(n=0)`): S3 **85.1 ns** unchecked, **101.8 ns** with fuel; S0 native 6.5 ns; S4 24.4 ns; S1 146.7 ns; S2 116.2 ns; S2b pure gas-on 1,544 ns. S3's FFI call overhead is small once compiled/loaded, but compilation/loading and `rustc` trust costs dominate the architecture decision.
- Checked vs unchecked: Keccak/W3 code pays ~2.7–3.1× because fuel checks sit at loop back-edges inside tight 24-round loops; W2 modmul/scalarmult pay 6–10% because more arithmetic happens per loop edge. S3 remains far faster than S2b pure even checked, showing that native code execution has ample headroom.

### 6.2 S4 Cranelift JIT (comparison only)

Cranelift compiles the toy subset to native code in-process (`opt_level=speed`), with no disk cache. Compile-only medians: w1 **1.59 ms** (attempts 1.906/1.592/1.512 ms), w2 **3.54 ms** (3.654/3.542/3.472 ms), w3 **1.12 ms** (1.121/1.049/1.142 ms). That is 66–268× faster to cold-start than S3's rustc path, and per-call overhead is 24.4 ns, but:

- S4 has **no fuel/gas metering** and **rejects `u256`**; only a subset of the toy language is supported (u8/u32/u64/bool/arrays, non-recursive functions, control flow, casts, shifts/rotates/traps; no u256).
- It runs host-native generated code in-process with ambient process privileges and executable memory; an untrusted program is handed to a JIT compiler. That conflicts with the locked-down deterministic VM/trusted-core direction.
- Its throughput is well below S3 checked on Keccak (563k vs 2.29M perms/s; 386k vs 1.49M SHA3/s) and below S3 checked on modmul (10.4M vs 19.6M/s), while scalar mult is 0.30 ms vs S3 0.11 ms. It is useful as data showing JIT/compiler ceiling, not as a candidate.

## 7. Realistic job estimates

### 7.1 Model and assumptions

All job numbers below are arithmetic from the measured per-unit medians; the only extrapolated input is pure S1/S2/S2b W3 per-hash cost from the n=100 sample (no full 10^5 run). They are **lower-bound proxy estimates**, not end-to-end measurements of Milkybar's current or future engine:

- **SHA3-256 of a 64-byte message:** one SHA3-256 block = one 24-round Keccak-f[1600] permutation. `W1_sha3_abc` (len=3) takes the same one-block code path; use its per-hash time directly.
- **WOTS+ keygen:** FIPS 205 SLH-DSA-128s WOTS+ has n=16 B, w=16 (lg_w=4), len1=32, len2=3, total len=35, and each chain runs w−1=15 steps. Keygen does 35×15 = **525 chain F calls**, plus a pk compression over 560 B (~5 Keccak-f/SHAKE256 blocks, or ~10 SHA-256 compression blocks) and optional PRF calls for chain starts (not counted in the approximation). Model as **~530 single-block-hash equivalents**; label as parameter-derived estimate. Depending on the hash function and implementation, each F call is ~1 block (SHAKE256 or SHA-256 for typical small inputs), so the 1× factor is plausible but not exact.
- **SLH-DSA-128s signature (Sign):** FIPS 205 SLH-DSA-128s parameters: n=16 B, h=63, d=7, h'=9, a=12, k=14, lg_w=4, len=35, signature 7,856 B, public key 32 B, secret key 64 B. Structural hash-call estimate: FORS signing is k=14 trees of height a=12 → ~14×(2^12 leaves + 2^12−1 internal nodes) ≈ **1.15×10^5 F calls**; hypertree signing rebuilds d=7 layers of height h'=9 subtrees: each layer 512 WOTS+ leaves × 525 chain calls ≈ 2.69×10^5, ×7 layers ≈ **1.88×10^6 F calls**. Total ≈ **2.0×10^6 hash calls/signature**. W3's measured per-hash rate (one Keccak-f permutation) is used as the hash-call rate; multi-block compressions (`T_len` over 560 B) and ADRS/memory/loop overhead are not included in this simple 1-permutation-per-call lower bound. `slh_proxy.mbt` is only a footprint proxy, not a signature implementation.
- **Ed25519 / secp256k1 scalar multiplication:** only secp256k1 `W2_scalarmult` is measured, in a simple toy Jacobian double-and-add implementation. Ed25519/Ristretto255 is **not implemented**; different field/formulas/constant-time code will change absolute timings. Use W2 as a labeled proxy for curve-scalar work only.
- **Attack-engine run (8,000 configs, current exhaustive Schnorr search):** two separate counts are shown:
  - **16,000 scalar multiplications:** 8,000 concrete verifier checks, each `sG == R + cX` requiring two scalar multiplications (plus hash/scalar arithmetic excluded). This is the verifier-only proxy.
  - **56,000 scalar multiplications:** 8,000 full 2-session Schnorr configurations (as in `examples/goals/schnorr.mb`), assuming per config 1 long-term `X = xG`, 2 session commitments `R = kG`, and 2 verifier checks × 2 scalar mults = 7 scalar multiplications → 8,000 × 7 = 56,000. This excludes symbolic-engine/search overhead, hashing, Ristretto255 concrete point representation overhead, and any engine caching. The actual attack engine uses Ristretto255; scale the proxy by whatever constant factor the production curve implementation has.

### 7.2 Hash-heavy jobs

Times are per job for one core, using `W1_sha3_abc` for SHA3-64 and `W3_chain` rates for hash-call jobs. S2b evidence-precompile row is labeled and excluded from the design recommendation.

| Tier / mode | W3 hash rate | SHA3-256 (64 B) | WOTS+ keygen (~530 blocks) | SLH-DSA-128s sign (~2×10^6 hash calls) |
|---|---:|---:|---:|---:|
| S0 native | 6,933,997/s | 146.0 ns | 76.4 µs | 288 ms |
| S1 AST, fuel on | 4,037/s | 250.0 µs | 131 ms | 8.26 min |
| S2 register VM, fuel on | 9,664/s | 109.4 µs | 54.9 ms | 3.45 min |
| **S2b stack pure, gas on** | **914/s** | **1.32 ms** | **580 ms** | **36.5 min** |
| S2b evidence-precompile, gas on (excluded) | 57,649/s | 49.1 µs | 9.19 ms | 34.7 s |
| S3 transpile checked | 2,350,341/s | 670.9 ns | 225.5 µs | 851 ms |
| S3 transpile unchecked | 7,313,225/s | 245.8 ns | 72.5 µs | 273 ms |
| S4 Cranelift JIT (no metering) | 547,568/s | 2.59 µs | 968 µs | 3.65 s |

Reading: at the prototype S2b pure-bytecode rate, one SLH-DSA-128s-like sign is ~36 minutes of pure hash-call lower-bound work (before multi-block/VM overhead), and a WOTS+ keygen is ~0.58 s. At the north-star target of ≥10^5 perms/s the same ~2×10^6 hash calls are ≥20 s; S3 checked's measured ~2.35M hashes/s shows what native-code speed looks like, and the pure S2b prototype is ~2,570× slower than S3 on W3. That gap is why the M5 production VM/compiler performance gate matters.

### 7.3 Scalar-multiplication jobs (secp256k1 proxy)

| Tier / mode | One scalar mult | 16,000 scalar mults (8,000 verifier checks ×2) | 56,000 scalar mults (8,000 2-session configs ×7) |
|---|---:|---:|---:|
| S0 native | 87.7 µs | 1.40 s | 4.91 s |
| S1 AST, fuel on | 32.18 ms | 8.58 min | 30.03 min |
| S2 register VM, fuel on | 14.02 ms | 3.74 min | 13.08 min |
| **S2b stack pure, gas on** | **150.54 ms** | **40.14 min** | **2.34 h** |
| S2b evidence-precompile, gas on (excluded) | 22.12 ms | 5.90 min | 20.65 min |
| S3 transpile checked | 114.9 µs | 1.84 s | 6.43 s |
| S3 transpile unchecked | 104.7 µs | 1.68 s | 5.86 s |
| S4 Cranelift JIT (no metering) | 303.7 µs | 4.86 s | 17.00 s |

These scalar-multiplication-only estimates exclude the attack engine's symbolic execution, knowledge reduction, hashing and Ristretto255 implementation details; they should be treated as an order-of-magnitude lower bound and a sizing signal, not a promised attack wall-clock. Even with those caveats, the pure S2b prototype would make an 8,000-config exhaustive search a multi-hour job, whereas S3 checked is seconds. The production VM needs substantial pure-bytecode speedup (or the owner must accept batching/precompile process later) before concrete attack searches at this scale are interactive.

## 8. Security and trust cost of compilation

The three runtime approaches have very different trusted-computing-base and sandboxing profiles:

- **S2b bytecode VM (target):** execution runs only a small interpreter/validator over fixed 256-bit stack/memory/jump semantics; no user-controlled native code, no rustc, no JIT, no `dlopen`, no filesystem access from programs, no ambient IO. Gas, stack/memory/call limits and profile recording are enforced by the trusted core. The prototype VM+compiler is ~2.1k lines and still needs production hardening: manifest/version/hash and gas-schedule-hash checks (none yet), host-memory admission and paging policy, collision-resistant/unique compiler output verification, fuzz/adversarial testing of the validator/VM, and careful sparse-page allocation limits. The trusted core is much smaller than rustc+Cranelift combined.
- **Fair optimized stack and 256-bit register VMs (new PR):** both keep the same locked-down semantics and share the tuned U256, sparse memory, profiles, trap enum, gas weights and basic-block gas-prepayment core; neither adds native code/JIT/rustc/precompiles. The optimized stack VM adds a ~273-line peephole optimizer and a ~244-line validator (including expected-gas metadata, transient stack peak and `JUMPDEST` target checks); the baseline S2b validator (~245 lines) remains available before optimization. The register VM replaces the AST emitter with a ~694-line compiler/register allocator and a ~148-line validator that checks register bounds, call/return ABI, targets, reachability and gas metadata but does not prove allocator correctness; its per-frame register file is bounded by the profile `max_stack_words`. Both new VMs currently validate decoded instruction streams with an encoded-size model rather than implementing standalone byte-stream decoders/encoders, so production hardening must add canonical byte encoding/decoding, manifest/version/hash and gas-schedule binding, fuzzing and adversarial testing. The peephole optimizer and register allocator/ABI setup sit in the trusted compilation pipeline; differential evidence (640 random runs against S1/S2b/S3 native-transpiled code, native workload vectors, low-gas/trap parity and validator tamper tests) is regression evidence, not a proof.
- **S3 transpile-to-Rust (comparison only):** this prototype already reduces some risk—generated Rust is a closed subset with no user macros/build.rs, `#[forbid(unsafe_code)]` on user-code modules, no network, content-addressed cache—but shipping it as the implementation tier would require running `rustc` on untrusted derived source in the trusted path. Risks include `rustc`/proc-macro/build-script attack surface, `include_str!`/filesystem reads, resource exhaustion during compilation, nondeterministic builds/optimization/codegen, arbitrary native code loaded via `dlopen`, and cache poisoning (content hash is present here, but no signed provenance/gas-schedule binding or cache-directory isolation). A hardened pipeline would need containerization or OS sandboxing (network off, read-only toolchain, rlimits/cgroups, unprivileged user, seccomp/landlock), deterministic rustc flags, closed-subset source validation, `forbid(unsafe_code)` in generated code, isolated per-process loading or sandboxed execution, and signed/content-addressed artifacts. That is a large trust and operational cost for a protocol verifier whose verdicts must be reproducible across machines.
- **S4 Cranelift JIT (comparison only):** compiling untrusted toy programs in-process to executable host memory is the largest ambient risk and the least deterministic/controlled option: no fuel/gas metering, no profile limits, no u256 support, depends on Cranelift codegen behavior, and would require W^X/executable-memory controls, codegen sandboxing and a metering layer that this prototype does not have. It is rejected for production on both trust and semantics grounds.

The evidence-only precompile opcodes add host-native arithmetic to the trusted core (accounting for their `spec/precompile-proposal-template.md` §6). Any future precompile must justify a new trusted-core kernel, bit-exact differential/KATs, gas derivation or equality to reference bytecode gas, cross-platform determinism, and independent adversarial review of at least the ten attack classes in the template (non-equivalence, gas under-pricing/DoS, OOB memory, overlapping ranges, nondeterminism, version/cache mismatch, trap divergence, compiler/verifier interaction, gas undercount, certificate/replay disagreement). They are excluded from the baseline design and from the recommendation.

## 9. Impact on soundness and verdicts

A faster tier does not by itself change mathematical results, but it can change verdicts if it changes semantics, resource behavior, or whether a bounded search completes:

- **Semantics are fixed by tier-local checks and equivalence evidence, not speed.** All integer operations wrap deterministically; array accesses are bounds-checked; division/remainder by zero and invalid jumps/stack/memory trap; no ambient IO/randomness; every tier produced identical values/traps on 640 random runs and 15 directed cases (S1/S2/S2b/S3), and the precompile evidence was bit-exact on 61 Keccak states and 156 fp_mul pairs. The fair comparison adds 640 random runs on S2b_opt/S2r against S1/S2b/S3 native-transpiled code with 0 mismatches (125 traps), native workload vectors on all three fair tiers, exact optimized-stack `gas_used ==` base gas on all measured workloads, and low-gas OutOfGas/trap parity plus validator tamper checks. This is regression evidence, not a formal proof; production needs compiler/VM/verifier differential testing, fuzzing, and artifact-hash gating.
- **Resource exhaustion must be non-accepting.** Gas exhaustion, stack/memory overflow, call-depth overflow, IO/page failure, or profile mismatch/trap maps to `UNKNOWN` (non-accept), never `HOLDS` or `ATTACK`. The profile name/effective limits and gas schedule must be recorded in every report, verdict and certificate; the checker must replay under the identical profile and gas limit, and differing profiles are not comparable. A result true under one gas/profile can be `UNKNOWN` under another; replaying with a different profile must reject or yield `UNKNOWN`. Fast execution does not allow skipping metering or replay checks.
- **Gas must be deterministic and hidden from program semantics.** The VM has no program-readable gas/step counter/`GAS`/`PC`; host metering records gas used for certificates. The prototype gas weights are placeholder prototype values, not calibrated cycle costs; final gas schedule and version/hash must be part of the trusted core and certificate binding. S1/S2/S3 fuel units are tier-local and not interchangeable with S2b gas. In the fair comparison, S2b_opt preserves S2b's exact gas total on all measured workloads (fusion does not discount gas and block prepayment falls back exactly), whereas S2r uses the same per-op weights but reports lower totals because it executes fewer stack/memory operations; gas totals across different VM shapes are therefore not interchangeable even when weights match.
- **S3/S4 add nondeterminism/trust vectors even if faster.** Rustc/codegen, host libraries, dynamic loading and JIT memory behavior are outside the locked-down deterministic VM semantics; using them in production would complicate equivalence and certificate replay. Keeping S3/S4 as comparison/reference benchmarks avoids adding those vectors to verdicts.
- **Precompiles are a soundness/trust change, not just an optimization.** A future precompile must preserve value, trap/outcome, and (if adopted as gas-equal) gas semantics against reference bytecode, with deterministic cross-platform implementation and adversarial review. The evidence-only numbers show the upside; the template gates the soundness/trust cost.

## 10. Decision criteria, risks, and cheapest next step

**Decision:** keep the owner-decided compiled language targeting the locked-down 256-bit EVM-style stack VM, zero initial precompiles; do not switch production to an AST interpreter, rustc transpile+dlopen, or ambient JIT. Keep the comparison tiers as differential/benchmark harnesses.

**Fair stack-vs-register update (new PR; details §4.8):** the controlled same-feature-set ablation measured optimized stack at **1,338 perms/s / 32,422 modmuls/s / 85.44 ms scalarmult / 1,325 W3 hashes/s** and 256-bit register at **1,586 / 38,778 / 70.64 ms / 1,579** (gas on, default profile, fresh same-build base 1,020 / 21,485 / 130.35 ms / 995). Both still miss the ≥10^5 perms/s and ≥10^6 modmuls/s targets by **~26–75×**. Register's throughput edge over optimized stack is only **1.18–1.21×**, while it uses **40–46% more bytecode** than optimized stack on W1/W2/W3 and a ~2.5× larger incremental compiler, with a smaller but semantically weaker verifier; optimized stack keeps exact base gas, 19–23% smaller bytecode and the EVM-style stack model. **Recommendation:** retain optimized stack as the near-term pure-bytecode shape; do not switch to standalone register on this evidence. If the targets are hard gates, treat this as an architecture decision requiring more than VM-shape tuning: evaluate metered native/JIT specialization, width-specialized or extended base opcodes, future precompiles under the adversarial template, or target/job-expectation revision. A stack+scalar-local-cache hybrid could recover part of the ~18–20% register edge but cannot close a >25× target gap and is not recommended as a rescue.

**Why the original numbers support the compiled direction while exposing the remaining work:**

1. **Compiled-to-native execution is much faster, but the EVM-style stack prototype is not there yet.** Metered S3 is 238–567× faster than S1 and 96–247× faster than S2; S2 typed-register VM is ~2.3–2.5× faster than S1. However, the S2b pure-bytecode stack prototype is **4.1–5.3× slower than S1** and **981–2,570× slower than S3 checked**. The prototype compiler's memory-backed locals/arrays and 256-bit generic word lowering emit ~216k instructions per Keccak-f permutation vs ~55k AST fuel steps, so dispatch savings do not compensate. The spike therefore does not support shipping a naive EVM-style stack interpreter; it supports the compiled-VM direction only with substantial M5 compiler/VM optimization.
2. **Measured targets:** north-star §1.5/§8 targets are ≥10^5 Keccak-f perms/s and ≥10^6 256-bit modmuls/s pure bytecode on one core. Current measured rates: S2b pure 927 perms/s and 19,939 modmuls/s (gas on; 980 and 20,853 off) — ~108× and ~50× short. S2 register VM (9,248 / 203,606) is ~11× / ~4.9× short. S3 checked (2.29M / 19.6M) exceeds both by ~23× / ~20×, and S4 (563k / 10.4M) also exceeds both. The machine can clearly execute this work much faster; the gap is in the VM/compiler implementation, not the M5 Pro hardware.
3. **Concrete job implications:** at prototype S2b pure speed, a 64-byte SHA3 is ~1.3 ms, WOTS+ keygen ~0.58 s, an SLH-DSA-128s-like sign ~36 min of lower-bound hash work, and an 8,000-config exhaustive Schnorr attack ~40 min (16k scalar mults) to ~2.3 h (56k scalar mults) of lower-bound scalar-multiplication work. At the 10^5 perms/s target, 2×10^6 hash calls are ≥20 s; at S3 checked speed the same hash work is ~0.85 s. Even precompile evidence with the current prototype wrapper does not reach 10^5 one-block SHA3/s (20.4k/s) or W3 full (57.6k/s), and pure bytecode optimization is the first lever.
4. **Decision gates for M5:**
   - **≥10^5 perms/s and ≥10^6 modmuls/s** on the optimized production stack VM/compiler: proceed with the planned pure-bytecode architecture; SLH-DSA-scale jobs are seconds-to-tens-of-seconds lower bounds and common curve work is milliseconds. Keep zero initial precompiles.
   - **10^4–10^5 perms/s (or 10^5–10^6 modmuls/s):** hash-heavy signature work is batch-only (tens-to-hundreds of seconds lower bound); require further compiler/VM/gas optimization and consider future precompile proposals one at a time under the template and independent adversarial review. Do not silently add precompiles to rescue the base VM.
   - **<10^4 perms/s or <10^5 modmuls/s:** project-level performance risk; the current prototype is in this band (927 perms/s, 19.9k modmuls/s). Diagnose and optimize the compiler/VM before declaring the VM shape settled; the S3/S4 comparisons show headroom. If an optimized pure stack VM still misses the minimum gate, reconsider the VM shape/typing/basic opcode set from measured data (S2 typed register VM is ~2.3× faster than S1 and ~10× faster than the S2b prototype) rather than assuming precompiles are the only path.
5. **Stack vs register evidence (updated by §4.8):** the historical ~10× gap between S2b and S2 was not a clean pure stack-vs-register ablation (width-typed instructions, memory-backed locals, compiler maturity). The new controlled same-feature-set comparison shows register-only advantage over optimized stack is just **~1.18–1.21×** (optimized stack 1,338/32.4k vs register 1,586/38.8k), and both remain ~26–75× short of targets. Keep the owner-selected pure stack machine for now; if optimized pure-stack measurements fail the target minimum (they do in this spike), treat VM shape alone as insufficient and escalate the broader architecture/target decision rather than switching to standalone register as a assumed fix.

**Cheapest next steps (M5, before finalizing the VM yellow paper):**

1. **Owner/architecture decision first if the ≥10^5 perms/s and ≥10^6 modmuls/s targets remain hard gates.** The fair optimized-stack and register measurements both miss by >25×; do not iterate on micro-optimizations expecting shape changes alone to close that gap. Choose whether to investigate (a) metered native/JIT or compile-time specialization (out of current scope), (b) width-specialized/extended base opcodes (changes the locked-down 256-bit premise), (c) future precompiles one at a time under the proposal template/adversarial review, or (d) revised targets/job expectations.
2. **If staying on the pure-bytecode stack path for now,** land the optimized-stack mechanisms measured here (peephole fusion, cached top-of-stack, basic-block gas prepayment with exact base-gas preservation) and continue with the remaining measured levers: a small scalar-local operand-stack/register cache within the profile bound, constant folding/bounds-check elimination, reducing redundant masking/zero-extension for `u8/u32/u64`, avoiding copy-by-value array staging where semantics permit, and further interpreter memory-path optimization — while keeping the same locked-down feature set and no precompiles.
3. **Production-trusted-core gaps:** manifest/version/compiler/VM/gas-schedule hashes, canonical byte-stream encoder/decoder for the optimized/register instruction sets, profile CLI (`--mem/--stack/--call-depth/--gas`), combined live-memory accounting and host-admission refusal (`MemoryUnavailable`/`UNKNOWN`), optional paged mode or explicit refusal, hardened sparse-page limits, and fuzz/adversarial validation of the verifier/VM.
4. Re-run W1/W2/W3 + SLH proxy + gas/profile counters on the chosen implementation and report against the ≥10^5/≥10^6 targets. Only after that baseline exists should future precompiles be proposed one at a time under `spec/precompile-proposal-template.md` and its independent adversarial review gate.

## 11. What was not measured / limitations

- **No production compiler/VM:** S2b is a prototype toy-language compiler/VM (nonrecursive functions, no general recursion/re-entrant frames, max array 4096, static per-function frame regions, little-endian memory deviation from EVM, placeholder gas weights, no manifest/version/hash/gas-schedule gate, no CLI profile flags, no combined total live-memory accounting, no paging or host admission beyond 4 GiB hard cap). `ADDMOD/MULMOD` exist in the VM/tests but the toy compiler does not yet emit them; `W2` uses limb add/sub/shift reduction.
- **S2b compile time not separately measured:** the benchmark measures S3 cold/warm rustc compile and S4 JIT compile; S2b compilation is in-process and not reported as a standalone compile-time row. Bytecode size is reported; compare compile cost carefully.
- **Full pure S2b/S1/S2 W3 10^5 chain not run:** measured at n=100 and extrapolated per hash in the job tables (loop cost is independent of n). Full 10^5 was measured only for S0, S3 (checked/unchecked), S4, and the evidence-only precompile variant.
- **No Ed25519/Ristretto255 implementation:** the 8,000-config Schnorr attack and scalar-multiplication job model uses measured secp256k1 scalar multiplication as a labeled proxy; curves, formulas, constant-time code, field representation and the actual attack engine's symbolic/knowledge overhead differ. These are not predictions of the current Milkybar engine's wall-clock.
- **No real SLH-DSA/SHAKE/SHA-256 signature implementation:** hash-call counts are derived from FIPS 205 SLH-DSA-128s parameters and stated assumptions; multi-block compressions, ADRS, memory/loop overhead, and implementation choices are not measured. `slh_proxy.mbt` is only a footprint proxy (10,752 B, 632,957 steps), not a signature or hash implementation. W3's SHA3-256_32 chain is the measured hash baseline (one Keccak-f permutation per call).
- **No cross-platform determinism measurements:** all timings and differential runs are on one Apple M5 Pro arm64 macOS machine with rustc 1.100.1. Gas/VM integer semantics are specified to be platform-independent, but multi-platform/conformance-vector testing remains future work. S3 compiler output and S4 JIT behavior are host/compiler dependent.
- **No multi-core/scaling or production sandbox measurements:** all tiers measured single-threaded; S3's sandboxing/containerization hardening was not built or measured; S4 is a subset prototype, unmetered, and rejects u256. 48 GiB machine, no CPU pinning, laptop thermal/noise variation reflected in the spread notes.
- **Differential coverage limits:** 640 random runs + 15 directed cases + 23 unit tests + precompile equivalence, plus the fair comparison's 640 random runs across S1/S2b/S3-native/S2b_opt/S2r and native workload vectors, are regression evidence, not formal verification of compiler or VM equivalence; gas/fuel units differ across tiers (optimized stack was checked exactly equal to S2b base gas on measured workloads; register gas totals are lower under the same per-op schedule and are not required to match). Precompile evidence numbers use arbitrary 200/60 gas constants and are explicitly excluded from the recommendation; no precompile has passed the future proposal/adversarial review process.
- **Fair comparison limits:** the optimized-stack and register VMs execute validated decoded instruction streams and report bytecode size using an explicit encoded-size model (opcode family encodes sub-op/immediate width; register operands 1 byte for ≤256 registers); no standalone byte-stream encoder/decoder was implemented for them, so production decode/verify hardening is still required. Fair timings are gas-on only (gas-off was not separately measured for the new VMs); W2_scalarmult is secp256k1 only (no P-256 implementation; labeled proxy), W3_chain was sampled at n=100 and extrapolated to 10^5 (not run full for the new VMs), and all timings are single-threaded host wall-clock on the same Apple M5 Pro. Optimized-stack/register gas-prepayment and compiler optimizations are prototypes; the differential was checked on 128 generated programs × 5 inputs and native workload vectors, not a proof of equivalence for arbitrary programs.

## 12. Artifact index

| Path | Contents |
|---|---|
| `experiments/compile-spike/README.md` | Spike overview, reproduce commands, limitations, layout |
| `experiments/compile-spike/spec/s2b-vm.md` | Exact S2b opcode/gas/memory/validator/profile specification implemented in the spike |
| `experiments/compile-spike/spec/precompile-proposal-template.md` | Future one-precompile-per-PR process, evidence, attack classes, independent review gate |
| `experiments/compile-spike/results/timings.csv` | 73 timing rows: tier/workload/variant/gas mode/median/min/max/ns per unit/ops per s/repeats/profile |
| `experiments/compile-spike/results/counters.csv` | Steps/fuel/gas, S2 instruction counts, S2b bytecode/static memory, SLH proxy counters |
| `experiments/compile-spike/results/high_water_marks.csv` | S2b peak stack words/call frames/memory for all measured runs incl. SLH proxy |
| `experiments/compile-spike/results/profiles.csv` | Built-in profiles and hard ceilings |
| `experiments/compile-spike/results/s3_compile.csv` | Per-attempt S3 cold compile, warm cache hit, source/dylib sizes |
| `experiments/compile-spike/results/s4_compile.csv` | Per-attempt S4 Cranelift compile |
| `experiments/compile-spike/results/differential.csv` + `differential_summary.csv` | 640 raw outcomes and summary (128 programs × 5 inputs; 0 mismatches) |
| `experiments/compile-spike/results/directed_equivalence.csv` | 15 directed cases across S1/S2/S2b/S3 |
| `experiments/compile-spike/results/precompile_equivalence.csv` | Evidence-only precompile differential counts and gas per op |
| `experiments/compile-spike/results/environment.csv` | Machine/toolchain/timestamp metadata |
| `experiments/compile-spike/src/s2b_opt.rs` | Optimized 256-bit stack VM: peephole fusion/superinstructions, cached top-of-stack, basic-block gas prepayment, validator, interpreter |
| `experiments/compile-spike/src/s2r.rs` | 256-bit register VM: compiler register allocation/ABI lowering, validator, interpreter |
| `experiments/compile-spike/src/fair.rs` | Fair comparison benchmark, correctness/profile/gas/trap checks and differential harness |
| `experiments/compile-spike/results/fair_timings.csv` | Fresh same-build S2b base / optimized stack / 256-bit register timings (12 rows) |
| `experiments/compile-spike/results/fair_counters.csv` | Fair tiers bytecode/instructions/steps/gas/static memory/high-water counters (18 rows incl. SLH proxy) |
| `experiments/compile-spike/results/fair_correctness.csv` | 43 fair correctness/native/profile/gas-equality checks |
| `experiments/compile-spike/results/fair_differential.csv` + `fair_differential_summary.csv` | 640-run fair differential outcomes and summary (0 mismatches, 125 traps, 0 S3 errors) |
| `experiments/compile-spike/results/fair_environment.csv` | Host/toolchain metadata for the fair comparison |

# Precompile candidate study (measured, S2b_opt, gas on)

Status: **measured study / evidence for review** (2026-12-17). This is not an
adoption proposal and does not change the base design: the fair S2b/S2b_opt
paths, the base opcode set and the zero-precompile default remain unchanged.
All candidate and evidence precompile opcodes live only behind the study
compiler/validator opt-in in `experiments/compile-spike/`.

Owner direction under review: *"review potential precompiles we can add to
assist speed; ideally they should be very low level primitives."* This study
measures the lowest-level general family first and algorithm-sized precompiles
only as comparison upper bounds, as requested.

## TL;DR / R1 gate verdict

Owner R1 bars used for this study: **>= 5e4 Keccak-f permutations/s** and
**>= 5e5 256-bit modmuls/s** (both with gas on, on the optimized stack VM).
The earlier north-star 1e5 perms/s and 1e6 modmuls/s are noted separately.

| Question | Measured answer |
|---|---|
| Does any low-level candidate alone reach the Keccak bar? | **No.** Best low-level Keccak result is `LANE_VEC` at **32,016 perms/s**, 1.56x below 5e4 (and 3.12x below 1e5). |
| Does any low-level **set** reach the Keccak bar? | **No.** Best measured low-level combination `COMBO_ALL_LOWLEVEL` is **33,207 perms/s** (1.51x below 5e4) on W1, and **25,179 hashes/s** on the W3 hash chain (1.99x below 5e4). |
| Does a low-level set reach the modmul bar? | **Yes.** Existing wide `MULMOD` opcode exposed through the compiler reaches **1,034,396 modmuls/s** (2.07x bar) alone; `COMBO_ALL_LOWLEVEL` reaches **1,340,350 modmuls/s** (2.68x bar). |
| What reaches the Keccak bar? | Only the **algorithm-sized** evidence precompile `KECCAK_F1600`: **854,166 perms/s** (17.08x bar; 589.5x over pure bytecode) and **95,740 hashes/s** on W3 (1.91x bar). |
| What reaches both bars together? | `UPPER_ALG_COMBO` (`KECCAK_F1600` + `SECP256K1_MULMOD` evidence precompiles): **865,455 perms/s**, **2,631,715 modmuls/s**, W3 **95,234 hashes/s**. Low-level `COMBO_LANEVEC_MULMOD` reaches modmul (1,089,848/s) but not Keccak (32,449/s). |
| Lowest-level recommended path | (1) Expose the **already-existing** wide `MULMOD` opcode to library/compiler lowering without adding a new opcode, **after gas repricing** (provisional gas 8 is under-priced: 2.4x host work/gas vs baseline; worst case 4.3x in the full low-level combo). (2) Review the general lane-array family **LANE_VEC** as the first new low-level precompile candidate: it delivers 22.1x/17.1x on W1/W3 and is the only low-level path within ~1.5x of the Keccak bar, but it does **not** reach the bar as measured. (3) Add `MEMCOPY` and `LIMB32_ADDSUB` only if scalar-mult/bignum priority justifies them; they improve the scalar-mult proxy from 5.5x (`MULMOD` alone) to **20.1x** in the combined low-level set. Defer `L64_ALU` (1.05x) and `MUL64_128` (no gain on 32-bit limbs). If the Keccak bar is a hard gate now, escalate to the algorithm-sized `KECCAK_F1600` proposal (with full adversarial review) or a separate optimization effort on lane-vector calling/kernel overhead. |

All numbers below are medians from one same-machine run of the checked-in
harness; raw samples and environment are in
[`experiments/compile-spike/results/precompile_*.csv`](../experiments/compile-spike/results/precompile_timings.csv).
No extrapolated number is presented as measured.

## Method and evidence

- **VM/compiler:** `S2b_opt` optimized 256-bit stack VM, gas on, default
  resource profile (`1024` stack words, `256` calls, `64 MiB` memory),
  release build, same harness/workloads as the fair stack-vs-register study.
- **Machine:** Apple M5 Pro, 18 cores, 48 GiB RAM, macOS aarch64; `rustc
  1.100.1`, `cargo 1.100.1` (`results/precompile_environment.csv`). Only
  aarch64 was run; a second platform run is still required for a production
  precompile proposal.
- **Reproduction:**

```sh
cd experiments/compile-spike
cargo test --release --offline --features s4 precompile_study
cargo run --release --offline --features s4 --bin bench -- cand --out results
```

The command writes `precompile_timings.csv`, `precompile_counters.csv`,
`precompile_correctness.csv` and `precompile_environment.csv`. The fair
no-precompile tests and `fair` command are unchanged.

- **Workloads (exact same parameters as the fair comparison):**
  W1_perm `n=5` (perms/s), W2_modmul `n=10` (modmuls/s),
  W2_scalarmult `k=deadbeef` on secp256k1 (scalar mults/s, not P-256 and not
  constant-time) and W3_chain `n=100` sampled SHA3-256 hash chain
  (hashes/s; 10^5 extrapolation labeled below). SLH_proxy is a footprint proxy
  and is not used for throughput here.
- **Correctness:** **761/761 checks pass, 0 failures**
  (`results/precompile_correctness.csv`): 48 workload bit-exact matches
  against native Rust, 48 default+researcher profile validations, 84 random
  W1 permutation state matches, 84 random W3 chain matches, 162 each of
  `fp_mul`/`fp_add`/`fp_sub` differential pairs (boundary + seeded random),
  scalar 64-bit rotate/xor/andn/mul64 boundary checks, VPERM invalid-index and
  overlap traps, VPERM valid gather, gas-zero/tight-gas `OutOfGas`,
  deterministic replay, and fairness gating checks (the fair optimizer still
  rejects precompiles/candidate modules).
- **Phase distinction:** this study's opcodes are experimental. They are
  admitted only when a study module sets the opt-in gate; the baseline S2b
  interpreter is not extended to execute them, and fair S2b_opt rejects them.
  Evidence-only `OP_PRECOMPILE_KECCAK_F` / `OP_PRECOMPILE_SECP256K1_MULMOD`
  retain their arbitrary prototype gas constants (200/60) and are labeled
  algorithm upper bounds, excluded from the recommendation.

## Candidate results (alone and in combination)

Rates are units/s at the named workload; ratios in parentheses are speedup vs
the same-run `S2b_opt` baseline (base: W1 1,448.9 perms/s, W2_modmul 33,811
modmuls/s, W2_scalarmult 12.21 scalar mults/s, W3 1,432.1 hashes/s).

| Candidate (kind) | W1 Keccak-f perms/s (x) | W2 256-bit modmul/s (x) | W2 scalar-mult/s (x) | W3 hash chain/s (x) | R1 bars reached / miss |
|---|---:|---:|---:|---:|---|
| `base_opt_stack` (baseline, no precompiles) | 1,448.9 (1.00) | 33,811 (1.00) | 12.21 (1.00) | 1,432.1 (1.00) | none; W1 miss 34.5x, modmul miss 14.8x |
| `L64_ALU` (low-level scalar 64-bit rotate/xor/andn) | 1,521.9 (1.05) | 33,726 (1.00) | 12.22 (1.00) | 1,472.2 (1.03) | none; W1 miss 32.9x, modmul miss 14.8x |
| `LANE_VEC` (low-level 64-bit lane-array xor/andn/rotl/permute) | 32,015.5 (22.10) | 33,540 (0.99) | 12.11 (0.99) | 24,455.0 (17.08) | none; W1 miss **1.56x**, modmul miss 14.9x |
| `LIMB32_ADDSUB` (low-level 32-bit limb add/sub-with-carry) | 1,442.7 (1.00) | 34,978 (1.03) | 13.70 (1.12) | 1,425.8 (1.00) | none; W1 miss 34.7x, modmul miss 14.3x |
| `MUL64_128` (low-level 64x64 widening multiply lo/hi) | 1,444.2 (1.00) | 33,996 (1.00) | 12.36 (1.01) | 1,436.1 (1.00) | none; W1 miss 34.6x, modmul miss 14.7x |
| `WIDE_MULMOD_OPCODE` (existing base `OP_MULMOD` exposed via compiler) | 1,438.0 (0.99) | **1,034,396 (30.59)** | 66.68 (5.46) | 1,423.5 (0.99) | **modmul 2.07x over bar**; W1 miss 34.8x |
| `MEMCOPY` (low-level bulk byte copy) | 1,405.4 (0.97) | 33,651 (0.99) | 12.66 (1.04) | 1,411.5 (0.99) | none; W1 miss 35.6x, modmul miss 14.9x |
| `COMBO_LANEVEC_MULMOD` | 32,448.7 (22.39) | **1,089,848 (32.23)** | 67.62 (5.54) | 24,613.5 (17.19) | **modmul 2.18x over bar**; W1 miss 1.54x |
| `COMBO_ALL_LOWLEVEL` (lane vec + l64 + memcopy on W1/W3; limb+memcopy+wide mulmod on W2) | **33,207.0 (22.92)** | **1,340,350 (39.64)** | **245.28 (20.09)** | **25,178.8 (17.58)** | **modmul 2.68x over bar**; W1 miss **1.51x**, W3 miss **1.99x** |
| `UPPER_KECCAK_F1600` (algorithm upper bound) | **854,166 (589.52)** | 33,647 (0.99) | 12.19 (1.00) | **95,739.7 (66.85)** | **W1 17.08x over bar; W3 1.91x over bar**; modmul miss 14.9x |
| `UPPER_SECP256K1_MULMOD` (curve/algorithm upper bound) | 1,436.4 (0.99) | **2,626,661 (77.69)** | 76.76 (6.29) | 1,414.2 (0.99) | **modmul 5.25x over bar**; W1 miss 34.8x |
| `UPPER_ALG_COMBO` (`KECCAK_F1600` + `SECP256K1_MULMOD`) | **865,455 (597.31)** | **2,631,715 (77.84)** | 76.56 (6.27) | **95,234 (66.50)** | **both bars: W1 17.31x, modmul 5.26x; W3 1.90x** |

Stricter earlier north-star targets: `LANE_VEC` misses 1e5 perms/s by 3.12x;
`COMBO_ALL_LOWLEVEL` misses by 3.01x; `WIDE_MULMOD_OPCODE` slightly exceeds
1e6 modmuls/s (1.03x) and the low-level combo reaches 1.34e6 (1.34x). The
algorithm precompiles exceed both older and newer bars on their algorithms.

W3 extrapolation to the full 10^5 SLH-scale chain (labeled **extrapolated**
from the measured n=100 per-hash cost, loop-independent): baseline ~69.8 s;
`LANE_VEC` ~4.09 s; `COMBO_ALL_LOWLEVEL` ~3.97 s; `KECCAK_F1600` upper bound
~1.05 s. These are projections, not measured 10^5 runs.

### Counter/gas snapshot (per workload unit)

| Candidate | W1 steps/perm; gas/perm | W2 modmul steps; gas | W2 scalar-mult steps; gas | W3 steps/hash; gas/hash | Peak stack (W1/W2/W3) |
|---|---:|---:|---:|---:|---:|
| `base_opt_stack` | 132,609; 741,063 | 5,701; 33,146 | 15,823,071; 91,964,847 | 134,310; 750,448 | 6 / 4 / 6 |
| `LANE_VEC` | 4,845; 33,944 | 5,701; 33,146 | 15,823,071; 91,964,847 | 6,546; 43,171 | 5 / 4 / 5 |
| `LIMB32_ADDSUB` | 132,609; 741,063 | 5,499; 31,994 | 14,181,444; 82,566,779 | 134,310; 750,448 | 6 / 5 / 6 |
| `WIDE_MULMOD_OPCODE` | 132,609; 741,063 | 68; 445 | 2,406,909; 13,682,193 | 134,310; 750,448 | 6 / 3 / 6 |
| `MEMCOPY` | 132,407; 739,915 | 5,578; 32,350 | 15,296,879; 88,544,611 | 134,098; 749,194 | 6 / 4 / 6 |
| `COMBO_ALL_LOWLEVEL` | 4,667; 32,796 | 30; 195 | 422,978; 2,051,499 | 6,359; 41,916 | 5 / 3 / 5 |
| `UPPER_KECCAK_F1600` | 185; 1,384 | 5,701; 33,146 | 15,823,071; 91,964,847 | 1,886; 10,769 | 1 / 4 / 4 |
| `UPPER_SECP256K1_MULMOD` | 132,609; 741,063 | 67; 494 | 2,404,355; 13,807,339 | 134,310; 750,448 | 6 / 2 / 6 |

## Per-candidate assessment

Each row below records the requested generality, trusted-core cost,
determinism/gas calibration and soundness risk. Implementation LOC are the
study-code deltas in this branch (not a production estimate); spec LOC are
production drafting estimates.

### `L64_ALU` — scalar width-64 rotate/xor/andn
- **Measured:** 1.05x W1, 1.03x W3, ~1.00x W2; misses Keccak bar by 32.9x.
- **Generality:** high for 64-bit word workloads (SHA-512, Keccak, SHAKE,
  BLAKE2, ChaCha, Speck/Simon, PRNGs); little direct use for 32-bit SHA-256
  (would need a width-32 sibling) or bignum carry/add.
- **Trusted-core cost:** ~50 study lines (6 scalar opcodes, no immediates);
  small spec (~60-90 lines); new verifier stack effects + gas schedule items;
  boundary/random rotate/xor/andn/mul tests (small KAT set).
- **Determinism/gas:** pure integer wrapping; gas 3 per scalar bit op / 5 for
  mul64, same as base ALU weights; measured gas/ns ~1.05-1.12, close to
  baseline ~1.07-1.12. No dynamic gas.
- **Soundness risk:** low; no memory ranges or aliasing; no native table; only
  width-masking/rotate-mod-64 edge cases. Does not reach R1 and is not
  recommended as a standalone precompile; compiler width specialization,
  not a new precompile, is the cheaper path.

### `LANE_VEC` — lane-array 64-bit VXOR/VANDN/VROTL/VPERM (`0xE8..0xEB`)
- **Measured:** **22.10x W1 (32,016 perms/s), 17.08x W3 (24,455 hashes/s)**;
  unaffected W2 ~1.00x. Misses Keccak bar by 1.56x on W1 and 2.04x on W3
  (in the combined low-level set: 1.51x / 1.99x). Best general low-level
  Keccak candidate.
- **Generality:** high and broad: Keccak-f/SHA3/SHAKE, ChaCha20/Poly1305
  (lane xor/rotate/permute), BLAKE2, SipHash, PRNGs, block ciphers and
  arbitrary lane-table permutations. Not a drop-in for SHA-256's 32-bit lanes
  without a width-32 sibling; polynomial/point arithmetic still needs limb or
  modular-multiply primitives.
- **Trusted-core cost:** ~265 study lines (4 opcodes, chunked memory kernel,
  compiler intrinsics, validator/optimizer effects); production estimate
  ~350-600 spec/impl/test lines plus four separate fixed-domain opcode PRs
  per north-star process. Verifier/gas impact: new dynamic lane gas formula
  and stack effects; requires gas-schedule version/hash gating. Test vectors:
  random lane values, permutation/alias/trap cases, Keccak KAT states.
- **Determinism/gas:** little-endian u64 lanes, wrapping 64-bit ops, no
  unsafe/FFI/float; tested only aarch64. Formula `8 + 1*n` for VXOR/VANDN/VROTL,
  `8 + 3*n` for VPERM plus normal push gas and memory expansion. Calibrated
  measured gas/ns 1.087 (W1) and 1.056 (W3) vs baseline 1.074/1.075 — within
  ~2%, no material under-pricing at n=25 harness sizes. Gas only depends on
  lengths (not lane values) except VPERM trap on out-of-range index.
- **Soundness risk (medium):** memory ranges/alias rules must be enforced
  (see template); VPERM traps on dst/src/idx overlap and out-of-range index.
  In the study kernel a later invalid VPERM index can be reached after earlier
  chunks were written; execution still returns Err(Trap) and exposes no value
  in the terminating VM (no false HOLDS observed), but production must
  prevalidate all indices before any write for atomic trap/memory equivalence.
  Not constant-time if secret indices are supplied; lane arithmetic itself is
  data-independent. Not recommended to claim R1 Keccak as met.

### `LIMB32_ADDSUB` — 32-bit limb add-with-carry / sub-with-borrow
- **Measured:** 1.03x W2 modmul, **1.12x scalar mult**, ~1.00x W1/W3; misses
  bars alone. In `COMBO_ALL_LOWLEVEL` it helps lift scalar mult to 20.1x.
- **Generality:** medium-high for bignum/curves with 32-bit limbs (P-256,
  secp256k1, RSA-style arithmetic); hashes/ciphers do not benefit (a 64-bit
  sibling would be needed for Ed25519/64-bit limbs).
- **Trusted-core cost:** ~100 study lines (2 opcodes, chunked limb kernel);
  spec ~100-150 lines; new stack effects/gas formula; differential add/sub
  boundary vectors (carry/borrow propagation, p-1/1 boundaries).
- **Determinism/gas:** integer little-endian limbs, no host width dependence;
  formula `5 + 1*n` limbs; measured gas/ns ~1.12-1.13, matching baseline.
  Out-of-domain carry/borrow inputs >1 trap before writes.
- **Soundness risk:** low-medium; alias/overlap traps (exact dst==a/b allowed,
  partial overlap traps); carry propagation edge cases covered by boundary
  vectors; no false HOLDS path identified. Modest standalone gain; defer
  unless scalar-mult/bignum roadmap prioritizes it.

### `MUL64_128` — 64x64 widening multiply (lo/hi family)
- **Measured:** ~1.00x on all four workloads (W2 modmul 33,996/s, scalar mult
  12.36/s); misses bars. W2 is written with 32-bit limbs (widest actual
  product is 32x32->64), so the high half has no applicable site in this
  workload; only the low half substitution was exercised (both halves have
  boundary unit checks).
- **Generality:** medium-high for 64-bit-limb bignum/ECC/RSA/SHA-512-style
  arithmetic, but needs a 64-bit-limb workload rewrite to show benefit.
- **Trusted-core cost:** ~30 study lines (2 opcodes); spec ~50-80 lines;
  verifier only stack effects; test lo/hi boundary vectors.
- **Determinism/gas:** pure u128 product split; gas 5, no dynamic component;
  gas/ns tracks baseline (~1.11).
- **Soundness risk:** low; no memory besides stack; overflow of the 128-bit
  intermediate does not exist for u64 operands. No measured win here; defer.

### `WIDE_MULMOD_OPCODE` — existing base `OP_MULMOD` exposed through compiler lowering
- **Measured:** **W2 modmul 1,034,396/s (30.59x, 2.07x bar)**, scalar mult
  66.68/s (5.46x), ~1.00x W1/W3. No new opcode: `OP_MULMOD` already exists in
  the base VM with gas 8; the experiment only changes `fp_mul` emission to
  load two 256-bit words, push the secp modulus, execute `OP_MULMOD`, and
  store the result.
- **Generality:** very high for field arithmetic and bignum modular
  multiplication (curves, RSA, pairing, polynomial arithmetic), not hashes or
  ciphers. Fixed-curve `SECP256K1_MULMOD` is narrower and also much faster in
  native kernel time (385 ns vs 967 ns per modmul here).
- **Trusted-core cost:** **no new opcode/validator effect**; ~20-25 compiler
  lines for library lowering; production requires gas-schedule revision,
  compiler/library intrinsic exposure and domain tests. Triggered test
  vectors: 162 `fp_mul` differential cases plus workloads.
- **Determinism/gas:** **severe under-pricing finding.** Existing gas 8 is
  not calibrated for this native operation. Measured full replacement path
  W2_modmul gas/ns is **0.461** vs baseline 1.121 (~2.4x host work per gas);
  with `COMBO_ALL_LOWLEVEL` it falls to **0.261** (~4.3x host work per gas).
  To match baseline gas/ns, generic `U256::mulmod` needs repricing toward
  ~550 gas/op or a faster calibrated kernel; evidence `SECP256K1_MULMOD` gas
  60 is faster natively and lands at 1.298 gas/ns (slightly safer) but is
  curve-specific. Pure-bytecode equality gas would be ~33k gas/modmul, far
  above the native cost; this is a gas-policy decision for review.
- **Soundness risk (medium):** no aliasing/memory bug in the lowering (the
  arguments are static arrays; loading/storing 32-byte words was checked
  bit-exact on 162 boundary/random `fp_mul` cases and scalar mult). The real
  risk is **gas under-pricing/DoS amplification** if exposed at gas 8, and
  generic `U256::mulmod` is not a hardened constant-time primitive. Reaches
  the modmul bar but is not adoption-ready until repriced and reviewed.

### `MEMCOPY` — bulk byte copy (`0xEE`)
- **Measured:** **~1.03x scalar mult, ~0.98-1.03x others alone**; misses bars
  alone. In `COMBO_ALL_LOWLEVEL` it removes interpreter copy overhead and
  contributes to the 39.6x modmul / 20.1x scalar-mult combination.
- **Generality:** maximal; any array/struct/memory copy, SLH buffer setup,
  byte serialization; no algorithm assumptions.
- **Trusted-core cost:** ~70 study lines (1 opcode, chunked memmove, overlap
  direction); spec ~60-100 lines; stack effect + gas formula; overlap/OOG
  tests.
- **Determinism/gas:** byte-exact little-endian copy; formula `5 + 1` per
  8-byte word (rounded up) plus memory expansion; measured gas/ns ~1.04-1.12
  in isolation, but combination lowers gas/ns (see soundness below).
- **Soundness risk (low-medium):** overlap-safe copy (disjoint/forward/backward)
  and bounds checked; small standalone benefit, so only worth adding with the
  other low-level primitives; combined low-level W2 workloads inherit the
  `MULMOD` under-pricing risk plus cheap copy gas (0.50 gas/ns scalar mult).

### `COMBO_LANEVEC_MULMOD` and `COMBO_ALL_LOWLEVEL`
- **Measured:** `COMBO_LANEVEC_MULMOD` gives 22.4x W1, 32.2x W2 modmul,
  5.5x scalar mult, 17.2x W3, reaching modmul bar but not Keccak.
  `COMBO_ALL_LOWLEVEL` (LANE_VEC + L64_ALU + MEMCOPY on W1/W3; LIMB32_ADDSUB +
  MEMCOPY + wide MULMOD on W2) gives **22.9x W1 (33,207/s), 39.6x modmul
  (1,340,350/s), 20.1x scalar mult (245.3/s), 17.6x W3 (25,179/s)**.
- **R1:** reaches modmul bar by 2.68x; **misses Keccak bar by 1.51x on W1 and
  1.99x on W3**. It is the best low-level candidate set measured.
- **Soundness:** combines the alias/trap profile of LANE_VEC with the
  under-priced WIDE_MULMOD and low-gas bulk-copy path. W2_modmul gas/ns 0.261
  vs baseline 1.121 (**4.3x**) and W2_scalarmult 0.503 vs 1.123 (**2.2x**)
  mean this combination must not be exposed under the provisional gas weights;
  repricing/kernel calibration is a gate.

### Algorithm-sized comparison upper bounds
- **`UPPER_KECCAK_F1600` (existing evidence opcode):** W1 **854,166 perms/s
  (589.5x, 17.08x bar)**, W3 **95,740 hashes/s (66.9x, 1.91x bar)**, both
  under 2k steps/unit, peak stack 1-4 words. Generality: only Keccak-f based
  functions (Keccak/SHA3/SHAKE and SLH-DSA-SHAKE) — not SHA-2, ChaCha,
  Poly1305 or curves. Trusted core: native Keccak kernel + dedicated opcode,
  spec ~150-250 lines and version/gas gating; gas constant 200 is an arbitrary
  evidence prototype (measured gas/ns 1.18 W1, 1.03 W3). Soundness risk: fixed
  200-byte memory range, native kernel is pure Rust deterministic; same
  gating/trap requirements, must be reviewed as its own proposal; excluded from
  base recommendation and from low-level verdicts.
- **`UPPER_SECP256K1_MULMOD` (existing evidence opcode):** W2 modmul
  **2,626,661/s (77.7x, 5.25x bar)**, scalar mult only 76.8/s (6.29x; much
  below the low-level combo's 245.3/s because fp_add/fp_sub/copies still run
  in bytecode). Generality: secp256k1 only; not P-256/Ed25519/RSA. Trusted
  core: fixed-field native kernel + opcode, arbitrary gas 60; measured
  gas/ns 1.30 W2mod (slightly over-priced vs baseline), 1.06 W3 unaffected.
  Soundness: fixed canonical field semantics, native kernel review needed;
  excluded from base recommendation. Generic `WIDE_MULMOD_OPCODE` is more
  general albeit slower natively.
- **SHA-256 compression (algorithm-sized comparison, not exercised):** none of
  the four required workloads executes SHA-256 compression, so its measured
  speedup on all four is **1.00x by non-applicability**; no speedup number is
  invented for it. It is algorithm-sized like KECCAK_F1600 and would benefit
  only SHA-2/SLH-DSA-SHA2 workloads; a separate SHA-2 workload and proposal
  would be required to quantify it. If Keccak/SHA-2 coverage is desired from
  one primitive, the low-level lane family generalizes better but has not
  reached the Keccak bar.

## Gas calibration summary and soundness

- **Provisioned gas vs host cost:** baseline S2b_opt measures ~1.07-1.12
  gas/ns across W1/W2/W3. `LANE_VEC` and low-level W1/W3 combos land within
  ~2% of that ratio; `MEMCOPY`/`LIMB32` alone also track baseline. The
  existing `OP_MULMOD` at gas 8 is **2.4x under-priced** on W2_modmul alone and
  **4.3x** in the all-low-level combo; this is the largest gas risk found.
- **No false HOLDS path observed in this study:** all study opcodes are behind
  the study gate; fair `optimize_s2b_module` rejects precompiles/candidates;
  `Err(OutOfGas)`/`Err(Trap)` are returned for low gas and invalid inputs and
  no value/HOLDS is produced; replay is bit-deterministic. The study is **not
  wired to the certificate/verdict engine**, so it cannot and does not claim
  certificate soundness.
- **Residual blockers before any production proposal:** atomic trap
  prevalidation for VPERM, manifest/gas-schedule hash/version gating beyond
  `precompiles_allowed`, exact gas-formula/reference-bytecode derivation or
  equality analysis, second-platform determinism run, and independent
  adversarial review. See the filled template below for the concrete LANE_VEC
  proposal gaps.

## Recommended minimal set and ordering

1. **Expose existing wide `MULMOD` (`OP_MULMOD`) through the compiler/library —
   no new opcode; gas schedule revision is the actual proposal work.**
   It alone reaches the modmul R1 bar (1,034,396/s = 2.07x) with general
   bignum/curve applicability. Do not ship at gas 8; calibrate/optimize the
   native generic kernel (or define a calibrated gas formula) and run the full
   proposal/adversarial-review gate. This is the lowest-trust-cost, highest-
   generality step and requires no new trusted opcode if the gas schedule can
   be changed safely.
2. **Review `LANE_VEC` (`VXOR64`, `VANDN64`, `VROTL64`, `VPERM64`) as the first
   new low-level precompile family — four separate fixed-domain PRs, one per
   opcode, under the north-star review process.** It is the best general
   low-level Keccak path (22.1x W1 / 17.1x W3) and is within ~1.5x of the R1
   Keccak bar, but **does not reach it as measured**. First optimize/evaluate
   the remaining calling-convention/index-constant overhead; if the Keccak bar
   remains a hard gate, escalate to the algorithm-sized `KECCAK_F1600`
   proposal or a separate architecture decision. The filled proposal template
   below covers this family.
3. **Optional follow-ons after (1) and (2): `MEMCOPY`, then
   `LIMB32_ADDSUB`.** They are low-risk, low-level, general bignum/memory
   primitives; together with (1)+(2) they produce the best measured low-level
   set (`COMBO_ALL_LOWLEVEL`: W1 33,207/s, modmul 1,340,350/s, scalar mult
   245.3/s, W3 25,179/s) and materially improve scalar-mult throughput.
4. **Defer:** `L64_ALU` (1.05x, compiler specialization likely cheaper),
   `MUL64_128` (no 32-bit-limb gain here; needs 64-bit-limb workload),
   and algorithm-sized `SHA-256 compression` (unmeasured on these workloads).
   Keep `KECCAK_F1600` / `SECP256K1_MULMOD` as labeled comparison upper bounds
   only; do not adopt algorithm-sized precompiles as part of a low-level base
   set without the same full review.

---

# Filled precompile proposal template — TOP new low-level candidate

Source template: [`experiments/compile-spike/spec/precompile-proposal-template.md`](../experiments/compile-spike/spec/precompile-proposal-template.md).
Template note: one production PR proposes one fixed-domain operation. This
filled template covers the **LANE64 family** (`VXOR64`, `VANDN64`, `VROTL64`,
`VPERM64`) because the measured Keccak path uses all four; each opcode is a
separate fixed-domain pure operation and must land as its own PR with its own
adversarial review under the north-star process. The family is the top **new**
precompile candidate; step 0 (`MULMOD` exposure) needs no new opcode and is
proposed separately as a gas-schedule/compiler change.

## 1. Proposal identity and exact semantics

- **Mnemonics / proposed study opcode bytes:** `VXOR64` `0xE8`, `VANDN64`
  `0xE9`, `VROTL64` `0xEA`, `VPERM64` `0xEB`; gas schedule
  `study-lane64-v0`; spec version `draft-1` (study-only, not production
  assigned).
- **Stack inputs (top of stack first; all operands popped, none pushed):**
  - `VXOR64`: `n, b_ptr, a_ptr, dst_ptr`. For `i in 0..n`:
    `dst[i] = a[i] XOR b[i]` over 64-bit lanes.
  - `VANDN64`: `n, b_ptr, a_ptr, dst_ptr`. For `i in 0..n`:
    `dst[i] = (NOT a[i]) AND b[i]` over 64-bit lanes (`NOT` masks to 64 bits).
  - `VROTL64`: `n, shifts_ptr, src_ptr, dst_ptr`. For `i in 0..n`:
    `dst[i] = rotl64(src[i], shifts[i] mod 64)`.
  - `VPERM64`: `n, idx_ptr, slen, src_ptr, dst_ptr`. For `i in 0..n`:
    `dst[i] = src[idx[i]]` where `idx[i]` is read as a 64-bit lane index and
    must satisfy `idx[i] < slen`, otherwise `Trap` (no value); `slen` is the
    number of 64-bit source lanes.
- **Representation and domain:** memory is the VM's byte-addressed linear
  memory, little-endian u64 lanes (`ptr + i*8`); unaligned pointers are
  allowed and lane addresses need not be 8-byte aligned. Pointer operands use
  the VM's `addr_of` rule: upper 192 bits must be zero, else
  `MemoryOutOfBounds`. Lane counts `n`/`slen` must have zero upper 192 bits
  and fit `usize`; byte counts are `n*8` (or `slen*8`) with checked
  multiplication; `ptr + bytes` must not overflow or exceed the active
  resource profile's memory cap, else `MemoryOutOfBounds` (or profile
  `UNKNOWN` at the verdict layer, never `HOLDS`). `n=0` is a defined no-op
  after base gas and stack/pointer validation (no memory touched for the
  zero-length ranges). `VPERM64` with `slen=0` and `n>0` traps on the first
  index (every `idx >= 0`).
- **Output range / aliasing:** output is exactly `n` lanes at `dst_ptr`.
  - `VXOR64`/`VANDN64`: `dst` may equal `a_ptr` or `b_ptr` exactly (in-place
    allowed, reducing lane semantics are elementwise); arbitrary disjoint
    inputs are allowed; **partial overlap** between `dst` and either input is
    `Trap` (checked before writes). Input-input overlap is allowed.
  - `VROTL64`: `dst` may equal `src_ptr` or `shifts_ptr` exactly; partial
    overlap traps.
  - `VPERM64`: `dst` must be disjoint from both `src` and `idx` ranges; any
    overlap traps (out-of-place only). `src` and `idx` may overlap each other
    (both are read-only inputs).
- **Boundary behavior:** all-zero/all-ones lanes, `n=0`, `n=1`,
  `shifts[i]` values `0`, `1`, `63`, `64`, `u64::MAX` (masked mod 64),
  `idx[i] = slen-1` (defined last lane) versus `idx[i] = slen` (trap),
  non-canonical high bits in pointer/length words (bounds trap), access at
  memory cap and one past cap (bounds trap), partial ranges and expansion
  during the opcode (all ranges ensured/charged before reads/writes).
- **Stack/limits/control flow:** fixed stack effect (`pops 4`, no pushes for
  VXOR/VANDN/VROTL; `pops 5` for VPERM), no call depth change, no hidden
  state, no gas/introspection opcode. `VPERM64` invalid-index trap is
  observable as `Err(Trap)`; production implementation must prevalidate all
  indices before any destination write so a trap leaves no partial output
  (study implementation currently chunk-validates/writes and is a known
  blocker; see §7).
- **Base expressibility:** each operation is a simple loop over u64 lanes in
  the base toy language/base bytecode (the pure `programs/w1.mbt` commits the
  full Keccak reference; dedicated one-loop pure reference functions per
  primitive are required before final proposal — see §2).

## 2. Canonical reference bytecode implementation (in repo)

- Pure reference programs: `experiments/compile-spike/programs/w1.mbt`
  (Keccak-f/SHA3 end-to-end reference; source SHA-256 prefix/suffix
  `dd7ddb2b…ede70e`), `programs/w2.mbt` (`df388a07…b37514`) and
  `programs/w3.mbt` (`9b56a7c4…cb5aa2`); study variants are
  `programs/study/w1_vec.mbt` (`a506eff4…e1e23a`) and
  `programs/study/w3_vec.mbt` (`7f84e794…cfab`). Run with zero precompiles
  via the fair `S2b_opt` compiler. Full SHA-256 digests are in the PR
  evidence / results environment notes; prefixes/suffixes are used here to
  avoid long high-entropy literals.
- Build/reproduce command: `cargo run --release --offline --features s4 --bin
  bench -- cand --out results` (study) and `... fair --out results` (pure
  baseline). The pure workload bytecode size and static memory are recorded in
  `results/precompile_counters.csv`; e.g. W1 base bytecode 6,215 B, W3 3,233 B.
- **Gap before proposal acceptance:** a dedicated canonical pure-loop
  reference function per opcode (`VXOR64`, `VANDN64`, `VROTL64`, `VPERM64`)
  with checked-in bytecode bytes, stable compiler/VM/gas-schedule content hash
  and per-op gas oracle is not yet added; the current reference is the
  end-to-end W1/W3 pure program and the study harness. This is
  required evidence for §8 and must be produced before adoption.

## 3. Differential tests and KAT vectors

- **Executed in this study:** 761/761 correctness checks pass
  (`results/precompile_correctness.csv`): 84 seeded random 64-bit W1
  permutation states (`native::w1::w1_perm` vs lane-vec module), 84 random W3
  chains n=2, 48 workload bit-exact native matches (all candidates), 48
  default+researcher profile validations, 162 each `fp_mul`/`fp_add`/`fp_sub`
  boundary/random pairs (for W2-side candidates), VPERM invalid-index
  (`idx=25 >= slen=25`) trap, VPERM exact-overlap trap, valid gather test,
  scalar rotate/xor/andn/mul64 boundary test, zero/tight gas `OutOfGas` and
  deterministic replay, fair-optimizer gating rejection.
- **Out-of-domain:** VPERM `idx >= slen` traps; overlap traps; upper-192-bit
  nonzero pointer/length and cap-crossing rules are implemented via `addr_of`
  / `checked_mul` / `ensure_mem`, but direct huge-pointer toy programs cannot
  be expressed in the toy source (needs raw-bytecode negative tests in the
  production PR); partial-overlap traps for elementwise ops have code checks
  but need dedicated tests.
- **Gating:** fair `optimize_s2b_module` rejects precompiles/candidate modules
  (tested); study modules validate under default and researcher-large profiles
  (48 checks). Production decoder/validator must hash/version-gate the gas
  schedule and opcode table, not just a bool flag.
- **Determinism:** bit-exact pure integer semantics; no host endianness
  dependence (explicit little-endian loads/stores), no floats/unsafe/FFI.
  Only aarch64/macOS was measured; a second architecture (x86_64) run or
  declared software fallback is required before acceptance.

## 4. Measured speedup on named workloads (with and without)

- **Workloads / baseline:** W1_perm n=5 pure `S2b_opt` 1,448.9 perms/s;
  W2_modmul n=10 33,811/s; W2_scalarmult k=deadbeef 12.21/s; W3_chain n=100
  1,432.1 hashes/s. Gas on, default profile, Apple M5 Pro (see environment
  CSV).
- **LANE_VEC end-to-end (includes argument pushes, memory expansion and call
  overhead; no separate opcode-only microbenchmark):**
  W1_perm **32,015.5 perms/s (22.10x)**, 31,235 ns/perm, 33,944 gas/perm;
  W3_chain **24,455.0 hashes/s (17.08x)**, 40,891 ns/hash, 43,171 gas/hash.
  W2 workloads are unchanged (~0.99x).
- **With low-level additions:** `COMBO_ALL_LOWLEVEL` W1 **33,207.0/s (22.92x)**,
  W2_modmul **1,340,350/s (39.64x)**, W2_scalarmult **245.28/s (20.09x)**,
  W3 **25,178.8/s (17.58x)**.
- **R1:** Keccak bar 5e4 perms/s is missed by 1.56x (LANE_VEC) / 1.51x
  (combined); modmul bar 5e5/s is reached by the wide-MULMOD combination
  (2.68x). Raw CSVs: `results/precompile_timings.csv`,
  `results/precompile_counters.csv`, `results/precompile_environment.csv`;
  reproduction command in Method. W3 10^5 full-chain figures are
  extrapolations (n=100 sampled). All source hashes are recorded in the PR
  body/evidence; key file hashes: W1 `dd7ddb2b...ede70e`,
  w1_vec `a506eff4...e1e23a`, W2 `df388a07...b37514`,
  w2_limb `36a75188…3162cc`, w3_vec `7f84e794...cfab`.

## 5. Proposed gas formula / constant and derivation

- **Formula for LANE64 (study `study-lane64-v0`):**
  - static base per opcode: **8 gas**;
  - dynamic lane work: **1 gas per lane** for VXOR64/VANDN64/VROTL64;
    **3 gas per lane** for VPERM64;
  - plus normal stack push gas (operands are constants/addresses in the
    compiled call site), plus memory expansion charged once per memory range
    (`3*words + words^2/512` difference from current profile memory), plus
    normal call/frame gas;
  - all size arithmetic is checked (`n*8`, `n*3`), overflow traps
    `MemoryOutOfBounds`/`OutOfGas`; lane counts/pointers are bounded to the
    active profile so host work is O(n) with a 3-pass constant factor.
  - charge order in study VM: base gas via block prepay/`begin_inst`, then
    dynamic lane gas, then memory expansion for each range, then alias/range
    validation, then kernel work (VPERM traps after charging full lane gas).
- **Derivation/calibration:** baseline S2b_opt ~1.07-1.12 gas/ns. With this
  formula LANE_VEC W1 = 33,944 gas/perm / 31,235 ns = **1.087 gas/ns**
  (base 1.074), W3 = 43,171 / 40,891 ns = **1.056 gas/ns** (base 1.075):
  within ~2%, so host work per gas is not amplified relative to baseline on
  these workloads.
- **Under-pricing analysis:** large `n` is linear in native loops and charged
  per lane; memory expansion is charged before writes; VPERM traps charge the
  full dynamic gas before index checks; repeated calls are additive. Residual
  risk: VPERM trap path and VPERM cache-unfriendly indices may do more host
  work per gas than dense sequences; production should measure worst-case
  random-index VPERM and huge-range cases. Do not confuse this calibrated
  schedule with the existing `OP_MULMOD` gas 8 finding in the main study
  (2.4x-4.3x under-priced; separate gas revision required).
- **Over-pricing analysis:** at small `n` the 8-gas base plus push gas is
  cheaper than a pure bytecode loop over one lane, so normal small calls are
  not overpriced; exact worst-case deviation from pure bytecode gas requires
  the dedicated reference-loop oracle (§2 gap). The default template rule
  (equal gas to reference bytecode) would set gas higher and erase gas
  savings but preserve OOG equivalence; this calibrated schedule is a
  deliberate deviation requiring reviewer approval and a gas-schedule version
  bump. Gas metering is invisible to program semantics; gas used is recorded
  in `ExecResult` for replay/certificates.

## 6. Trusted-core impact and implementation surface

- **Native kernel:** pure Rust in `src/s2b_opt.rs` study arms (no unsafe, FFI,
  external crypto dependencies, floats or host crypto dispatch); chunked
  `[u8;512]` scratch buffers in the optimized interpreter; lane arithmetic
  uses wrapping u64/rotate_left; little-endian explicit conversion.
- **Spec/manifest surface:** four opcode values + stack effects + validator
  checks; gas-schedule `study-lane64-v0`; module opt-in currently
  `precompiles_allowed` (study only). Production must add opcode-table/gas
  hash/version gating, compiler emission rules and domain/alias checks; old
  modules stay replayable under old schedule/version and candidate opcodes are
  rejected when disabled.
- **Trusted-core inventory (production):** T1 four opcode definitions and
  encoded behavior; T2 stack-effect/validator rules; T3 gas formula/version
  and overflow bounds; T4 native lane kernel (pure integer, deterministic);
  T5 compiler intrinsic emission rules restricting array-variable operands;
  T6 manifest/gas-hash version gates (not yet implemented — required);
  T7 test suite/KAT harness. Study surface ~265 lines in `s2b_vm.rs` +
  `s2b_compiler.rs` + `s2b_opt.rs` (study-gated) plus 1,028-line harness and
  793 lines of study program variants; production estimate ~350-600 lines
  including spec/verifier/tests.
- **Cross-platform:** integer-only semantics are portable; explicit
  little-endian byte conversion avoids host endianness. Only aarch64 measured;
  x86_64 reproduction/software fallback is an open item.

## 7. Adversarial reviewer attack classes (attempted in study)

1. **Non-equivalence edge/domain:** 84 random + all-zero/all-ones W1 states,
   84 random W3 chains, 162 W2 boundary/random pairs, scalar rotate/xor/andn/
   mul64 boundaries — all pass. No divergence on valid domain. Official
   per-op KATs and dedicated pure reference loops remain to be added.
2. **Gas under-pricing/formula/overflow:** calibrated gas/ns within ~2% of
   baseline on W1/W3; checked `n*8`/`n*3`, lane/pointer high-bit rules and
   memory expansion. Residual/blocker: VPERM trap path charges full gas;
   worst-case random-index performance and huge-claimed-length negative tests
   need production tests; existing `OP_MULMOD` gas 8 is separately and
   strongly under-priced in W2 combos.
3. **Out-of-bounds memory:** `addr_of` rejects upper 192-bit pointers; checked
   multiplication; `ensure_mem` on every range before reads/writes; zero-length
   defined; cap rules inherited from profile. VPERM invalid index/overlap trap
   tested; direct cap-crossing toy test not expressible (raw-bytecode tests
   required).
4. **Aliasing/overlap:** exact in-place dst==a/b/src used in W1 vector path
   and validated by random Keccak states; VPERM overlap traps; partial overlap
   for elementwise ops traps in code but needs dedicated negative vectors.
5. **Cross-platform nondeterminism:** explicit little-endian conversions and
   wrapping integer ops; no unsafe/FFI/float. Only aarch64 measured; x86_64
   run/fallback is a blocker for proposal acceptance.
6. **Version/cache/manifest mismatch:** fair optimizer rejects precompile/
   candidate modules; study gate works in tests. Production hash/version
   gating is not implemented yet (blocker).
7. **Invalid-input trap divergence:** VPERM invalid index and overlap trap as
   designed; OOG traps return `Err`; no value/HOLDS on trap. **Known blocker:**
   study VPERM chunk validation can write earlier output chunks before a later
   out-of-range index traps; terminating VM hides this from output, but
   production must prevalidate all indices before writes to match atomic trap
   memory semantics.
8. **Compiler/verifier/stack typing:** validator/optimizer effects and stack
   bounds validate all 48 candidate/workload modules under both profiles;
   intrinsic lowering accepts only array-variable args and study mode; no
   jump-into-immediate exists; fair baseline untouched. Compiler intrinsic
   staging with nested calls is not exercised (source uses simple variables)
   and must be tested in production.
9. **Gas undercount/metering:** zero-gas and gas_used-1 `OutOfGas` tests pass;
   dynamic gas charged via `GState::charge`; deterministic replay gas/steps/
   value match; block prepay fallback tested. No double charge. Exact
   reference-bytecode gas equality not achieved/derived yet (open).
10. **Certificate/replay disagreement:** study harness is not connected to the
    verdict/certificate engine; it makes no HOLDS claim. Replay is
    deterministic for valid inputs and traps return `Err` (never HOLDS);
    production integration must record the full profile + gas/opcode version
    and replay under them; this is an open pre-adoption gate.

## 8. CI and evidence checklist

- [ ] Pure reference per-op implementation present/runnable without
  precompiles — **partially**: end-to-end `programs/w1.mbt`/`w3.mbt` pure
  reference exists; per-op canonical loop functions + stable hashes missing.
- [x] Differential/KAT suite for measured domain passes (761/761 checks,
  including random/boundary/trap/gating); production KAT expansion open.
- [x] Out-of-domain/validator/gating study tests pass; raw-bytecode OOB and
  partial-overlap negative tests open.
- [x] Measured speedup CSV + environment + reproduction command in PR
  (`results/precompile_*.csv`).
- [ ] Gas formula derivation + exact reference-gas equality/under-pricing
  worst-case tests — calibrated formula + baseline ratio present; reference
  equality/worst-case negative tests open.
- [ ] Trusted-core inventory/spec diff + manifest hash/version gating —
  inventory above; production spec/gating not implemented yet.
- [ ] Cross-platform determinism evidence — only aarch64 measured; x86_64
  run/fallback open.
- [x] Raw results labeled; extrapolations clearly marked (W3 10^5 labeled).
- [x] Base opcode set/fair tests unchanged; fair optimizer rejects candidate
  modules (tested).

## 9. Independent adversarial review gate

- The author/implementer may not be the sole approver. Acceptance requires an
  **independent reviewer** (separate thread/agent or person) with a
  read-only charter to attack §7 and inspect §2-§6 evidence, plus green CI,
  mergeable state and standing repository merge rules.
- Current status: **awaiting independent review**. The review must end with
  explicit `APPROVE` or `REJECT` and concrete blockers; a REJECT blocks merge
  until fixed and re-reviewed on the new head. Gas-schedule/spec version
  changes require the same gate again. No merge is requested by this study
  PR before that gate (and any owner merge approval) is satisfied.

---

## Reproducibility/evidence index

- Harness: `experiments/compile-spike/src/precompile_study.rs`; CLI
  `bench cand --out results`.
- Raw CSVs:
  [`results/precompile_timings.csv`](../experiments/compile-spike/results/precompile_timings.csv),
  [`results/precompile_counters.csv`](../experiments/compile-spike/results/precompile_counters.csv),
  [`results/precompile_correctness.csv`](../experiments/compile-spike/results/precompile_correctness.csv),
  [`results/precompile_environment.csv`](../experiments/compile-spike/results/precompile_environment.csv).
- Study program variants: `experiments/compile-spike/programs/study/` (W1/W3
  lane-vector Keccak, W2 limb32, W2 mul64).
- Fair comparison baseline unchanged: `design/compile-vs-interpret-analysis.md`
  and `experiments/compile-spike/results/fair_*.csv`.

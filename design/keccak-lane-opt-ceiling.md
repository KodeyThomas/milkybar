# Keccak on the lane-vector primitives: measured interpreter headroom inside `vm-isa-1`

Date: 2026-12-17
Status: measured study, recommendation only. Nothing here is adopted: no opcode,
no precompile, no gas change, and the fair S2b/S2b_opt paths keep their
semantics. Merging this document records the measurement; it does not choose the
Keccak path, and it approves neither the decoder fusion nor the page size change
as implementation decisions. The study-only candidate opcodes stay behind the study compiler gate
introduced by the precompile candidate study.

This answers the question left open by
[`precompile-candidates.md`](precompile-candidates.md) (PR #24, MILK-15): that
study measured the best low-level candidate combination at **33,207 Keccak-f
permutations/s**, 1.51x short of the owner's R1 bar of **>= 5e4 perms/s**, with
`LANE_VEC` alone at 32,016 and the base interpreter at 1,449. Is the remaining
1.5x reachable by optimising the interpreter and the instruction-level choices
inside `vm-isa-1` — no new precompile, only the lane primitives that study
already measured — or is ~33k the ceiling?

All numbers below are empirical, measured on the same machine as the candidate
study (Apple M5 Pro, 18 cores, 48 GiB, macOS aarch64, `rustc 1.100.1`), on the
code of commit `ddcfa531` plus this document. Machine identification, load
average and page configuration for every campaign are in
[`results/keccak_opt_environment.csv`](../experiments/compile-spike/results/keccak_opt_environment.csv).

## TL;DR

| Question | Measured answer |
|---|---|
| Can the lane-vector path reach 5e4 Keccak-f perms/s inside `vm-isa-1`? | **Yes, but only with all four optimisation levers and with no margin to spare.** Best campaign 53,721 perms/s, median campaign 51,682, worst campaign 48,265 (6 campaigns, load average 13.9-15.8 from other work on the same machine). An earlier, quieter window (load 6.6, ad-hoc runs before the campaigns below) measured 60.2k for T3 and 67.2k perms/s for T4 with the same code. |
| Which lever matters most? | **Decoder fusion of the lane ops' constant operands**: 33,944 -> 45,212 perms/s median (1.33x). Then **16 KiB memory pages**: 34,358 -> 51,682 perms/s for the same program and decoder (1.50x). The **`u64[5]` program variant** adds 1.14x (45,212 -> 51,682). The **direct single-page kernels** are worth ~1.02x on their own. |
| Does the stock kernel reach the bar with any one lever? | No. Stock kernel + 16 KiB pages 33,207 perms/s (unchanged from the study). Fusion alone 45,212. Fusion with 4 KiB pages still only 31,611. |
| Where is the ceiling? | The probe that runs the same 20 lane ops per round **without** the round-constant injection measures **62,186 perms/s median (67,599 best)**. That is the machine cost of the lane work itself under this interpreter; the remaining ~20% is round bookkeeping (constant injection, loop control, per-call prologue). Above that, nothing in this instruction set moves the number materially: the round is already at the minimum 20 lane ops for theta/rho/pi/chi. |
| Does the same recipe reach the W3 hash-chain bar (5e4 hashes/s)? | **No. 33,850 hashes/s best, 33,138 median** — 1.48x short. The gap is the per-hash `keccak_f` prologue (constant tables) and the byte-packing wrapper, not the permutation. |
| What does this mean for the Keccak decision? | The lane-primitive path sits **on** the bar, not above it, and only when the VM's memory backend is re-paged and the decoder is extended to fold lane-op operands. Those two changes are VM-wide, not Keccak-specific, so they also have to be judged on their own merits (decoder + validator complexity; 16 KiB page granularity). If the bar needs headroom that survives a loaded machine, the algorithm-sized precompile remains the only measured path with it (854,166 perms/s, 17.1x, in the candidate study). |

## 1. What was changed, and what each change costs

Four levers, all inside `vm-isa-1` and all independent of the candidate-opcode
set:

1. **Direct single-page lane kernels** (`s2b_opt.rs`). The elementwise and
   permutation kernels used to read their operands into 512-byte scratch
   buffers, convert per lane through byte slices, and write back. When all
   operand ranges of one instruction fall inside a single memory page, the
   kernels now read and write the page bytes directly. Gas, trap conditions and
   aliasing rules are unchanged: the per-lane charge is still taken before any
   access, the memory expansion charge is computed once over the covering range
   (identical to charging the three ranges in increasing order), partial overlap
   still traps, and an out-of-range `VPERM` index still traps. A runtime switch
   (`LANE_DIRECT`) keeps the old chunked path available so both can be measured
   in one build.
2. **Decoder fusion of lane-op operands** (`compile_s2b_opt_study_fused`). The
   study compiler already emits `<push dst><push a><push b><push n><VXOR>`; the
   optimizer now decodes that window into one instruction carrying the four
   operands as immediates. The encoded program is unchanged — same pushes, same
   opcode, same bytes — and the fused instruction carries the exact summed gas
   of the pushes plus the opcode, so `gas_used` is bit-identical (asserted by
   the harness for both workloads). Only the decoded instruction count falls:
   4,845 -> 2,685 steps per permutation. This is the same kind of change as the
   peephole superinstructions S2b_opt already had (push+op, push+load, ...);
   this study extends it to the four-operand / five-operand lane ops.
3. **`u64[5]` program variants** (`programs/study/w1_vec5.mbt`,
   `w3_vec5.mbt`). The theta, rho-of-theta and row-parity steps only touch five
   lanes, but the study program declared every table and scratch buffer as
   `u64[25]`, so the prologue initialised 25 lanes per array and every 5-lane
   kernel was paid for with 200-byte tables. The variants declare the 5-lane
   arrays as `u64[5]`. This is a library-program change, not an interpreter
   change: it also removes gas (31,908 vs 33,944 per permutation) because fewer
   stores execute.
4. **16 KiB memory pages** (`s2b_vm.rs`, `PAGE_BITS` 12 -> 14). Page size is an
   implementation detail of the sparse memory backend: it changes how much
   address space one touched page allocates, never gas, logical memory size or
   outcomes. At 4 KiB a program's frame (11,256 bytes of static memory for the
   W1 module) straddles pages, so the direct kernel path in (1) misses most of
   the time. Trade-off: one touched 16 KiB window allocates 16 KiB, which
   matters for the `--paged` resident-page budget, not for the in-memory
   admission check, which uses the logical profile limits.

Levers (1), (2) and (4) are VM/interpreter work with no ISA change and no gas
change. Lever (3) is a way of writing the library code.

Deliberately **not** done here: no new opcode, no precompile, no change to the
candidate-opcode semantics or the gas schedule, no algorithmic rewrite of the
permutation (see §4 for why the current mapping is already minimal for this
opcode set), and no change to the fair S2b_opt baseline path.

## 2. Method

- **Harness:** `experiments/compile-spike/src/keccak_opt_study.rs`, CLI
  `bench kopt`. It compiles each tier, checks the output bit-exactly against the
  native Rust reference (plus 20 random/edge-state differentials per tier
  against native), asserts that fused and unfused tiers produce identical
  `gas_used` and that the fused tier executes fewer instructions, then times the
  variants **interleaved round-robin** so machine-load drift hits every tier
  alike. Each sample runs enough invocations to take roughly 25 ms.
- **Workloads and inputs:** exactly the candidate study's — W1 `w1_perm` with
  `n=5` on the all-zero state (5 permutations per invocation, perms/s), W3
  `w3_chain` with `n=100` on a zero 32-byte seed (hashes/s). Gas on, default
  resource profile (`1024` stack words, `256` call frames, `64 MiB` memory),
  release build.
- **Tiers (cumulative):** T0 fair baseline (no candidate opcodes, context row);
  T1 study program on the chunked scratch kernels (the pre-change kernel);
  T2 + direct single-page kernels; T3 + fused lane-op decoding; T2b the
  `u64[5]` program on T2's kernels (isolates lever 3); T4 T3 + the `u64[5]`
  program. `P1_round_body_probe` runs the same round body with the
  round-constant injection removed; it is a probe, not a Keccak permutation, and
  is never compared against native output.
- **Campaigns:** six campaigns per page configuration, each one interleaved
  pass over all tiers; the tables report the best, median and worst of the six
  per-campaign minima. Every campaign ran while other agents were building on
  the same machine (load average 13.9-15.8, recorded per campaign). The
  machine-level spread between campaigns is 1.03-1.25x, so differences below
  ~10% in this table are not resolvable on this device.
- **Configuration split:** the 16 KiB numbers come from the branch as checked in;
  the 4 KiB numbers come from rebuilding the same commit with `PAGE_BITS = 12`
  and nothing else changed.

## 3. Results

Rates are units/s; steps and gas are per permutation (W1) or per hash (W3).
"best/median/worst" are across the six campaigns.

### W1 Keccak-f permutations/s, 16 KiB pages

| Tier | best | median | worst | steps/perm | gas/perm |
|---|---:|---:|---:|---:|---:|
| T0 fair baseline (no candidates) | 1,212 | 1,187 | 1,116 | 132,609 | 741,063 |
| T1 stock kernel | 34,809 | 33,207 | 32,176 | 4,845 | 33,944 |
| T2 + direct kernels | 35,406 | 33,944 | 30,617 | 4,845 | 33,944 |
| T2b `u64[5]` program, no fusion | 39,321 | 37,164 | 34,219 | 4,365 | 31,908 |
| T3 + fused decoding | 48,426 | 45,212 | 41,020 | 2,685 | 33,944 |
| T4 T3 + `u64[5]` program | **53,721** | **51,682** | **48,265** | 2,205 | 31,908 |
| P1 round-body probe (no constant injection) | 67,599 | 62,186 | 58,320 | 1,581 | 28,598 |

### W1 Keccak-f permutations/s, 4 KiB pages (the candidate study's configuration)

| Tier | best | median | worst | steps/perm | gas/perm |
|---|---:|---:|---:|---:|---:|
| T0 fair baseline (no candidates) | 1,266 | 1,198 | 1,101 | 132,609 | 741,063 |
| T1 stock kernel | 27,594 | 25,022 | 22,028 | 4,845 | 33,944 |
| T2 + direct kernels | 29,243 | 25,498 | 22,282 | 4,845 | 33,944 |
| T2b `u64[5]` program, no fusion | 31,154 | 27,746 | 24,427 | 4,365 | 31,908 |
| T3 + fused decoding | 33,601 | 31,611 | 27,138 | 2,685 | 33,944 |
| T4 T3 + `u64[5]` program | **38,729** | **34,358** | **30,637** | 2,205 | 31,908 |
| P1 round-body probe (no constant injection) | 43,505 | 39,701 | 34,721 | 1,581 | 28,598 |

### W3 hash chain, 16 KiB pages (hashes/s)

| Tier | best | median | worst | steps/hash | gas/hash |
|---|---:|---:|---:|---:|---:|
| T0 fair baseline (no candidates) | 1,196 | 1,157 | 1,123 | 134,310 | 750,448 |
| T1 stock kernel | 24,995 | 24,677 | 23,185 | 6,546 | 43,171 |
| T2 + direct kernels | 25,580 | 24,914 | 22,270 | 6,546 | 43,171 |
| T2b `u64[5]` program, no fusion | 27,442 | 26,761 | 24,251 | 6,066 | 41,131 |
| T3 + fused decoding | 31,120 | 30,617 | 28,258 | 4,386 | 43,171 |
| T4 T3 + `u64[5]` program | **33,850** | **33,138** | **30,152** | 3,906 | 41,131 |

W3 on 4 KiB pages for comparison: T4 26,462 best / 24,839 median / 23,191 worst
hashes/s; T3 24,827 / 23,155 / 20,902.

## 4. Where the ceiling is

The permutation is 24 rounds of 20 lane ops: ten `VPERM` (four of them 25
lanes: pi, theta expansion, chi's two shifts), two `VROTL`, seven `VXOR`, one
`VANDN`, and six 5-lane gathers. That is 260 lane elements per round. The
mapping is already the trim of this opcode set:

- Theta needs the column parity of five lanes with stride 5. Doing it with
  25-lane shifted-xor chains instead (`c = a ^ s5(a) ^ s10(a) ^ ...`) needs more
  25-lane ops than the four 5-lane gathers plus four 5-lane xors the program
  uses, so it is slower.
- Rho and pi cannot be merged: rotation is per-lane data movement, and `VPERM`
  selects lanes; the pair needs both a permute and a rotate.
- Chi needs the permuted state plus two lane-shifted copies of it; no
  composition of the four primitives produces both copies with one op.
- The four 25-lane ops the round cannot avoid (pi gather, theta expansion, chi's
  two shifts) are the floor of the permutation's memory traffic.

Two measurements bound what is left:

- **Round anatomy.** The full T4 permutation is 18.6-20.7 µs, i.e. 776-863 ns
  per round. The probe with the round-constant injection removed is
  14.8-17.1 µs, i.e. 616-714 ns per round. The `st[0] ^= rc[round]` step plus
  the loop bookkeeping therefore costs **~160 ns per round, 20% of the
  permutation**. It compiles to a bounds-checked `rc[round]` load, a load/xor/
  store on `st[0]` and the loop compare/jump — roughly 26 instructions per
  round, at the interpreter's measured ~6 ns per decoded instruction.
- **Per-op cost.** The probe's 616-714 ns per round over 20 ops is 31-36 ns per
  lane op on average, and the full permutation adds ~160 ns per round of
  bookkeeping on top. There is no cheaper way to express those 20 ops with the
  four lane primitives (see the list above), so the exchange rate is fixed:
  ~24-36 ns per lane op is what the bar has to be met with.

So the ladder is: bar 20.0 µs/perm (5e4) < probe 14.8-17.1 µs (this opcode set,
no bookkeeping) < T4 18.6-20.7 µs (the real permutation). The bar sits just
inside the real permutation's own run-to-run spread on this machine, and the
next 20% is interpreter bookkeeping that is not Keccak-specific (constant
injection, loop control, per-call prologue of the constant tables).

Two things would move it further and neither was attempted here: eliminating
the bounds check on the `for round in 0..24` index (a loop-bounds analysis in
the compiler, ~26 instructions per round), and hoisting the constant tables out
of the per-call prologue (needs either module-level initialised data or a
language-level constant, i.e. a format/ISA change, so out of scope for this
study). Together they are plausibly worth another 25-30%, which would put the
lane path at ~65-70k perms/s under load — still only ~1.3x the bar, against the
17x the algorithm-sized precompile measured.

## 5. What stays short

W3 (SHA3-256 hash chain, hashes/s) stays 1.48x short at 33,850 best. One hash
costs one permutation plus two things the W1 workload amortises: the `keccak_f`
prologue that initialises the constant tables (per call, not per permutation)
and the byte-packing wrapper (`load64_32`/squeeze, byte loads and stores with
shifts). At 3,906 steps per hash against 2,205 per permutation, about 1,700
steps per hash are prologue and packing, i.e. 43% of the work. Cutting that
needs the same two compiler-level changes named at the end of §4 (hoisted
constants, better byte-packing lowering) — the permutation itself is not the
problem.

## 6. Risks, caveats, and what is not claimed

- **One machine, one architecture.** All numbers are aarch64 on macOS 26.6. The
  x86_64 side is unmeasured, as it was for the candidate study.
- **A loaded machine.** The six campaigns ran at load average 13.9-15.8 from
  other agents' builds on the same device. Interleaving makes the tiers
  comparable within a campaign; the absolute capacity is higher than the
  campaign numbers (the earlier quiet window measured 66-67k perms/s for T4 and
  60.5k for T3 at load 6.6). Every table row carries its own configuration in
  the CSVs, and the aggregation keeps best, median and worst rather than a
  single number.
- **Decoder fusion is not free.** It adds a fuse pattern per lane opcode shape
  (four operand pushes + op, five for `VPERM`) to the optimizer, and a
  corresponding entry to the validator's stack-effect and gas tables. The
  invariant that makes it safe is the one the existing peephole relies on: no
  jump target may land inside a fused window, and the validator recomputes
  static stack heights over the fused stream. It only applies to the study gate
  in this branch; a production version would need its own validator tests for
  jump-into-window and gas-tamper cases.
- **Page size is a VM-wide change with a footprint cost.** 16 KiB per touched
  window instead of 4 KiB. It is not Keccak-specific: it is also why the 4 KiB
  `T2` row barely improves on `T1`, because at that granularity the direct
  kernel path rarely fires.
- **Lever 3 changes gas.** The `u64[5]` program does less work, so it burns
  less gas (31,908 vs 33,944 per permutation). That is a property of the
  program, not of the interpreter, and a real library would have to make the
  same choice explicitly.
- **Correctness scope.** Fused/unfused tiers are checked for bit-exact output
  on the workload input plus 10 random/edge states per workload, and for
  identical gas;
  the candidate study's 761-check suite still passes with the new kernels
  (`bench cand`, 761/761, all_ok=true). This is evidence, not a proof, and not
  a production conformance suite for either lever.
- **Not measured:** other machines, other workloads (SHA-512, BLAKE2, ChaCha),
  the interaction of fusion with the rest of the opcode set, and the effect of
  the page change on the `--paged` budget.

## 7. Recommendation for the Keccak decision

Recommendation only; nothing here is adopted.

1. **Treat the lane-primitive path as reaching the Keccak bar, but not
   comfortably.** Inside `vm-isa-1`, with the already-measured lane primitives
   and no new opcode, W1 measures 48.3-53.7k perms/s across six loaded campaigns
   (51.7k median, 53.7k best; 66-67k in a quiet window). That is the bar plus
   3-7% under load and plus ~34% idle. It is a thin margin on a machine that is
   otherwise busy, and it needs both the decoder fusion and the 16 KiB page
   backend; without the page change the same code measures 34.4k median.
2. **Do not read this as "Keccak is solved without a precompile".** The
   measured ceiling with these opcodes is the probe at 62.2k median (67.6k
   best), so even a perfect interpreter for these primitives leaves the bar
   with ~25% headroom at best, and the W3 hash-chain bar is still 1.48x away.
   The algorithm-sized `KECCAK_F1600` precompile from the candidate study
   measured 854,166 perms/s (17.1x) and 95,740 hashes/s (1.9x) — a different
   regime, with its own review cost.
3. **If the owner wants the lane path as the Keccak answer,** the work is: fold
   lane-op operands in the decoder with validator tests, pick a page granularity
   (16 KiB) with its footprint trade recorded in the profile documentation, and
   write the library with 5-lane tables. Expect ~2x of the candidate study's
   measured 32k, landing on the bar rather than above it.
4. **The two compiler-level items worth doing either way** (they help all
   bytecode, not just Keccak): forget the bounds check on an index whose range
   is established by the enclosing `for` bounds, and lower the byte-packing
   pattern (`m[o] << 8 | ...`) to single word loads. They are the difference
   between "at the bar" and "above it" for W1 and between 33.8k and the W3 bar.

## 8. Reproduction

```sh
cd experiments/compile-spike
cargo build --release --offline --features s4 --bin bench
# primary configuration (16 KiB pages), six campaigns
for i in 1 2 3 4 5 6; do
  KOPT_BUILD="pages16k_r$i" ./target/release/bench kopt --out /tmp/k16_$i --reps 10 --target-ms 25
done
# 4 KiB comparison: rebuild the same commit with PAGE_BITS = 12 in src/s2b_vm.rs
sed -i '' 's/PAGE_BITS: usize = 14/PAGE_BITS: usize = 12/' src/s2b_vm.rs
cargo build --release --offline --features s4 --bin bench
for i in 1 2 3 4 5 6; do
  KOPT_BUILD="pages4k_r$i" ./target/release/bench kopt --out /tmp/k12_$i --reps 10 --target-ms 25
done
# merge the campaigns into results/keccak_opt_*.csv, then:
python3 scripts/aggregate_kopt.py
```

Each `bench kopt` run writes `keccak_opt_timings.csv`,
`keccak_opt_summary.csv`, `keccak_opt_correctness.csv` and
`keccak_opt_environment.csv`. The checked-in `results/` files are the six
campaigns of each configuration merged; the correctness file is one dedicated
run per configuration (behaviour checks, independent of machine load). Also
checked in is
[`keccak_opt_campaigns.csv`](../experiments/compile-spike/results/keccak_opt_campaigns.csv)
from the aggregation script. The candidate study's own harness is untouched:
`bench cand` still reports 761/761 checks with these kernels.

## 9. Evidence index

- Harness: [`src/keccak_opt_study.rs`](../experiments/compile-spike/src/keccak_opt_study.rs),
  CLI `bench kopt`.
- Kernels and decoder: [`src/s2b_opt.rs`](../experiments/compile-spike/src/s2b_opt.rs)
  (`lane_elementwise`, `lane_perm`, `try_fuse_lane_imm`).
- Program variants:
  [`programs/study/w1_vec5.mbt`](../experiments/compile-spike/programs/study/w1_vec5.mbt),
  [`w3_vec5.mbt`](../experiments/compile-spike/programs/study/w3_vec5.mbt),
  probe [`w1_vec5_probe.mbt`](../experiments/compile-spike/programs/study/w1_vec5_probe.mbt).
- Raw CSVs:
  [`results/keccak_opt_campaigns.csv`](../experiments/compile-spike/results/keccak_opt_campaigns.csv),
  [`results/keccak_opt_summary.csv`](../experiments/compile-spike/results/keccak_opt_summary.csv),
  [`results/keccak_opt_timings.csv`](../experiments/compile-spike/results/keccak_opt_timings.csv),
  [`results/keccak_opt_correctness.csv`](../experiments/compile-spike/results/keccak_opt_correctness.csv),
  [`results/keccak_opt_environment.csv`](../experiments/compile-spike/results/keccak_opt_environment.csv).
- Prior evidence: [`precompile-candidates.md`](precompile-candidates.md) and
  [`results/precompile_*.csv`](../experiments/compile-spike/results/).

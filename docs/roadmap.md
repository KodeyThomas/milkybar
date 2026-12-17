# Roadmap

The Linear project Milkybar (P-KOD-3) tracks the work in five milestones, R0 through R4. This page records what each milestone means, what has landed on `main`, and what is still a plan. Dates and cost forecasts are not estimated.

The language stages L0–L6 and their status tags are on [Staged evolution](/architecture/evolution). Owner decisions are listed with dates in the [Decision log](/architecture/decisions).

## Milestones

| Milestone | Status | Exit criteria | Main dependencies |
|---|---|---|---|
| R0 Honesty lockdown | In progress, not accepted | Zero known false `HOLDS`; unsupported fragments return `UNKNOWN`; ProVerif cross-check runs as advisory CI; SPEC matches the code | MILK-31 engine honesty; the R0 acceptance run at `3f9f2cb5` had 3 P0 false `HOLDS`; the hash-tag coverage gate closes those rows to `UNKNOWN` on the current tree against unchanged ground truth (0 P0 false `HOLDS` in the recorded corpus, re-acceptance pending; MILK-31/KOD-37, #36 held); corpus and SPEC reconciliation. The ProVerif advisory CI job (PR #21) is on `main` |
| R1 Performance gate | In progress | Keccak-f throughput reaches 5×10^4 permutations/s and modmul throughput reaches 5×10^5/s before ISA freeze, either from pure bytecode or from an owner-approved reviewed path that passes the adversarial template and independent review | MILK-15 fair comparison (PR #20 merged); MILK-15 precompile candidate study (PR #24 merged); owner decision on the Keccak gap |
| R2 Vertical slice | In progress | A minimal language subset compiles through a verifier and VM to a user-written Keccak-256, one game with a replayable `ATTACK` certificate, and one model-relative protocol check | R0 and R1; front end and typed IR (PR #27), `vm-isa-1` reference VM (PR #34), scalar/array lowering slice (PR #40/#41); conformance floor PR #25 |
| R3 North-star primitives | In progress | Keccak, secp256k1 and Ed25519 as user libraries, with conformance tier B for curves and hashes and end-to-end evaluations | R2; library code in `lib/lang/` (PR #38) and Keccak public vectors (PR #44) on `main`, partial conformance only |
| R4 Ecosystem and assurance | Planned | An outside author adds a scheme with no core changes; formal core specification; external audit | R3; outside reviewers and audit |

## R0: honesty lockdown

R0 is about removing false `HOLDS` verdicts and making every incomplete result say `UNKNOWN`.

On `main` now: the Gate 1 analyzer, a 57-file corpus with 220 hand-derived expectations across the two original rounds and later R0 fixtures, the ProVerif cross-check report and its advisory CI job (PR #21), the ZK simulator checker, the VitePress docs site, the refreshed README, the SPEC rewrite for threat, goals, runtime and A1, hygienic `fn` macros, A1 attacker terms with per-goal work budgets, generator identity (#30, KOD-36), the fail-closed closure gates (#42, KOD-52), the agreement coverage gate (#46) with its hash-tag extension, and the G-8 soundness gate (#48), the north-star design, the VM ISA specification, the compile-versus-interpret spike and the precompile candidate study (PR #24). The flaky wall-clock assertions in the budget regression tests were removed in PR #19.

R0 is **not accepted** at `3f9f2cb5` (2026-12-17 acceptance run). At that baseline the corpus has 15 mismatches: 3 P0 false `HOLDS` (`commit_reveal.mb` agreement `{commitment, choice, blind}`, `reflection_tag_confirmation.mb` agreement `{cB, tA}`, `key_confusion_unknown_key_share.mb` agreement `{A, B, tA}`; all MILK-31/KOD-37, #36 held), 0 false `ATTACK`s, and 12 other mismatches: eight `UNKNOWN` soundness rows, `blinding_inv.mb` agreement `UNKNOWN` under the coverage gate, `replay_fs_verifier_nonce_ok.mb` secrecy `UNKNOWN` from the closure budget, `interleaving_dual_confirmation.mb` agreement `UNKNOWN` sampled, and `nonce_reuse_cross_session_role.mb` check accept instead of reject. Five expected-`UNKNOWN` corpus rows and two goals rows (`schnorr`, `schnorr_fiat_shamir` soundness) match their committed expectations; four out-of-model rows are `UNSUPPORTED` or `VACUOUS`. Every `UNKNOWN`, out-of-model and P0 row with its printed reason is in `examples/corpus/RESULTS.md`. On the current tree the agreement hash-tag coverage gate closes those three P0 rows to `UNKNOWN` against unchanged ground truth: the corpus still has 15 mismatches with 0 P0 false `HOLDS` and 0 false `ATTACK`s, and re-acceptance is pending. Default-deny `UNKNOWN` is approved, with the closure, agreement-coverage (including the hash-tag extension) and soundness fail-closed gates on `main`, but the rule is not complete. KOD-33, KOD-36, KOD-46, KOD-49 and KOD-52 are done; KOD-37's hash-tag gate is on the current tree with #36 held; KOD-39 is backlog and unassigned. KOD-42 covers making formatting and clippy blocking.

R0 closes when no known false `HOLDS` remains, unsupported fragments return `UNKNOWN`, ProVerif runs as advisory CI and SPEC matches the code.

## R1: performance gate

The R1 bar is 5×10^4 Keccak-f permutations/s and 5×10^5 256-bit modular multiplications/s for pure bytecode on one core. The spike numbers on `main` are lower. The naive pure-bytecode stack prototype in `design/compile-vs-interpret-analysis.md` measured 927 Keccak-f/s and 19.9k modmul/s, about 108× and 50× below the original north-star targets. The fair comparison in PR #20, merged on `main`, re-benchmarked that baseline in the same build at 1,020 Keccak-f/s and measured 1,338 Keccak-f/s for an optimized stack VM and 1,586/s for a 256-bit register VM, with 32.4k and 38.8k modmul/s. Both are roughly 13× to 37× below the R1 bar, and 26× to 75× below the original north-star targets.

The owner decided the path on 2026-12-17: stay on the optimized stack VM, and pursue reviewed precompiles one at a time, ideally very low-level primitives. The 256-bit register VM's roughly 1.2× edge was not enough to justify switching.

The candidate study merged in PR #24 as `design/precompile-candidates.md` answers what a low-level precompile can deliver. The Keccak-f bar is not reached by any low-level candidate alone: `LANE_VEC` measures 32,016 permutations/s and the best low-level combination `COMBO_ALL_LOWLEVEL` 33,207/s, 1.5× short of 5×10^4 and 3× short of the original north-star 10^5. The modmul bar is reached by exposing the existing wide `MULMOD` opcode through the compiler, at 1,034,396 modmuls/s alone and 1,340,350/s in the low-level combination, once gas is repriced: the provisional gas of 8 is 2.4× under-priced against host work, 4.3× in the worst case. Only the algorithm-sized `KECCAK_F1600` evidence precompile clears the Keccak bar, at 854,166 permutations/s (17× the bar); it exists only behind the study opt-in and is not an adoption proposal.

The follow-up decision is open. The owner is choosing between lane-vector optimisation on the calling and kernel overhead, a reviewed Keccak-f precompile proposal under the adversarial template, or revising the target. No candidate is approved or implemented, and `vm-isa-1` remains the stack-machine specification with zero precompiles. Any precompile or machine-model change needs an owner-approved ISA update and its own adversarial proposal under [RFC process](/rfcs/process), with independent review before ISA freeze.

## R2: vertical slice

R2 is the first end-to-end slice of the target architecture: a minimal language subset (fixed-width integers, bytes, arrays, structs, bounded loops and typed IR), a bytecode verifier and VM, a user-written Keccak-256 library, one game with a replayable `ATTACK` certificate, and one model-relative protocol check. One CLI run should emit all verdict kinds with gas and profile stamps.

The implementation-tier front end and typed IR with fuel-metered reference interpreter merged in PR #27 (KOD-47, MILK-32) and are on `main`. The `vm-isa-1` reference VM and verifier (`crates/milkybar-vm`, MILK-39) merged in PR #34, and `crates/milkybar-lower` lowers the scalar/control-flow slice and fixed-size scalar arrays to verified bytecode (PR #40/#41). `milkybar-lower` also lowers `bytes` values, internal aggregate calls, the entry aggregate ABI and `lib/lang/keccak.mb` `keccak_256`, and `milkybar lower compile/run/run-tests` adds artifact lowering, entry execution under an explicit profile and test-block drivers ([Lowering and running bytecode](/lower)). Structs, nested arrays, some `bytes` operations and verdict integration are not on `main` yet. The conformance vectors and reference oracles merged in PR #25 (KOD-48, MILK-33): 16 suites, 4,237 vectors and 4,269 checks with 0 mismatches, run offline by `scripts/check-conformance.sh` in CI; the reference-oracle record prints `tier=B`, and tier A is the library adapter's obligation. That floor is independent of the language and runtime; it does not compile or execute a Milkybar library. R2 depends on R0 and R1; further code generation waits for the open R1 decision and any owner-approved ISA update.

## R3: north-star primitives

R3 brings the first user libraries: Keccak, secp256k1 and Ed25519. Conformance evidence is tier A now and tier B for curves and hashes; the conformance floor records `tier=B` for the reference-oracle run, and a library adapter must pass tier A before claiming A+B. Library code in the implementation subset is on `main` under `lib/lang/` (PR #38), with `scripts/check-lang-libs.sh` reporting partial coverage (generated suites and opt-in public Keccak vectors, PR #44); curve/signature public suites and some tier A laws are not complete, so tier B is not yet claimed. The owner deferred outside reviewers to R4. KOD-45 tracks the remaining north-star section 9 decisions: model-relative verdict wording and default gas and memory limits.

R3 starts after the R2 slice proves the path. Ristretto255 and SHA-256 replacements with byte-identical compiled libraries belong to M5 and M8 in the north-star plan.

## R4: ecosystem and assurance

R4 is outside the current build scope. It covers an outside author adding a scheme with no core changes, a formal specification of the core, and an external audit. Outside reviewers are deferred until this milestone.

## Default-deny UNKNOWN

The owner approved this decision on 2026-12-17. Status: decided, partially implemented on `main` (closure caps #42, agreement coverage #46 with its hash-tag extension, soundness gate #48); R0 is not accepted. The current tree has 0 P0 false `HOLDS` in the recorded corpus against unchanged ground truth (the three hash-tag rows report `UNKNOWN`), with re-acceptance pending.

`HOLDS` may be reported only where the search is provably complete for a stated fragment. An unsupported goal, an out-of-fragment protocol, an incomplete search or a resource cut returns `UNKNOWN`. A bounded search that samples configurations does not turn into `HOLDS`. The remaining implementation is tracked by MILK-31 under R0, with the related issues listed above.

`main` is not default-deny everywhere yet: `HOLDS` still appears on goals the bounded search does not cover, and the recorded corpus still has 15 mismatches, including the three P0 hash-tag rows now reported as `UNKNOWN` (ground truth stays `ATTACK`) and the others listed in [Understanding results](/results#known-limits) and `examples/corpus/RESULTS.md`. Current `HOLDS` verdicts are bounded-search results with the printed limits. The decision describes the rule R0 is moving to; it is not a complete description of the current engine.

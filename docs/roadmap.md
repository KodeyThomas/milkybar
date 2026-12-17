# Roadmap

The Linear project Milkybar (P-KOD-3) tracks the work in five milestones, R0 through R4. This page records what each milestone means, what has landed on `main`, and what is still a plan. Dates and cost forecasts are not estimated.

The language stages L0–L6 and their status tags are on [Staged evolution](/architecture/evolution). Owner decisions are listed with dates in the [Decision log](/architecture/decisions).

## Milestones

| Milestone | Status | Exit criteria | Main dependencies |
|---|---|---|---|
| R0 Honesty lockdown | In progress | Zero known false `HOLDS`; unsupported fragments return `UNKNOWN`; ProVerif cross-check runs as advisory CI; SPEC matches the code | MILK-31 engine honesty; MILK-34 ProVerif CI; corpus and SPEC reconciliation |
| R1 Performance gate | In progress | A reviewed path closes the 13×–37× pure-bytecode gap before ISA freeze: pure bytecode meets 5×10^4 Keccak-f/s and 5×10^5 modmul/s, or owner-approved reviewed precompiles pass the adversarial template and independent review | MILK-15 fair comparison (PR #20 merged); MILK-15 precompile candidate study (`design/precompile-candidates.md`, not on `main`) |
| R2 Vertical slice | In progress | A minimal language subset compiles through a verifier and VM to a user-written Keccak-256, one game with a replayable `ATTACK` certificate, and one model-relative protocol check | R0 and R1; MILK-32 front end; MILK-33 vectors and oracles |
| R3 North-star primitives | Planned | Keccak, secp256k1 and Ed25519 as user libraries, with conformance tier B for curves and hashes and end-to-end evaluations | R2 vertical slice |
| R4 Ecosystem and assurance | Planned | An outside author adds a scheme with no core changes; formal core specification; external audit | R3; outside reviewers and audit |

## R0: honesty lockdown

R0 is about removing false `HOLDS` verdicts and making every incomplete result say `UNKNOWN`.

On `main` now: the Gate 1 analyzer, a 44-protocol corpus with hand-derived ground truth across two rounds, the ProVerif cross-check report, the ZK simulator checker, the VitePress docs site, the refreshed README, the SPEC rewrite for threat, goals, runtime and A1, hygienic `fn` macros, A1 attacker terms with per-goal work budgets, the north-star design, the VM ISA specification and the compile-versus-interpret spike.

Still open: ten known false `HOLDS` cases are recorded across the two corpus rounds and in the cross-check. Default-deny `UNKNOWN` is approved but not implemented on `main`. Linear tracks the engine work in KOD-33 (weak Fiat-Shamir soundness), KOD-36 (generator aliasing), KOD-37 (key confusion, commit-reveal and `blinding_inv` agreement), KOD-39 (session interleaving, cross-session nonce reuse, OR-proof soundness) and KOD-46 (a flaky wall-clock test). KOD-49 is the ProVerif advisory CI job; it is not on `main` yet. KOD-42 covers making formatting and clippy blocking.

R0 closes when no known false `HOLDS` remains, unsupported fragments return `UNKNOWN`, ProVerif runs as advisory CI and SPEC matches the code.

## R1: performance gate

The R1 bar is 5×10^4 Keccak-f permutations/s and 5×10^5 256-bit modular multiplications/s for pure bytecode on one core. The spike numbers on `main` are lower. The naive pure-bytecode stack prototype in `design/compile-vs-interpret-analysis.md` measured 927 Keccak-f/s and 19.9k modmul/s, about 108× and 50× below the original north-star targets. The fair comparison in PR #20, merged on `main`, re-benchmarked that baseline in the same build at 1,020 Keccak-f/s and measured 1,338 Keccak-f/s for an optimized stack VM and 1,586/s for a 256-bit register VM, with 32.4k and 38.8k modmul/s. Both are roughly 13× to 37× below the R1 bar, and 26× to 75× below the original north-star targets.

The owner decided the path on 2026-12-17: stay on the optimized stack VM, and pursue reviewed precompiles one at a time, ideally very low-level primitives. The 256-bit register VM's roughly 1.2× edge was not enough to justify switching. MILK-15 is running the candidate study in `design/precompile-candidates.md`; it is not on `main`, no candidate is approved, and no precompile is implemented. `vm-isa-1` remains the stack-machine specification with zero precompiles; any precompile or machine-model change needs an owner-approved ISA update and its own adversarial proposal under [RFC process](/rfcs/process), with independent review before ISA freeze.

## R2: vertical slice

R2 is the first end-to-end slice of the target architecture: a minimal language subset (fixed-width integers, bytes, arrays, structs, bounded loops and typed IR), a bytecode verifier and VM, a user-written Keccak-256 library, one game with a replayable `ATTACK` certificate, and one model-relative protocol check. One CLI run should emit all verdict kinds with gas and profile stamps.

Nothing from R2 is on `main`. The front end is in progress as KOD-47 (MILK-32). The vector and oracle preparation is in progress as KOD-48 (MILK-33). R2 depends on R0 and R1; code generation waits for the R1 precompile candidate study and any owner-approved ISA update.

## R3: north-star primitives

R3 brings the first user libraries: Keccak, secp256k1 and Ed25519. Conformance evidence is tier A now and tier B for curves and hashes. The owner deferred outside reviewers to R4. KOD-45 tracks the remaining north-star section 9 decisions: model-relative verdict wording and default gas and memory limits. KOD-48 prepares the public vectors and independent reference oracles.

R3 starts after the R2 slice proves the path. Ristretto255 and SHA-256 replacements with byte-identical compiled libraries belong to M5 and M8 in the north-star plan.

## R4: ecosystem and assurance

R4 is outside the current build scope. It covers an outside author adding a scheme with no core changes, a formal specification of the core, and an external audit. Outside reviewers are deferred until this milestone.

## Default-deny UNKNOWN

The owner approved this decision on 2026-12-17. Status: decided, in progress.

`HOLDS` may be reported only where the search is provably complete for a stated fragment. An unsupported goal, an out-of-fragment protocol, an incomplete search or a resource cut returns `UNKNOWN`. A bounded search that samples configurations does not turn into `HOLDS`. The implementation is tracked by MILK-31 under R0, with the related issues listed above.

This is not what `main` does today. Current `HOLDS` verdicts are bounded-search results with the limits documented in [Understanding results](/results#known-limits), including the known false `HOLDS` cases above. The decision describes the rule the R0 work is moving to; it is not a claim about the current engine.

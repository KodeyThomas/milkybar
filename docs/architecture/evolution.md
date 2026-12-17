# Staged evolution

The language grows in stages L0 to L6. Each stage is tagged built, in progress, design or open decision. A stage is built only when the code is on `main`; design records, open PRs and sibling worktrees do not count. The milestones R0 to R4 in the Linear project Milkybar group the work, and the R1 gate sits between L2 and L3.

```mermaid
flowchart LR
  L0["L0 protocol DSL<br/>built"] --> L1["L1 fn macros<br/>built"]
  L1 --> L2["L2 implementation subset<br/>and typed IR<br/>in progress, not on main"]
  L2 --> GATE{"R1 gate<br/>in progress:<br/>Keccak bar open"}
  GATE --> L3["L3 compiled VM<br/>spec merged<br/>implementation design"]
  L3 --> L4["L4 libraries<br/>design: Keccak,<br/>secp256k1, Ed25519"]
  L4 --> L5["L5 evaluations<br/>and models<br/>design"]
  L5 --> L6["L6 user-authored<br/>schemes<br/>design"]
```

| Stage | Status | Milestone | On `main` | Evidence |
|---|---|---|---|---|
| L0 Protocol DSL | built | R0 | Yes | `docs/language.md`, analyzer, runtime, attack engine, A1 attacker terms |
| L1 `fn` macros | built | R0 | Yes | PR #11, Stage S1, RFC-0005 and RFC-0006 |
| L2 Implementation subset and typed IR | in progress | R2 | No | KOD-47 front end (MILK-32); KOD-48 vectors and oracles merged (PR #25) |
| R1 gate | in progress | R1 | Measurements only | `design/compile-vs-interpret-analysis.md` (PR #20 merged), `design/precompile-candidates.md` (PR #24 merged), RFC-0008 and RFC-0010 |
| L3 Compiled VM | design | R2 | Spec only | PR #13, RFC-0007, `vm-isa-1` |
| L4 User libraries | design | R3 | No | Keccak in R2, Keccak + secp256k1 + Ed25519 in R3 |
| L5 Evaluations and models | design | R2 to R4 | No | North-star sections 2 and 4 |
| L6 User-authored schemes | design | R4 | No | North-star section 6, M10/M11; outside reviewers deferred |

## L0: protocol DSL, built

The protocol DSL is what Milkybar runs today. `check`, `run` and `attack` operate on one `.mb` protocol over native Ristretto255 and SHA-256. The attack engine has the strategy menu, the secrecy constant-delivery pass and the agreement derivation search, all under per-goal work budgets. Multi-generator protocols still alias every `group` declaration to one basepoint, and the A1 attacker declines derived terms on them with a note. `zero_knowledge` and `never` goals report `UNSUPPORTED`.

R0 is working on the honesty gaps in this stage: ten known false `HOLDS` cases, generator aliasing and the default-deny `UNKNOWN` rule. Current limits are on [Understanding results](/results#known-limits).

## L1: reusable protocol macros, built

Stage S1, merged in PR #11, adds protocol-scoped `fn` helper macros. A macro has typed `Scalar`, `Point`, `Bytes` or `Bool` parameters, local `let` bindings and one result expression. Calls evaluate arguments once and expand hygienically before analysis. Bodies are pure expressions: no recursion, no `random`, `hash_scalar`, `secret`, `public`, `nonce`, `reveal` or `assert`, and no calls in `verify` or `goal never`. Expansion is capped at depth 32 and 8192 emitted AST nodes.

These are AST macros over the existing expression language, not functions in an implementation tier. They add no loops, byte operations, user types or primitive definitions.

## L2: implementation-tier subset and typed IR, in progress

The first slice of the implementation tier is a front end for fixed-width integers, bytes, arrays, structs, bounded loops and typed IR with security labels. It does not generate code yet because the machine model is gated by R1. The work is KOD-47 under R2, with MILK-32 on the front end. It is in progress and nothing from it is on `main`.

The conformance vectors and independent reference oracles for Keccak/SHA-3/SHAKE, secp256k1 and Ed25519 merged in PR #25 as KOD-48 (MILK-33). The floor is language-independent: `conformance/` is a standalone Cargo workspace with pinned public vectors, fixed-seed generated vectors, reference oracles in dev-dependencies only, and `scripts/check-conformance.sh` in CI. It reports tier A+B across 16 suites, 4,237 vectors and 4,269 checks with 0 mismatches. It checks candidate library implementations; it does not compile or run Milkybar code. The plan is to prove the subset on a small vertical slice before widening the language. If the slice cannot express the target workloads without shortcuts, the subset is cut rather than patched with scheme-specific core code.

## R1 gate: in progress

The R1 exit bar is 5×10^4 Keccak-f permutations/s and 5×10^5 256-bit modular multiplications/s for pure bytecode on one core. The measurements are well below that.

The merged spike in `design/compile-vs-interpret-analysis.md` measured the naive pure-bytecode stack prototype at 927 Keccak-f/s and 19.9k modmul/s. The follow-up fair comparison, merged in PR #20, measured 1,338 Keccak-f/s for an optimized stack VM and 1,586/s for a 256-bit register VM, with 32.4k and 38.8k modmul/s. The register VM's roughly 1.2× edge does not close a 13× to 37× gap to the R1 bar.

The owner decided the path on 2026-12-17: stay on the optimized stack VM, and pursue reviewed precompiles one at a time, ideally very low-level primitives. The candidate study merged in PR #24 and is on `main` as `design/precompile-candidates.md`. It shows the modmul bar reached by exposing the existing wide `MULMOD` opcode with gas repricing, at 1.03M modmuls/s, and the Keccak-f bar not reached by any low-level candidate: the best low-level combination measures 33.2k permutations/s, 1.5× short of 5×10^4. Only an algorithm-sized `KECCAK_F1600` evidence precompile clears the bar, at 854k/s, and it is study-only. No candidate is approved or implemented, and the follow-up decision between lane-vector optimisation, a reviewed Keccak-f precompile and a target revision is open.

`vm-isa-1` remains the stack-machine specification with zero precompiles; a register machine, precompile or other machine-model change needs an owner-approved ISA update before ISA freeze. Every precompile goes through the adversarial proposal template, one pull request each, with independent review and evidence that it preserves outputs and out-of-gas behaviour on its domain.

## L3: compiled VM, design

`vm-isa-1` merged as PR #13. It defines a locked-down 256-bit stack VM with no program-addressable registers, 110 opcode slots (109 valid and one reserved `0x5A` GAS slot), gas schedule `mb-vm-gas-v1`, named resource profiles, static stack verification, sticky `OutOfGas` and `Trap` outcomes, and a certificate replay format. The spec is normative for the target VM; no interpreter, compiler or VM implementation for it is on `main`.

Implementation belongs to R2, after the R1 gate. Gas exhaustion and traps map to `UNKNOWN`, never `HOLDS`. A top-level `REVERT` is an ordinary declared non-accept. `vm-isa-1` has zero precompiles; the R1 path opens reviewed precompiles one at a time, and none is approved yet.

## L4: user libraries, design

The first user libraries are Keccak-256, secp256k1 and Ed25519. R2 includes a Keccak-256 slice; R3 adds all three as user libraries with conformance evidence tier B for curves and hashes. Ristretto255 and SHA-256 are re-expressed later as compiled libraries held byte-identical to the native baseline, with the native code kept only as a test oracle.

No library code or user-primitive syntax is on `main`; the conformance harness that will check those libraries is (PR #25). Today's `hash`, `hash_scalar` and group operations are fixed native built-ins in the pre-M5 reference path. See [Execution layer](/execution-layer) for that boundary.

## L5: evaluations and models, design

Evaluations as programs cover games and experiments with typed adversary modules, oracle capabilities, deterministic seeds and gas, and statistical output with confidence intervals. Declared models cover groups, hashes and signatures. A verdict that depends on a declared model prints the assumptions and obligations and is model-relative; an empirical result is never `HOLDS`.

The north-star places this work across R2 to R4. The VM spec includes the `mb-attack-cert-v1` certificate format and replay procedure. Nothing from L5 is on `main`: `zero_knowledge` and `never` still report `UNSUPPORTED`, and `ATTACK` output is a text trace without a certificate.

## L6: user-authored schemes, design

L6 is the end state where an outside author writes a curve or hash-based signature scheme such as an SLH-DSA variant as an ordinary library, supplies vectors and a model, and runs evaluations and protocol checks without core changes. It belongs to R4 with a formal core specification and external audit. Outside reviewers are deferred until R4, and no scheme-specific code is allowed in the core. None of this is on `main`.

# Staged evolution

The language grows in stages L0 to L6. Each stage is tagged built, in progress, design or open decision. A stage is built only when the code is on `main`; design records, open PRs and sibling worktrees do not count. The milestones R0 to R4 in the Linear project Milkybar group the work, and the R1 gate sits between L2 and L3.

```mermaid
flowchart LR
  L0["L0 protocol DSL<br/>built"] --> L1["L1 fn macros<br/>built"]
  L1 --> L2["L2 implementation subset<br/>front end and partial lowering<br/>in progress on main"]
  L2 --> GATE{"R1 gate<br/>in progress:<br/>Keccak bar open"}
  GATE --> L3["L3 compiled VM<br/>reference VM and partial<br/>lowering on main"]
  L3 --> L4["L4 libraries<br/>subset code on main:<br/>Keccak, secp256k1, Ed25519"]
  L4 --> L5["L5 evaluations<br/>and models<br/>design"]
  L5 --> L6["L6 user-authored<br/>schemes<br/>design"]
```

| Stage | Status | Milestone | On `main` | Evidence |
|---|---|---|---|---|
| L0 Protocol DSL | built | R0 | Yes | `docs/language.md`, analyzer, runtime, attack engine, A1 attacker terms |
| L1 `fn` macros | built | R0 | Yes | PR #11, Stage S1, RFC-0005 and RFC-0006 |
| L2 Implementation subset and typed IR | in progress | R2 | Partial | Front end, typed IR and reference interpreter (PR #27); lowering slice with entry/internal aggregates, bytes locals and empirical compiled Keccak-256 acceptance (PR #40/#41/#49/#53/#56); conformance floor (PR #25); formal semantic core spec fsc-1.1.0 (PR #51) |
| R1 gate | in progress | R1 | Measurements only | `design/compile-vs-interpret-analysis.md` (PR #20 merged), `design/precompile-candidates.md` (PR #24 merged), RFC-0008 and RFC-0010 |
| L3 Compiled VM | in progress | R2 | Reference VM and partial lowering | `crates/milkybar-vm` (MILK-39, PR #34), `crates/milkybar-lower` slice with entry/internal aggregates, bytes locals and empirical compiled Keccak-256 acceptance (PR #40/#41/#49/#53/#56), formal semantic core spec fsc-1.1.0 (PR #51), PR #13, RFC-0007, `vm-isa-1` |
| L4 User libraries | in progress | R3 | Library code in subset | `lib/lang/` Keccak, secp256k1, Ed25519, SHA-2 and signature libraries (PR #38, #50, #52, #57); partial conformance only |
| L5 Evaluations and models | design | R2 to R4 | No | North-star sections 2 and 4 |
| L6 User-authored schemes | design | R4 | No | North-star section 6, M10/M11; outside reviewers deferred |

## L0: protocol DSL, built

The protocol DSL is what Milkybar runs today. `check`, `run` and `attack` operate on one `.mb` protocol over native Ristretto255 and SHA-256. The attack engine has the strategy menu, the secrecy constant-delivery pass and the agreement derivation search, all under per-goal work budgets. Each declared generator has its own identity: the first is the Ristretto255 basepoint and further ones are independent derived points. The A1 attacker still declines derived terms on multi-generator protocols with a note. `zero_knowledge` and `never` goals report `UNSUPPORTED`.

R0 is accepted on the bounded corpus, with advisories. Generator identity (#30), the closure fail-closed gates (#42, KOD-52), the agreement coverage gate (#46) with its hash-tag and inverse extensions (#55, #60), and the G-8 soundness gate (#48) are on `main`. The R0 acceptance run at `fbf78a33` records 15 conservative `UNKNOWN`/mismatch rows and 0 P0 false `HOLDS` (0 false `ATTACK`s) on the 57-file / 220-expectation corpus: the three former P0 rows (`commit_reveal`, `reflection_tag_confirmation`, `key_confusion_unknown_key_share`; MILK-31/KOD-37, #36 held) report `UNKNOWN` against unchanged ground truth. At `3f9f2cb5` the same corpus had 15 mismatches including 3 P0 false `HOLDS` and R0 was not accepted. Open advisories: #36 is held, KOD-39/40/41 are backlog, and the ZK simulator checker is not wired into `attack`; outside the corpus, `ProverInvHidesForgery` reported menu `HOLDS` at `fbf78a33` and reports `UNKNOWN` as of #60 (`9c4c3405`). Zero P0 on the corpus is evidence over the recorded corpus, not absence of false `HOLDS` elsewhere. The default-deny `UNKNOWN` rule is implemented in part on `main`. Current limits are on [Understanding results](/results#known-limits) and in `examples/corpus/RESULTS.md`.

## L1: reusable protocol macros, built

Stage S1, merged in PR #11, adds protocol-scoped `fn` helper macros. A macro has typed `Scalar`, `Point`, `Bytes` or `Bool` parameters, local `let` bindings and one result expression. Calls evaluate arguments once and expand hygienically before analysis. Bodies are pure expressions: no recursion, no `random`, `hash_scalar`, `secret`, `public`, `nonce`, `reveal` or `assert`, and no calls in `verify` or `goal never`. Expansion is capped at depth 32 and 8192 emitted AST nodes.

These are AST macros over the existing expression language, not functions in an implementation tier. They add no loops, byte operations, user types or primitive definitions.

## L2: implementation-tier subset and typed IR, in progress

The first slice of the implementation tier is a front end for fixed-width integers, bytes, arrays, structs, bounded loops and typed IR with security labels, merged on `main` in PR #27 as `crates/milkybar-lang` (KOD-47, MILK-32) with a fuel-metered reference interpreter. `crates/milkybar-lower` lowers scalars and control flow, fixed-size scalar arrays, entry and internal flat scalar-array/`bytes` aggregate parameters and results, `bytes` locals and copies, and flat scalar-array constants to verified `vm-isa-1` bytecode (PR #40/#41/#53/#56). The compiled Keccak-256 arm lowers unchanged `lib/lang/keccak.mb` `keccak_256` through `milkybar-lower` and runs it on the reference `vm-isa-1` VM against 256 KAT vectors and 8 multi-block rows (`crates/milkybar-keccak-acceptance`); this is empirical arithmetic evidence on the reference VM, not a protocol verdict, and makes no performance or Keccak-path claim. Structs, nested aggregates, `bytes` slices/concatenation/equality/mutation, non-scalar aggregate constants, a CLI lowering command, `test` block drivers and verdict integration are not implemented yet; the R1 decision on the Keccak throughput path remains open. The formal semantic core specification (`formal/`, fsc-1.1.0, PR #51) records syntax, static semantics, concrete machine, verdict obligations, VM core, `fn` expansion and lowering contract with code/test anchors and recorded gaps; it is a specification, not a mechanized proof or audit, and is not wired into CI.

The conformance vectors and independent reference oracles for Keccak/SHA-3/SHAKE, secp256k1 and Ed25519 merged in PR #25 as KOD-48 (MILK-33). The floor is language-independent: `conformance/` is a standalone Cargo workspace with pinned public vectors, fixed-seed generated vectors, reference oracles in dev-dependencies only, and `scripts/check-conformance.sh` in CI. It reports 16 suites, 4,237 vectors and 4,269 checks with 0 mismatches; the reference-oracle record prints `tier=B`, because tier A obligations belong to a library adapter (which also needs tier B for hashes and curves). It checks the reference oracle against the vectors; it does not compile or run Milkybar code. The plan is to prove the subset on a small vertical slice before widening the language. If the slice cannot express the target workloads without shortcuts, the subset is cut rather than patched with scheme-specific core code.

## R1 gate: in progress

The R1 exit bar is 5×10^4 Keccak-f permutations/s and 5×10^5 256-bit modular multiplications/s for pure bytecode on one core. The measurements are well below that.

The merged spike in `design/compile-vs-interpret-analysis.md` measured the naive pure-bytecode stack prototype at 927 Keccak-f/s and 19.9k modmul/s. The follow-up fair comparison, merged in PR #20, measured 1,338 Keccak-f/s for an optimized stack VM and 1,586/s for a 256-bit register VM, with 32.4k and 38.8k modmul/s. The register VM's roughly 1.2× edge does not close a 13× to 37× gap to the R1 bar.

The owner decided the path on 2026-12-17: stay on the optimized stack VM, and pursue reviewed precompiles one at a time, ideally very low-level primitives. The candidate study merged in PR #24 and is on `main` as `design/precompile-candidates.md`. It shows the modmul bar reached by exposing the existing wide `MULMOD` opcode with gas repricing, at 1.03M modmuls/s, and the Keccak-f bar not reached by any low-level candidate: the best low-level combination measures 33.2k permutations/s, 1.5× short of 5×10^4. Only an algorithm-sized `KECCAK_F1600` evidence precompile clears the bar, at 854k/s, and it is study-only. No candidate is approved or implemented, and the follow-up decision between lane-vector optimisation, a reviewed Keccak-f precompile and a target revision is open.

`vm-isa-1` remains the stack-machine specification with zero precompiles; a register machine, precompile or other machine-model change needs an owner-approved ISA update before ISA freeze. Every precompile goes through the adversarial proposal template, one pull request each, with independent review and evidence that it preserves outputs and out-of-gas behaviour on its domain.

## L3: compiled VM, in progress

`vm-isa-1` merged as PR #13. It defines a locked-down 256-bit stack VM with no program-addressable registers, 110 opcode slots (109 valid and one reserved `0x5A` GAS slot), gas schedule `mb-vm-gas-v1`, named resource profiles, static stack verification, sticky `OutOfGas` and `Trap` outcomes, and a certificate replay format. The spec is normative for the target VM; `crates/milkybar-vm` (MILK-39, PR #34) is the reference implementation and verifier, and `crates/milkybar-lower` lowers a scalar/array slice to verified artifacts. The VM is not wired into the protocol attack or verdict engine, there is no full language compiler, and certificate replay is not implemented.

Implementation belongs to R2; the reference VM and partial lowering slice are on `main`, and further compiler work waits on the open R1 decisions and any owner-approved ISA update. Gas exhaustion and traps map to `UNKNOWN`, never `HOLDS`. A top-level `REVERT` is an ordinary declared non-accept. `vm-isa-1` has zero precompiles; the R1 path opens reviewed precompiles one at a time, and none is approved yet.

## L4: user libraries, in progress

The first user libraries are Keccak-256, secp256k1 and Ed25519. R2 includes a Keccak-256 slice; R3 adds all three as user libraries with conformance evidence tier B for curves and hashes. Ristretto255 and SHA-256 are re-expressed later as compiled libraries held byte-identical to the native baseline, with the native code kept only as a test oracle.

Library code for Keccak, secp256k1 and Ed25519 in the implementation subset is on `main` under `lib/lang/` (PR #38) with a partial conformance runner and opt-in public Keccak vectors (PR #44). The nine declared tier A law suites are on `main` (PR #50) and run with `scripts/check-lang-libs.sh --tier-a`, where the base law obligations pass while tier B is not claimed. Signature libraries (`sha256.mb`, `sha512.mb`, `ecdsa_secp256k1.mb`, `bip340.mb`, `ed25519_sig.mb`, PR #52) are checked by `scripts/check-lang-signatures.py`: its bounded default covers RFC 8032 section 7.1, all 19 BIP-340 rows including all eight secret-key sign/key rows, and focused subsets of the pinned Wycheproof and generated signature vectors; opt-in `--tier-b` runs the full pinned public signature suites (476 Wycheproof ECDSA, 210 Wycheproof Ed25519, 19 BIP-340, 5 RFC 8032; PR #57). The 752-row Wycheproof ECDH secp256k1 suite is skipped for lack of an SPKI/ECDH adapter, generated signature files remain sampled, and signature tier A obligations are not run, so tier B remains incomplete; curve public suites outside the hash/arithmetic paths remain outstanding. Protocol-language user-primitive syntax and declared models are not on `main`; the conformance floor is PR #25 (`tier=B` reference-oracle run). Today's `hash`, `hash_scalar` and group operations are fixed native built-ins in the pre-M5 reference path. See [Execution layer](/execution-layer) for that boundary.

## L5: evaluations and models, design

Evaluations as programs cover games and experiments with typed adversary modules, oracle capabilities, deterministic seeds and gas, and statistical output with confidence intervals. Declared models cover groups, hashes and signatures. A verdict that depends on a declared model prints the assumptions and obligations and is model-relative; an empirical result is never `HOLDS`.

The north-star places this work across R2 to R4. The VM spec includes the `mb-attack-cert-v1` certificate format and replay procedure. Nothing from L5 is on `main`: `zero_knowledge` and `never` still report `UNSUPPORTED`, and `ATTACK` output is a text trace without a certificate.

## L6: user-authored schemes, design

L6 is the end state where an outside author writes a curve or hash-based signature scheme such as an SLH-DSA variant as an ordinary library, supplies vectors and a model, and runs evaluations and protocol checks without core changes. It belongs to R4 with a formal core specification and external audit; the initial formal semantic core specification (`formal/`, fsc-1.1.0, PR #51) is on `main` as a specification, not a proof or audit. Outside reviewers are deferred until R4, and no scheme-specific code is allowed in the core. None of this is on `main`.

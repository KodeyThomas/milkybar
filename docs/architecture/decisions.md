# Decision log

This log records owner decisions that shape the architecture. Earlier analyzer gate records are in `ADJUDICATION_LOG.md`; design documents are in [RFCs](/rfcs/). Decisions here come from the merged north-star design, the VM ISA specification, the Linear project and the crew notes dated 2026-12-17.

| Date | Decision | State | Recorded in |
|---|---|---|---|
| 2026-12-17 | The implementation tier is a compiled language targeting a locked-down EVM-style 256-bit stack VM, with zero initial precompiles. | Decided | North-star section 1.5; VM ISA spec sections 1.2 and 1.3; RFC-0004 and RFC-0007 |
| 2026-12-17 | The VM is a pure stack machine with no program-addressable registers. A register machine needs measurements and an owner-approved versioned `vm-isa-2`. | Decided | North-star section 1.5; VM ISA spec section 1.2; RFC-0007 |
| 2026-12-17 | Ristretto255 and SHA-256 stay as native built-ins only on the pre-M5 reference path. M5 and M8 replace them with compiled libraries held byte-identical to the native baseline; the native code remains only as a test oracle, and compiled paths have no native fallback. | Decided for the design | North-star sections 1.5, 2.1, M5 and M8; MILK-14 report; RFC-0004 |
| 2026-12-17 | Roadmap R0 to R4 accepted. R2 includes a Keccak-256 slice; R3 targets Keccak, secp256k1 and Ed25519. Conformance evidence is tier A now and tier B for curves and hashes. Work is parallelised where dependencies allow. | Decided | Linear project Milkybar P-KOD-3, milestones R0 to R4; [Roadmap](/roadmap) |
| 2026-12-17 | The R1 performance bar is at least 5×10^4 Keccak-f permutations/s and 5×10^5 256-bit modular multiplications/s for pure bytecode on one core. | Decided; gate in progress | Linear milestone R1; [Staged evolution](/architecture/evolution) |
| 2026-12-17 | R1 path: stay on the optimized stack VM and pursue reviewed precompiles, one at a time, ideally very low-level primitives. | Decided | PR #20 fair comparison; MILK-15 candidate study `design/precompile-candidates.md` (PR #24); [Roadmap](/roadmap) |
| 2026-12-17 | The precompile candidate study is evidence for review, not an adoption proposal. The base opcode set and the zero-precompile default stay unchanged. | Decided | RFC-0010, `design/precompile-candidates.md`; KOD-51 |
| 2026-12-17 | Default-deny `UNKNOWN`: report `HOLDS` only where the search is provably complete for a stated fragment. Unsupported or incomplete results return `UNKNOWN`. Implementation is MILK-31 under R0; closure, agreement-coverage (including its hash-tag and inverse extensions) and soundness fail-closed gates are on `main`. R0 is accepted on the bounded corpus, with advisories: 0 P0 false `HOLDS` and 15 conservative `UNKNOWN`/mismatch rows on the 57-file / 220-expectation corpus at `fbf78a33`; open advisories are #36 held, KOD-39/40/41 backlog, and ZK not wired into `attack`; `ProverInvHidesForgery` reported `HOLDS` at `fbf78a33` and reports `UNKNOWN` as of #60; the rule is implemented in part on `main`. | Decided, in progress (partial on `main`) | Linear KOD-33 and related R0 issues; [How verdicts stay honest](/architecture/verdicts); [Roadmap](/roadmap) |
| 2026-12-17 | Outside reviewers are deferred to R4. There are no outside reviewers for now. | Decided | Linear milestone R4; MILK-15 and MILK-16 reports |

## R1 path and open items

The owner decided the R1 path on 2026-12-17: stay on the optimized stack VM, because the 256-bit register VM's roughly 1.2× edge does not justify switching, and pursue reviewed precompiles one at a time, ideally very low-level primitives. The candidate study merged in PR #24 with measured results: modmul reaches 1.03M/s by exposing the existing wide `MULMOD` opcode after gas repricing, while the best low-level Keccak combination reaches 33.2k permutations/s, 1.5× short of the 5×10^4 bar. Only an algorithm-sized `KECCAK_F1600` evidence precompile clears the Keccak bar, at 854k/s, and it is study-only.

The follow-up decision is open: lane-vector optimisation, a reviewed Keccak-f precompile, or a target revision. No candidate is approved, and no precompile exists in `vm-isa-1` or in code. Every candidate must pass the adversarial proposal template, one pull request per precompile, independent review, and an owner-approved ISA update before ISA freeze. `vm-isa-1` remains the stack-machine spec with zero precompiles. The pre-R1 measurements are in `design/compile-vs-interpret-analysis.md` and the gate is described on [Staged evolution](/architecture/evolution).

The north-star section 9 wording and limits remain open. KOD-45 tracks model-relative verdict wording and the default gas and memory limits. The VM ISA specification marks its gas constants, code-size caps, frame overhead, default gas quota and conformance counts as unmeasured defaults to refine against measurements and conformance review. No placeholder in that spec is a measured result.

## How decisions are recorded

An accepted owner decision belongs in this table with its date and a link to the design record or issue that carries the detail. A decision that changes a merged design document needs a new RFC or an accepted amendment rather than an edit hidden in code. The RFC status values and review process are described in [RFC process](/rfcs/process).

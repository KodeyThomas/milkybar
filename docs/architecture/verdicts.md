# How verdicts stay honest

A false `HOLDS` is the worst failure Milkybar can produce. R0 is accepted on the bounded corpus, with advisories: the R0 acceptance run at `fbf78a33` records 0 P0 false `HOLDS` and 0 false `ATTACK`s on the 57-file / 220-expectation corpus, with 15 conservative `UNKNOWN`/mismatch rows. That is evidence over the recorded corpus only; open advisories are #36 held, KOD-39/40/41 backlog, and the ZK simulator checker not wired into `attack`. Outside the corpus, `ProverInvHidesForgery` reported menu `HOLDS` with an out-of-fragment `inv` note at `fbf78a33` and reports `UNKNOWN` as of #60 (`9c4c3405`) under the agreement hash-tag and inverse coverage gate. The rule being developed under R0 is default-deny `UNKNOWN`: report `HOLDS` only where the search is provably complete for a stated fragment, and report `UNKNOWN` everywhere else. The owner approved that rule on 2026-12-17; fail-closed gates for closure caps (#42, KOD-52), agreement coverage (#46) with its hash-tag and inverse extensions (#55, #60), and soundness (#48) are on `main`, and the rule is implemented in part on `main`. This page describes both the current behaviour and the target rules.

## What main does today

`milkybar attack` prints one verdict per goal. Secrecy and agreement goals use the strategy menu plus bounded best-effort passes and budgets. An exhaustive menu with no attack prints `HOLDS` within the printed bounds; a sampled menu prints `UNKNOWN`. Agreement coverage gaps, closure caps and per-goal work budgets can leave a goal uncovered or cut it short and make it `UNKNOWN`, never `HOLDS`. `ATTACK` must survive a concrete twin run before it is printed. Soundness is a two-session rewind check that requires both sessions to be accepted by the verifier, the two challenges to differ and the response's nonce to be the one the second session replayed; any missing fact is `UNKNOWN`, and the current rewind model does not accept its second session, so gate-pass soundness goals report `UNKNOWN`.

The limits are real. The two original corpus rounds recorded ten false `HOLDS` findings (six round one, four round two). At `3f9f2cb5`, seven no longer print false `HOLDS`: five are fixed to `ATTACK` and two are `UNKNOWN` mismatches (`blinding_inv` agreement, `or_proof` soundness). Three P0 false `HOLDS` remained in the 57-file corpus at that baseline: `commit_reveal`, `reflection_tag_confirmation` and `key_confusion_unknown_key_share` (all agreement; MILK-31/KOD-37, #36 held); the R0 acceptance run at `3f9f2cb5` recorded 15 mismatches, 3 P0 false `HOLDS` and 0 false `ATTACK`s and did not accept R0. At `fbf78a33` the agreement hash-tag coverage gate reports those three rows as `UNKNOWN` against unchanged ground truth, giving 15 mismatches, 0 P0 false `HOLDS` and 0 false `ATTACK`s; R0 is accepted on the bounded corpus, with advisories (#36 held, KOD-39/40/41 backlog, ZK not wired into `attack`; `ProverInvHidesForgery` reported `HOLDS` at `fbf78a33` and reports `UNKNOWN` as of #60, `9c4c3405`). `design/crosscheck-results.md` covers the 31-file manifest at `fbf78a33`: 69/69 faithful/proxy rows agree with ground truth, 6 are gaps, 10 rows are Milkybar≠GT against the committed table, and no P0 false `HOLDS` appears in that manifest (`commit_reveal` reports `UNKNOWN`; ProVerif 2.05 confirms the ground-truth attack); the other two former P0 rows are outside that manifest. `zero_knowledge` and `never` report `UNSUPPORTED` and exit 0. The structural soundness gate reports `ATTACK` (or `UNKNOWN` when no forger can be built) for a vacuous verifier, a constant challenge and a weak Fiat-Shamir hash, never `HOLDS`; gate-pass soundness goals report `UNKNOWN` because the rewind model does not accept its second session. All of this is why R0 exists. The current verdict table is in [Understanding results](/results).

## Default-deny UNKNOWN, decided and in progress

The decision is recorded in the [Decision log](/architecture/decisions) and in [Roadmap](/roadmap). Status: decided; fail-closed closure, agreement-coverage (including the hash-tag and inverse extensions) and soundness gates are on `main` (#42, #46, #55, #60, #48); the recorded corpus at `fbf78a33` has 0 P0 false `HOLDS` with 15 conservative `UNKNOWN`/mismatch rows, and R0 is accepted on the bounded corpus, with advisories. The rule itself is written up as [RFC-0012](/rfcs/records/default-deny-unknown), which is `proposed` rather than accepted and leaves the printed verdict wording to the owner.

The rule is narrow. `HOLDS` is allowed only for a goal inside a stated fragment where the search is provably complete for the printed bounds and threat model. If a goal is unimplemented, outside the fragment, cut short by a budget or resource limit, or not actually checked by the engine, the answer is `UNKNOWN`. A sampled search never becomes `HOLDS`. An engine that can only run a heuristic pass cannot print `HOLDS` on the strength of that pass.

MILK-31 is the sole owner of `attack.rs` and `runtime.rs` for this work. The R0 issues split the known causes: KOD-33 weak Fiat-Shamir soundness (Done), KOD-36 generator aliasing (Done, #30), KOD-37 key-confusion/commit-reveal/blinding agreement (In Progress, #36 held), KOD-39 interleaving, cross-session nonce reuse and OR-proof soundness (Backlog). KOD-52 closure fail-closed is Done (#42). KOD-40 and KOD-41 are backlog; the ZK simulator checker is not wired into `attack`. The current bounded-search behaviour described above is what `main` does until the remaining fixes land.

```mermaid
flowchart TD
  GOAL["goal under a threat model"] --> FRAG{"supported goal in a fragment<br/>with complete search?"}
  FRAG -->|"no"| UNK["UNKNOWN<br/>no claim"]
  FRAG -->|"yes"| SEARCH["search the stated fragment"]
  SEARCH -->|"counterexample found"| ATT["ATTACK<br/>confirmed counterexample<br/>and replayable certificate"]
  SEARCH -->|"complete search, none found"| MODEL{"depends on a declared model?"}
  SEARCH -->|"budget, cap, trap or out of gas"| UNK
  MODEL -->|"no"| HOLD["HOLDS<br/>within stated fragment and bounds"]
  MODEL -->|"yes"| MR["model-relative result<br/>assumptions, obligations, bounds, profile"]
  EMP["game, fuzzer or experiment"] --> ER["EMPIRICAL<br/>estimate, interval, abort count<br/>never HOLDS"]
```

The diagram is the target rule, not a description of `main`.

## Certificates for ATTACK

In the target design an `ATTACK` is more than a printed trace. The VM spec defines `mb-attack-cert-v1`, a canonical certificate containing the protocol, library, compiler, VM, gas-schedule and profile hashes, the goal, threat and configuration, the delivered transcript, the witness or raw input bytes, the violated predicate and the replay procedure.

A small independent checker replays the certificate. Pre-M5 replay uses the labelled AST reference with its own recorded fuel. Post-M5 replay uses the verified-bytecode VM under the recorded seed, gas schedule and profile. A certificate that exhausts gas, traps, produces different values or names the wrong profile or engine is rejected. Post-M5 certificates are never accepted from a gasless AST walker. There is no security proof certificate: `HOLDS` stays bounds-relative or model-relative. Today's output has no certificate format; this is design.

## Model-relative results

Once user libraries and models exist, a verdict may depend on a declared group, hash or signature model. The model is printed with the result: order, cofactor, generator and encodings for a group; oracle or collision-resistance rules for a hash; EUF-CMA, SUF-CMA or narrower signature properties with every additional property printed. The result also prints obligation and vector counts, library content hash, bounds, profile and seed.

A failed concrete obligation blocks a positive result. Vetted built-in models live in the trusted core; user models are unvetted and under `--strict` need an explicit opt-in before producing a positive model-relative verdict. A protocol that uses torsion points, more than one group or semantics outside the model reports `UNKNOWN` rather than borrowing an assumption. These verdicts do not exist on `main`; today's `HOLDS` rests on the fixed Ristretto255 and SHA-256 built-ins.

## Empirical results

Games, fuzzers, differential tests and statistical experiments produce observations, not proofs. A game reports trial counts, abort counts, an estimate and a confidence interval with the seed, gas and profile. Exhausting gas or trapping aborts a trial. If every trial aborts the result is `UNKNOWN`; if some abort they are counted conservatively in the interval rather than dropped or counted as wins. No empirical result prints `HOLDS`, and no empirical result is a replayable proof of security.

## Gas, traps and rejection

Resource failure is kept separate from protocol rejection. A declared rejection, such as a failed signature decode or a false predicate, is a normal non-accept: the goal remains decidable, and `REVERT` at top level returns an ordinary rejection. Running out of gas, exceeding a stack, memory or call-depth limit, an invalid jump or an explicit trap is sticky and execution-wide. Nothing in the program can catch it and turn it into acceptance.

In a goal, gas and trap failures yield `UNKNOWN`, never `HOLDS` or `ATTACK`. In certificate replay they reject the certificate because the required success cannot be reproduced. A replay under a different resource profile is rejected. The VM spec lists these outcomes and mappings in section 2.5. None of the VM resource accounting is on `main` yet; the current native runtime has no gas counter.

## What would count as progress

R0 was accepted on the bounded corpus, with advisories, when the recorded corpus and goals showed 0 P0 false `HOLDS` with conservative mismatches recorded, unsupported or incomplete paths reported `UNKNOWN`, the ProVerif cross-check ran as advisory CI, and SPEC matched the code at `fbf78a33`. Open advisories remain (#36 held; KOD-39/40/41 backlog; ZK not wired into `attack`), and `ProverInvHidesForgery` reported `HOLDS` at `fbf78a33` and reports `UNKNOWN` as of #60 (`9c4c3405`). The corpus and ProVerif results are useful only if failures stay visible: a mismatch is either fixed or recorded, not hidden by narrowing the test set. Independent review and green checks are required for every merge. Passing all of that still leaves `HOLDS` as bounded or model-relative evidence, not a proof.

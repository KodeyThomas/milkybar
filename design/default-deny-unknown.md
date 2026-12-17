# Default-deny UNKNOWN: `HOLDS` only where the search is complete

Status: proposed. A design proposal for review: not accepted, nothing below is implemented, and the printed verdict wording is not decided here.

## Summary

`milkybar attack` answers each goal with whatever its configuration search found. This RFC fixes what the positive answer means: `HOLDS` may be printed only when no attack exists in the declared model for that goal inside a named fragment of the language and threat model, and the search covered that fragment. Every other no-attack outcome becomes `UNKNOWN` with the reason it is not a verdict.

The owner approved this direction on 2026-12-17 and it is recorded in the decision log as "decided, in progress, not on `main`". **Default-deny is not on `main`.** This document is a proposal: merging it accepts the rule on paper and implements nothing.

The source material is the design document in PR #22 (`design/false-holds-root-causes.md`, branch `false-holds-design`), which is unmerged and under revision after two independent reviews. This RFC adopts the discipline and the three fragment sketches from it. It does not restate that document's defect inventory as accepted fact, and it does not repeat its completeness predicates as though they were proven — both revisions so far were falsified by counterexamples, and the second one is falsified again below.

Printed verdict strings are out of scope. The owner holds that decision (KOD-45), and this RFC proposes no change to output text, exit codes or test snapshots.

## Motivation

`main` prints `HOLDS` from an empty result. The fallback in the goal loop of `crates/milkybar-core/src/attack.rs` reads:

```
no attack found within bounds: {bounds}
```

That sentence is accurate, and it is read as a claim about the protocol rather than about one search. The engine already refuses to print `HOLDS` when it knows the search was thin: a sampled menu, a closure that hit its budget, and a constant-delivery pass that hit its cap all print `UNKNOWN` with the cut named. The gap is the case where the search ran to the end of a menu that is not a complete attacker. Exhaustiveness over the wrong option set is still an absence of evidence.

The corpus prices that gap. `examples/corpus/RESULTS.md` records 10 P0 false `HOLDS` across 44 protocols, six from round 1 and four from round 2. Each one is a goal where the ground truth is attack, the engine prints `HOLDS`, and a human derivation shows the attack. Those are empirical, model-relative results from one binary against one model: generic group and random oracle, Ristretto255 and SHA-256 as the only built-ins.

PR #22 §2 sorts the causes into four classes: a per-slot menu that cannot deliver a value observed on one wire into another slot or synthesise an attacker-computed tag; a soundness check that rewinds the honest prover instead of modelling a forger; every declared generator aliasing one point; and an analyzer that accepts programs the model cannot represent. Only the third and fourth are bugs in the ordinary sense. The first is a design limit: no amount of tuning the option set turns it into a complete Dolev-Yao attacker, because the claim "I enumerated everything" needs a proof, not a bigger loop.

A wrong `HOLDS` is the worst thing this tool can say. The engine exists to tell a protocol author something they cannot check by reading their own code, and a wrong "no attack exists" is the answer a reader cannot recover from.

## Guide-level explanation

Read a result this way after this RFC:

- `ATTACK` means a counterexample was constructed and confirmed by a concrete run.
- `HOLDS` means no attack exists in the declared model, for this goal, inside the named fragment, within the printed bounds.
- `UNKNOWN` means the engine did not decide the goal. The printed reason says which: the search was sampled, a cap cut it, the protocol is outside every fragment, or the model cannot represent what the protocol does.

A fragment is a restriction on the protocol and on the model that makes a completeness argument possible. #22 sketches three:

| Goal | Fragment | What it requires |
|---|---|---|
| secrecy | single-generator closure | one generator, every target and observed scalar bounded in degree over the attacker-unknown atoms, every hash or inverse atom on the target's dependency path either exactly recomputable or opaque, and no cap cut |
| agreement | single-generator linear acceptance | a single verifier role, `verify` blocks of equalities over `+ - *`, constants, variables, `G` and `random(Scalar)` of degree ≤ 2, and no hash, inverse, bytes, comparison, step `assert`, step `public` or `passive`/`corrupt`/`leak` |
| soundness | challenge-bound Schnorr | a non-vacuous `verify` block that constrains the proof, and a challenge that binds the commitment and, when the statement is untrusted, the statement |

A protocol outside every fragment gets `UNKNOWN`. Two generators, a torsion point, an unmodelled primitive, a disjunctive proof or a user library all land here, because none of them has a written argument yet. That is the same rule [How verdicts stay honest](/architecture/verdicts) states for torsion points and multi-group protocols, and it is what model-relative means in practice: the model is part of the answer, not an implementation detail behind it.

The three rows are sketches, not worked predicates. The first two have already failed review once each, for the reasons in [Soundness and verdict impact](#soundness-and-verdict-impact).

The change is visible on the corpus. `commit_reveal.mb`, `blinding_inv.mb`, `reflection_tag_confirmation.mb` and `key_confusion_unknown_key_share.mb` ask agreement goals that the engine currently reports as `HOLDS` and that a human derivation breaks; after this rule they print `UNKNOWN` until KOD-37's cross-slot delivery work gives the agreement fragment something true to say. `multiple_generators_mask_trap.mb` currently prints a false `ATTACK`; it prints `UNKNOWN` until KOD-36 gives each generator its own term. Fewer claims, none of them wrong.

## Reference-level specification

One decision function per goal, evaluated after the search:

```
decide(protocol, goal, model, bounds) =
    ATTACK          if a counterexample was built and the twin run confirmed it
    HOLDS           if complete(protocol, goal, model) = fragment F
                    and the search over F finished inside every declared cap
                    and no attack was found in F
    UNKNOWN(reason) otherwise
```

1. `complete` is a function of goal kind, protocol, declared model and bounds. It is evaluated per goal, not per protocol: one goal can sit in a fragment while another in the same file does not.
2. It returns either a fragment with a written completeness argument or the reason there is none. It is a checked predicate, not a label applied by hand.
3. Any cap, budget, sample or resource cut inside the fragment yields `UNKNOWN`. A truncated search never prints `HOLDS`. This is already the behaviour of the paths that report cuts; the rule makes it general and permanent.
4. `ATTACK` keeps its current requirement: the symbolic derivation is confirmed against a concrete run before it is printed. Nothing here weakens or replaces that check.
5. `UNSUPPORTED` and `VACUOUS` keep their meanings. `goal zero_knowledge` and `goal never` stay `UNSUPPORTED` on `main`.
6. No new verdict word is introduced. Whether any printed string changes, and to what, is the owner's decision under KOD-45 and is not part of this proposal.
7. Exit codes are unchanged: `ATTACK` exits 1, and the other verdicts exit 0 unless another goal in the same file is `ATTACK`.
8. A fragment is scoped to a model. Today that means Ristretto255 and SHA-256 as built-ins, so any protocol that needs another group, another hash or a user library has no fragment and prints `UNKNOWN` rather than borrowing an assumption.
9. A `HOLDS` result must identify the fragment it came from, and an `UNKNOWN` result must identify the reason. The exact sentences are wording work; the information is part of the rule.
10. Empirical results — games, fuzzers, differential runs, statistical experiments — never print `HOLDS`. They report an estimate, an interval and an abort count, and they are labelled as observations.

The fragments in #22 §3.1 are sketches of the three most reachable cases, not a closed list. Adding a fragment is a new RFC, its own predicate and its own counterexample set.

## Soundness and verdict impact

What `HOLDS` would mean: no attack exists in the declared model, for this goal, under the declared threat model, inside the fragment, within the printed bounds. It is a model-relative statement and it does not extend to anything the fragment excludes. It is not a proof, and it never becomes one by printing.

What `UNKNOWN` means: nothing either way. It is not "probably safe" and it is not "suspicious". The reason attached to it is the useful part.

What `ATTACK` means is unchanged: a symbolic counterexample that a concrete run reproduced.

The honest centre of this document is that the completeness predicates are unproven, and the two attempts so far failed on real protocols.

The first failed on product depth. `prod3_leak.mb` reveals `r1 = u1*u2`, `r2 = u3*u4`, `r3 = u5*u6` and asks whether `s = u1*u2*u3*u4*u5*u6` is secret. The closure forms one round of pairwise products, so it holds `r1*r2` and never `r1*r2*r3`; the degree-6 target looks underivable and the goal prints `HOLDS` with `(exhaustive)` and no cut note. #22 records it as KOD-52 and adds it to the corpus on its own branch.

The second failed on division. The revised predicate bounded every row and target to degree ≤ 2 and argued over products, which is not what an attacker is limited to: any observed row can divide any other. This protocol satisfies every stated condition of that revision and still prints `HOLDS` on `main`:

```milkybar
protocol RatioCompositeDivisor {
    group G = Ristretto255;
    role Alice {
        secret a = random(Scalar);
        secret b = random(Scalar);
        secret c = random(Scalar);
        let r1 = b + c;
        let r2 = a * (b + c);
    }
    role Bob {}
    step send {
        reveal Alice -> Bob: r1, r2;
    }
    goal secrecy Alice.a;
}
```

Ground truth is `ATTACK`: an observer computes `a = r2/r1`, and the only failure case is `b + c = 0`. The engine prints `HOLDS`. The counterexample is recorded in the independent review of #22 at `e5d8fd77`, not in the repository; it belongs next to `prod3_leak` as a corpus fixture before the secrecy fragment is enabled.

So the rule this RFC proposes is not "turn on #22's predicate". It is: no fragment prints `HOLDS` until its predicate rejects every recorded counterexample, including quotients of observed rows and iterated products, and the corpus inside the fragment agrees with hand-derived ground truth. Until a predicate clears that bar, in-fragment secrecy and agreement goals print `UNKNOWN` too. That is a slower path to a useful positive verdict and the only one that keeps the positive verdict worth reading.

For soundness, #22 §3.1 has an operational definition that PR #26 (KOD-33, open, not merged) implements on its branch: the `verify` block is non-empty and is not solely `assert true`, and a shipped `hash_scalar` challenge references the commitment and, unless the verifier already knows the statement, the statement. The gate recognises the assertion shapes it understands. A shape it cannot read is not a `HOLDS`; it is `UNKNOWN` with the gate's reason.

## Alternatives and drawbacks

Keep today's bounds-relative `HOLDS`. Cheapest option by far, no churn in docs, SPEC, corpus snapshots or examples, and the printed sentence already says "within bounds". Rejected because the corpus lists ten cases where a reader takes that sentence as a claim about their protocol, and because a tool whose positive result needs a caveat to be true is not doing the job.

Never print `HOLDS`: report `ATTACK` or `UNKNOWN` only. It is honest by construction and trivial to implement. Rejected because it discards the half of the product worth having. "Searched everything reachable and found nothing" and "did not search" are different facts, and the whole model-relative programme — user libraries, declared models, obligations — has no positive result to attach to if the word never appears.

Attach a confidence or coverage score to `HOLDS`. Rejected. A number invites the reading that 0.97 means something, it is harder to dispute than a verdict word, and it hides the absence of an argument behind a scale.

A separate `BOUNDED` verdict for today's behaviour, distinct from both `HOLDS` and `UNKNOWN`. This is a real option and it is open in question 2 below.

The cost is real. Every fragment narrows what the engine claims, so expect more `UNKNOWN` in the corpus, in `goals/` and in the documentation examples, and expect the pages that quote verdicts to move with each fragment: `SPEC.md`, `README.md`, `examples/corpus/RESULTS.md`, `docs/results.md` and the docs blocks that `scripts/check-docs.sh` runs. The work is one predicate per fragment, each independently reviewed, each with the counterexample set it must reject. Every new primitive, group, hash or model widens the out-of-fragment set until someone writes its fragment. There is no measured performance change: the predicates are checks on searches that already run, and where a predicate needs a wider closure (quotients, iterated products) it costs work inside the existing cap rather than a new budget.

## Open questions

1. **Wording.** Whether the printed sentences change at all, and to what, is the owner's call under KOD-45. This RFC leaves `no attack found within bounds: ...` untouched. Owner decides.
2. **`BOUNDED` versus `UNKNOWN`.** A distinct verdict for "searched a fragment exhaustively, but the fragment is not complete" versus folding it into `UNKNOWN` with a reason. #22 §5 raises it. Owner decides; MILK-31 implements.
3. **Expressiveness limits.** How `or_proof` soundness and `interleaving_dual_confirmation` agreement print their limit — `UNKNOWN` with an "expressiveness" reason, or a separate note. Owner decides with #22 §5.
4. **The secrecy predicate.** Three shapes are on the table: close the product closure under division and then apply the degree test, restrict every observed row to degree ≤ 1 and let the target reach degree 2, or keep degree ≤ 2 and add a monomial-divisibility test so a quotient of two observed rows enters the closure. The third is the one this RFC recommends: it is cheap, it keeps the current survivor set, and it is the only one of the three that tests the thing that actually broke. MILK-31 decides with its reviewer.
5. **Agreement caps.** `derive_for_session` replays at most `MAX_DERIV_REPLAYS = 8` candidates, and the basis, variable and row caps bound the span enumeration (`MAX_DERIV_BASIS = 128`, `MAX_DERIV_VARS = 512`, `MAX_DERIV_ROWS = 4096`, plus the elimination caps). A protocol with more than eight viable candidates can miss a forgery. The agreement fragment needs these lifted or reported as a cut before `HOLDS` means anything there. MILK-31 decides.
6. **One entry or two.** If #22 merges first it needs its own manifest entry, with this document as the rule and #22 as the root-cause record. If this RFC merges first, #22 should reference it. Owner or the reviewing thread decides when either merges.

## Verification plan

Each fragment ships with its predicate, its counterexample set and a failing-first test: the recorded counterexamples — `prod3_leak`, the division case above, and the agreement cases from #22 §1 — must not print `HOLDS` under the new predicate, and CI must fail if any of them does.

The corpora decide the rest. `scripts/check-corpus.sh` must show zero P0 false `HOLDS` before any fragment is allowed to print `HOLDS`; `scripts/check-examples.sh` and `scripts/check-docs.sh` must stay green, and the ground-truth snapshot must record each verdict change as a fix rather than being edited to match the new output. Every verdict change in `SPEC.md`, `README.md` and the docs pages moves in the same pull request as the code that causes it.

Independent review per fragment, by a different model from the author, with the reviewer trying to construct a protocol inside the fragment that prints `HOLDS` while a hand derivation breaks it. That is the only test that has found anything so far: it produced both counterexamples above. A fragment that fails it goes back to `UNKNOWN`.

## Supersession

Nothing is superseded. This RFC refines the verdict rules of [RFC-0004](/rfcs/records/north-star-user-defined-curves-and-slh-dsa) on the point where it says a positive result is model-relative and bounded, and it does not replace #22, which stays the root-cause record for the defects that motivate the rule.

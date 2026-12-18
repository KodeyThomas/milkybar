# Differential corpus results

This file records the differential corpus at its named baselines. On `main` at
`3f9f2cb5` the corpus has 57 files and 220 expectations: the 22 original round-1
protocols, 22 round-2 protocols added in MILK-18, and later fixtures for generator
identity, closure fail-closed gates, agreement coverage and soundness checks. Every
engine output quoted below is an **empirical, model-relative** result of the built
`target/release/milkybar` binary (generic-group + random-oracle model) on the baseline
named for that section. Ground truth for every protocol is hand-derived (attack or
security argument shown in the `.mb` header and summarised in
`examples/corpus/expected-ground-truth.txt`).

The R0 integrated acceptance run below is the `fbf78a33` record (binary SHA-256,
default budget 20000, every gate count and every UNKNOWN/out-of-model row with
its printed reason, and the diff against the earlier `3f9f2cb5` run). R0 is
accepted on the bounded corpus, with advisories: at `fbf78a33` the corpus has
15 conservative `UNKNOWN`/mismatch rows, 0 P0 false `HOLDS` and 0 false
`ATTACK`s. That is evidence over the recorded 57-file corpus only; open
advisories are listed in the result block (#36 held, KOD-39/40/41 backlog, ZK
not wired into `attack`). Outside the corpus, `ProverInvHidesForgery` reported
menu `HOLDS` with an out-of-fragment `inv` note at `fbf78a33` and reports
`UNKNOWN` as of #60 (`9c4c3405`) under the agreement hash-tag and inverse
coverage gate. The earlier `3f9f2cb5` baseline was
not accepted and had 3 P0 false `HOLDS`; the agreement hash-tag coverage gate
closed those three rows to `UNKNOWN` with ground truth unchanged. The round
sections after the result block are historical records at their stated
baselines; where they describe engine behaviour before a later fix, the later
gate section is authoritative. The release test counts and gate counts in the
result block are scoped to the `fbf78a33` acceptance run; later merged tests on
`main` are not part of that record.

Round-2 baseline: `main` at `e3cd973` (`cargo build --release --locked`, corpus branch
changes only examples/docs, no Rust sources); default attack budget 20000. Round-1
baseline: `80f20b6a9`.

## R0 integrated acceptance run — 2026-12-17 at `fbf78a33` (read-only)

R0 is accepted on the bounded corpus, with advisories. On the 57-file /
220-expectation corpus at `fbf78a33` the run records **15 conservative
`UNKNOWN`/mismatch rows, 0 P0 false `HOLDS`, 0 false `ATTACK`s**, and 3 of the
15 mismatches are the former P0 rows now reporting `UNKNOWN` against unchanged
`ATTACK` ground truth. A green corpus would not prove that no false `HOLDS`
exists elsewhere: the searches are bounded, the corpus is a sample, and
`UNKNOWN` is not evidence of absence. This run is not green: the corpus gate
exits 1 on the 15 recorded mismatches.

Open advisories:

- #36 is held and not included.
- KOD-39, KOD-40 and KOD-41 are backlog.
- The ZK simulator checker in `crates/milkybar-core/src/zk.rs` is not wired
  into `attack`; `goal zero_knowledge` remains `UNSUPPORTED`.

Outside the 57-file corpus, the scenario `ProverInvHidesForgery` in
`crates/milkybar-core/src/attack_deriv_tests.rs` reported menu `HOLDS` with an
out-of-fragment `inv` note at `fbf78a33` (the test asserted that behaviour
then). As of #60 (`9c4c3405`) on current `main` it reports `UNKNOWN` under the
agreement hash-tag and inverse coverage gate, because its goal tuple holds a
wire-computable inverse the delivery menu cannot cover, and the test asserts
that `UNKNOWN`.

**Subject.** `origin/main` at `fbf78a33bc1846d17dfd814c832c893cca75692b`
(base = head; includes #55 agreement hash-tag coverage gate, #54 docs sync,
#50 tier A law suites, #51 formal spec, #52 signature libraries, #53 lowering;
#36 is held and not included). Detached worktree, read-only source. `rustc
1.100.1 (20ddd0171 2026-11-25)`, `cargo 1.100.1 (3acc79c0f 2026-11-05)`,
`Darwin 25.6.0 arm64`.

**Build (one release build).** `CARGO_BUILD_JOBS=4` `cargo build --workspace
--all-targets --release --locked` exited 0 in a separate target directory;
binary `target/release/milkybar` SHA-256
`461713d23341c90163abf6d3dc31f01893dca045e047254653728c8543f4c169`. Three
compiler warnings in `milkybar-core`. No source or expectation file was edited
by the run; `git diff 3f9f2cb5..HEAD -- examples/corpus/expected-ground-truth.txt
examples/goals/expected.txt` is empty.

**Attack settings.** `scripts/check-corpus.sh` passes no `--budget`; the binary
default is 20000 (`AttackOptions::default`). Per-fixture sessions and network
come from each `threat` block. The reason captures below used the same default
budget.

### Gate results

| Gate | Command | Result |
|---|---|---|
| Release tests | `cargo test --workspace --release --locked -- --test-threads=2` | **exit 0**: 29 test binaries `ok`, **538 passed** (293 core), 0 failed, 0 ignored; 38.4 s |
| Examples + golden goals | `MILKYBAR_BIN=… scripts/check-examples.sh` | **exit 0** `examples ok`; 39 files checked (`examples/*.mb`, `examples/goals/*.mb`), 9 golden protocol blocks / 14 verdict rows, including 2 expected `UNKNOWN` soundness rows; 3.9 s |
| Differential corpus | `MILKYBAR_BIN=… scripts/check-corpus.sh` | **exit 1**: 57 files, 220 expectations; **15 mismatches** (P0 false-HOLDS **0**, false-ATTACK **0**, other 15); 39.5 s |
| Docs truthfulness | `MILKYBAR_BIN=… scripts/check-docs.sh` | **exit 0** `docs ok`; 29 complete protocol blocks, 37 expected output blocks; 4.7 s |
| SPEC conformance | `MILKYBAR_BIN=… design/spec-conformance.sh` | **exit 0**; **90/90** checks `ok`, `ALL CONFORMANCE CHECKS PASSED`; 32.8 s |
| ProVerif cross-check | `CROSSCHECK_CI=1 PROVERIF_BIN=…/proverif2.05/proverif MILKYBAR_BIN=… scripts/crosscheck.sh` | **exit 0**, `Result: PASS`, `Table vs design/crosscheck-results.md: MATCH`, `P0 false-HOLDS vs ground truth: 0`; ProVerif 2.05; 29.9 s |
| Conformance floor | `CARGO_TARGET_DIR=<cached conformance target> scripts/check-conformance.sh` | **exit 0** `conformance ok`; manifest 18 files verified; 16 suites, `tier=B`, 4237 vectors / 4269 checks, 0 mismatches; 1.8 s |

**Aborted rows: 0.** Every corpus `check`/`attack`/`run` command finished with
its expected exit class; strict cross-check ran live with real ProVerif answers;
no panics, missing binaries or timeouts. The corpus exit 1 is the 15 recorded
mismatches, not an abort.

**MILK-1 reported counts verified:** 15 mismatches / 0 P0 false-HOLDS / 0
false-ATTACK (same 15 rows as the `3f9f2cb5` run; `expected-ground-truth.txt`
unchanged). Also verified at `fbf78a33`: the known out-of-corpus scenario
`ProverInvHidesForgery` in `crates/milkybar-core/src/attack_deriv_tests.rs`
reported menu `HOLDS` with an out-of-fragment `inv` note (the test asserted this
at that head); it is not one of the 57 corpus files. As of #60 (`9c4c3405`) it
reports `UNKNOWN` under the agreement hash-tag and inverse coverage gate.

### Diff vs the `3f9f2cb5` run

| Area | `3f9f2cb5` | `fbf78a33` | Why |
|---|---|---|---|
| Corpus mismatches | 15 | 15 | `expected-ground-truth.txt` unchanged |
| P0 false `HOLDS` / false `ATTACK`s | 3 / 0 | **0 / 0** | #55 agreement hash-tag coverage gate |
| Other mismatches | 12 | 15 | the 3 former P0 rows became `UNKNOWN` mismatches |
| Rows changed | `commit_reveal`, `reflection_tag_confirmation`, `key_confusion_unknown_key_share` agreements were `HOLDS` (P0) | all three `UNKNOWN` with printed hash-tag coverage reasons | #55 defensive verdict boundary; ground truth ATTACK unchanged |
| Tests | 28 targets / 524 passed (290 core) | 29 targets / 538 passed (293 core) | new #50/#51/#52/#53 tests and #55 tests |
| `design/spec-conformance.sh` | exit 1, 86 ok + 2 FAIL | **exit 0, 90/90 ok** | #54 updated the two stale probes and added two checks |
| Cross-check | P0 1, `Milkybar≠GT` 9, MATCH | P0 0, `Milkybar≠GT` 10, MATCH | `commit_reveal` joins Milkybar≠GT as `UNKNOWN`; doc/table updated |
| Docs/README/RESULTS prose | stale claims ("ten known false HOLDS", aliasing, tier A+B, 44 protocols/5 P0 remain) | updated to the current tree's 0 P0 / 15 mismatches and tier B; this refresh records acceptance on the bounded corpus with advisories | #54 docs sync and this refresh |
| Conformance floor | 4237 / 4269 / 0 (not run locally) | 4237 / 4269 / 0, exit 0 | unchanged conformance sources, cached independent target |
| Examples / docs counts | 39 files, 9 goals / 14 rows; 29 / 37 blocks | same | unchanged |

### Remaining 15 mismatches, classified

All fifteen are conservative `UNKNOWN` or analyzer-accept mismatches against
hand ground truth; none is a false `HOLDS` or false `ATTACK`.

| # | Fixture | Goal | Expected | Engine | Classification / owner |
|---|---|---|---|---|---|
| 1 | `commit_reveal.mb` | agreement `{commitment, choice, blind}` | ATTACK | UNKNOWN | Former P0 closed fail-closed by #55; 31-file cross-check P0 0; MILK-31 / KOD-37 (In Progress) |
| 2 | `reflection_tag_confirmation.mb` | agreement `{cB, tA}` | ATTACK | UNKNOWN | Former P0 closed fail-closed by #55; MILK-31 / KOD-37 |
| 3 | `key_confusion_unknown_key_share.mb` | agreement `{A, B, tA}` | ATTACK | UNKNOWN | Former P0 closed fail-closed by #55; MILK-31 / KOD-37 |
| 4 | `blinding_inv.mb` | agreement `{M, blinded, echoed}` | ATTACK | UNKNOWN | #46 coverage gate; full attack in held #36; MILK-31 / KOD-37 |
| 5 | `chaum_pedersen.mb` | soundness `… knows Prover.x` | HOLDS | UNKNOWN | #48 G-8 fail-closed rewind; MILK-31 / KOD-33 follow-up |
| 6 | `okamoto.mb` | soundness `… knows Prover.x` | HOLDS | UNKNOWN | same; MILK-31 / KOD-33 follow-up |
| 7 | `or_proof.mb` | soundness `… knows Prover.x1` | ATTACK | UNKNOWN | same; hand truth ATTACK; KOD-39 backlog / MILK-31 |
| 8 | `replay_fiat_shamir.mb` | soundness `… knows Prover.x` | HOLDS | UNKNOWN | same; MILK-31 / KOD-33 follow-up |
| 9 | `schnorr_fiat_shamir.mb` | soundness `… knows Prover.x` | HOLDS | UNKNOWN | same; MILK-31 / KOD-33 follow-up |
| 10 | `schnorr_interactive.mb` | soundness `… knows Prover.x` | HOLDS | UNKNOWN | same; MILK-31 / KOD-33 follow-up |
| 11 | `weak_fs_missing_message_binding.mb` | soundness `… knows Prover.x` | HOLDS | UNKNOWN | same; MILK-31 / KOD-33 follow-up |
| 12 | `replay_fs_verifier_nonce_ok.mb` | soundness `… knows Prover.x` | HOLDS | UNKNOWN | same; MILK-31 / KOD-33 follow-up |
| 13 | `replay_fs_verifier_nonce_ok.mb` | secrecy `Prover.x` | HOLDS | UNKNOWN | scalar product-closure cap; MILK-31 closure-budget follow-up (no separate KOD key) |
| 14 | `interleaving_dual_confirmation.mb` | agreement `{c, n1, t1, n2, t2}` | ATTACK | UNKNOWN | sampled 20000 configs + derivation search declined (`hash` in verify); KOD-39 backlog / MILK-31 |
| 15 | `nonce_reuse_cross_session_role.mb` | `check` | reject | accept | analyzer single-run limit; KOD-39 backlog (unassigned) / MILK-31 |

### Every `UNKNOWN` row with its printed reason

`matches expectation` means it equals the committed `expected-ground-truth.txt`
or `examples/goals/expected.txt`; it is not a pass against hand ground truth
unless stated. Corpus rows: 19; goals rows: 2.

| Fixture | Goal | Expected | Engine | Printed verdict note | Classification / owner |
|---|---|---|---|---|---|
| `commit_reveal.mb` | agreement `{commitment, choice, blind}` | ATTACK | UNKNOWN | `no attack found, but the search does not cover this goal: commitment is a wire-delivered commit-corpus hash over values computable from the wire; synthesising an attacker-chosen hash on that wire is not part of the modelled menu: 1 session(s), active network, 4 input strategies/slot, 64 configuration(s) (exhaustive)` | mismatch (former P0); #55; MILK-31 / KOD-37 |
| `reflection_tag_confirmation.mb` | agreement `{cB, tA}` | ATTACK | UNKNOWN | `no attack found, but the search does not cover this goal: wire tags tA (Alice) and tB (Bob) share the hash label rt-confirm; without direction separation the modelled menu cannot copy a tag from one wire onto another (reflection): 1 session(s), active network, 4 input strategies/slot, 64 configuration(s) (exhaustive)` | mismatch (former P0); #55; MILK-31 / KOD-37 |
| `key_confusion_unknown_key_share.mb` | agreement `{A, B, tA}` | ATTACK | UNKNOWN | `no attack found, but the search does not cover this goal: Bob's acceptance depends on A, a public value received from Alice on the wire without knows; substituting that wire value and synthesising the matching tag is not part of the modelled menu: 1 session(s), active network, 4 input strategies/slot, 16 configuration(s) (exhaustive)` | mismatch (former P0); #55; MILK-31 / KOD-37 |
| `blinding_inv.mb` | agreement `{M, blinded, echoed}` | ATTACK | UNKNOWN | `no attack found, but the search does not cover this goal: echoed is a plain copy of the received wire value blinded, and delivering a captured value on a different wire is not part of the modelled menu: 1 session(s), active network, 4 input strategies/slot, 16 configuration(s) (exhaustive)` | mismatch; #46; KOD-37 / MILK-31 |
| `chaum_pedersen.mb` | soundness `… knows Prover.x` | HOLDS | UNKNOWN | `soundness declined: the attacker-programmed session is not accepted by Verifier, so there is no second accepting transcript` | mismatch; #48; KOD-33 follow-up / MILK-31 |
| `okamoto.mb` | soundness `… knows Prover.x` | HOLDS | UNKNOWN | same `soundness declined: the attacker-programmed session is not accepted by Verifier, so there is no second accepting transcript` | mismatch; #48; KOD-33 follow-up / MILK-31 |
| `or_proof.mb` | soundness `… knows Prover.x1` | ATTACK | UNKNOWN | same `soundness declined: the attacker-programmed session is not accepted by Verifier, so there is no second accepting transcript` | mismatch; #48; KOD-39 backlog / MILK-31 |
| `replay_fiat_shamir.mb` | soundness `… knows Prover.x` | HOLDS | UNKNOWN | same `soundness declined: the attacker-programmed session is not accepted by Verifier, so there is no second accepting transcript` | mismatch; #48; KOD-33 follow-up / MILK-31 |
| `schnorr_fiat_shamir.mb` | soundness `… knows Prover.x` | HOLDS | UNKNOWN | same `soundness declined: the attacker-programmed session is not accepted by Verifier, so there is no second accepting transcript` | mismatch; #48; KOD-33 follow-up / MILK-31 |
| `schnorr_interactive.mb` | soundness `… knows Prover.x` | HOLDS | UNKNOWN | same `soundness declined: the attacker-programmed session is not accepted by Verifier, so there is no second accepting transcript` | mismatch; #48; KOD-33 follow-up / MILK-31 |
| `weak_fs_missing_message_binding.mb` | soundness `… knows Prover.x` | HOLDS | UNKNOWN | same `soundness declined: the attacker-programmed session is not accepted by Verifier, so there is no second accepting transcript` | mismatch; #48; KOD-33 follow-up / MILK-31 |
| `replay_fs_verifier_nonce_ok.mb` | soundness `… knows Prover.x` | HOLDS | UNKNOWN | same `soundness declined: the attacker-programmed session is not accepted by Verifier, so there is no second accepting transcript` | mismatch; #48; KOD-33 follow-up / MILK-31 |
| `replay_fs_verifier_nonce_ok.mb` | secrecy `Prover.x` | HOLDS | UNKNOWN | `no attack found, but the scalar product closure hit its budget (14 observed scalar rows, 400000 product terms, 500000 matrix cells, 100000000 work units per attack call shared across active goals): 2 session(s), active network, 5 input strategies/slot, 8000 configuration(s) (exhaustive)` | mismatch; closure budget follow-up / MILK-31 |
| `interleaving_dual_confirmation.mb` | agreement `{c, n1, t1, n2, t2}` | ATTACK | UNKNOWN | `no attack found, but the search was sampled: 2 session(s), active network, 5 input strategies/slot, 20000 configuration(s) (random sample)`; note: derivation search not applied (`hash` in `verify`) | mismatch; KOD-39 backlog / MILK-31 |
| `weak_fs_random_mask.mb` | soundness `… knows Prover.x` | UNKNOWN (expectation; hand truth ATTACK) | UNKNOWN | `soundness declined: the Fiat-Shamir challenge does not bind the commitment; no forger could construct a confirming transcript` | matches expectation; KOD-33 fail-closed |
| `prod3_leak.mb` | secrecy `Alice.s` | UNKNOWN (expectation; hand truth ATTACK) | UNKNOWN | `no attack found, but the affine closure cannot be shown complete for this goal: the target is degree 6 in attacker-unknown values, and the closure forms only one round of pairwise products: 1 session(s), active network, 4 input strategies/slot, 64 configuration(s) (exhaustive)` | matches expectation; KOD-52 fail-closed (Done) |
| `ratio_composite_divisor.mb` | secrecy `Alice.a` | UNKNOWN (expectation; hand truth ATTACK) | UNKNOWN | `no attack found, but the affine closure cannot be shown complete for this goal: the observed scalar row r2 is degree 2 in attacker-unknown values, and the span is complete only for affine rows: 1 session(s), active network, 4 input strategies/slot, 16 configuration(s) (exhaustive)` | matches expectation; KOD-52 fail-closed (Done) |
| `product_row_single.mb` | secrecy `Alice.a` | UNKNOWN | UNKNOWN | `no attack found, but the affine closure cannot be shown complete for this goal: the observed scalar row r1 is degree 2 in attacker-unknown values, and the span is complete only for affine rows: 1 session(s), active network, 4 input strategies/slot, 4 configuration(s) (exhaustive)` | matches expectation; KOD-52 fail-closed (Done) |
| `product_rows_unknown_factor.mb` | secrecy `Alice.a` | UNKNOWN | UNKNOWN | `no attack found, but the affine closure cannot be shown complete for this goal: the observed scalar row r1 is degree 2 in attacker-unknown values, and the span is complete only for affine rows: 1 session(s), active network, 4 input strategies/slot, 16 configuration(s) (exhaustive)` | matches expectation; KOD-52 fail-closed (Done) |
| `examples/goals/schnorr.mb` | soundness `… knows Prover.x` | UNKNOWN (golden; hand truth HOLDS) | UNKNOWN | `soundness declined: the attacker-programmed session is not accepted by Verifier, so there is no second accepting transcript` | matches golden; cross-check marks Milkybar≠GT; KOD-33 follow-up / MILK-31 |
| `examples/goals/schnorr_fiat_shamir.mb` | soundness `… knows Prover.x` | UNKNOWN (golden; hand truth HOLDS) | UNKNOWN | `soundness declined: the attacker-programmed session is not accepted by Verifier, so there is no second accepting transcript` | matches golden; cross-check marks Milkybar≠GT; KOD-33 follow-up / MILK-31 |

### Out-of-model rows (expected diagnostics, not security verdicts)

| Fixture | Goal | Verdict | Printed reason |
|---|---|---|---|
| `or_proof_hvzk_inexpressible.mb` | `zero_knowledge Prover.x1` | UNSUPPORTED | `simulator construction is not implemented yet; the goal parses but is not checked` |
| `or_proof_hvzk_inexpressible.mb` | `never { .. }` | UNSUPPORTED | `trace predicates are not implemented yet; the goal parses but is not checked` |
| `vacuous_corrupt_goal.mb` | `secrecy Prover.x` | VACUOUS | `Prover is corrupted by the threat model` |
| `vacuous_corrupt_goal.mb` | `agreement Verifier accepts with Prover on {R, s}` | VACUOUS | `a corrupted role takes part in the goal` |

These match expectations, are not counted as passes, and no row aborted.

### Cross-check and advisory scope

`CROSSCHECK_CI=1` strict run exited 0: `P0 false-HOLDS vs ground truth: 0`,
`ProVerif faithful/proxy rows: 69/69 agree with ground truth; 0 disagree`,
`Modelling-gap rows: 6`, `Milkybar HOLDS vs ProVerif ATTACK on faithful/proxy
rows: 0 (known baseline 0; new 0)`, `Table vs design/crosscheck-results.md:
MATCH`, `Result: PASS`. Ten rows are `Milkybar≠GT` against the unchanged hand
ground truth: `commit_reveal` and `blinding_inv` agreement, and eight soundness
rows (`chaum_pedersen`, `okamoto`, `or_proof`, `replay_fiat_shamir`,
`schnorr_fiat_shamir`, `schnorr_interactive`, `examples/goals/schnorr` and
`examples/goals/schnorr_fiat_shamir`); all are recorded in the committed table
and no false HOLDS appears in the 31-file manifest. ProVerif still confirms the
ground-truth `ATTACK` for `commit_reveal`, which Milkybar now reports only as
`UNKNOWN`.

**What zero P0 on the corpus proves and does not prove.** It proves that at
`fbf78a33`, none of the 57 recorded corpus files has an engine `HOLDS` where
hand ground truth says `ATTACK`, and no false `ATTACK` appears; the three
previously P0 agreement goals are now explicit `UNKNOWN` mismatches with named
coverage gaps, not silent passes. It does **not** prove that no false `HOLDS`
exists elsewhere. The corpus is a sample, the searches are bounded and many
searches are sampled, and at `fbf78a33` the known advisory `ProverInvHidesForgery`
fixture reported menu `HOLDS` for an out-of-fragment `inv` protocol (as of #60,
`9c4c3405`, it reports `UNKNOWN`). A green record
elsewhere would still be evidence over tested inputs only, not a proof.

**Coverage statement.** This is evidence over 57 corpus files, 220 corpus
expectations, 9 goals protocols / 14 golden rows, 75 cross-check rows and 90
SPEC checks at `fbf78a33`. It is not proof that no false `HOLDS` exists anywhere
else; bounded search and a sampled corpus cannot show absence. At `fbf78a33`,
`ProverInvHidesForgery` reported menu `HOLDS` outside the corpus; as of #60
(`9c4c3405`) it reports `UNKNOWN`.

Classification key used for round-2 mismatches (this round's brief):

- **(a) expressiveness limit** — the protocol/goal or attack scenario lies outside
  Milkybar's documented language/model (inexpressible constructs, sequential-session
  model, attacker-initiated partial sessions, single-run static hygiene, sampled search
  bounds); not an engine verdict bug within the model.
- **(b) engine bug** — Milkybar returns a wrong verdict/result for an expressible
  protocol inside its documented model (including false HOLDS, false ATTACK, and a
  concrete run failure).
- **(c) corpus error** — a mistake in the fixture/ground truth (none remain in round 2;
  round-1 corrections are recorded at the end of this file).

Round 1's historical prose used `(a)` for "engine false HOLDS" and `(c)` for "known
modeling limit"; under the round-2 key those are `(b)` engine bug (the five attack.rs
false HOLDS on expressible protocols) and `(a)` expressiveness limit (`or_proof.mb`
single-prover/disjunctive soundness), respectively.

## Historical P0 false-HOLDS findings (top priority, all rounds)

A Milkybar HOLDS on a ground-truth-ATTACK protocol is a P0 false-HOLDS finding. The two
original rounds recorded **10** in the 44-protocol corpus: 6 from round 1 and 4 new in
round 2 (all four new P0s class (b) engine bugs). At `3f9f2cb5` seven no longer print
false `HOLDS`: five are fixed to `ATTACK` by KOD-33 and A1 (`weak_fiat_shamir.mb`,
`weak_fs_constant_challenge.mb`, `weak_fs_challenge_before_commit.mb`,
`elgamal_exchange.mb`, `reflection_symmetric.mb`), and two report `UNKNOWN` mismatches
(`blinding_inv.mb` agreement under the agreement coverage gate, `or_proof.mb` soundness
under the strict two-session soundness check). At the `3f9f2cb5` baseline, 3 P0
false `HOLDS` remained in the 57-file corpus: `commit_reveal.mb` agreement,
`reflection_tag_confirmation.mb` agreement and
`key_confusion_unknown_key_share.mb` agreement (all MILK-31/KOD-37, #36 held).
At `fbf78a33` the agreement hash-tag coverage gate closed those three rows to
`UNKNOWN` against unchanged `ATTACK` ground truth; they are listed in the R0
result block above, and the corpus summary is 15 mismatches with 0 P0
false-HOLDS and 0 false-ATTACK. That is a bounded result over the recorded
57-file corpus, not absence of false `HOLDS` elsewhere; see the open advisories
in the result block.

Round 3 additions (fixtures `prod3_leak.mb` and `ratio_composite_divisor.mb`, found
reviewing the default-deny design — KOD-52). Both are ground truth `ATTACK` and both
used to print `HOLDS`; the counterexamples bound §3.1's completeness fragment by degree
and by division. **[FIXED by KOD-52's fail-closed gate: both now report `UNKNOWN`, so
the corpus records `UNKNOWN` for them.]** The engine no longer claims a complete span
for a goal outside the affine fragment; it names the reason instead.

0. **`prod3_leak.mb` — secrecy `Alice.s`.** The attacker observes `r1 = u1*u2`,
   `r2 = u3*u4`, `r3 = u5*u6` and computes `s = r1*r2*r3`. The closure forms one round
   of pairwise products, so it holds `r1*r2` but never `r1*r2*r3`; nothing is truncated,
   so no cut note fired and the verdict was `HOLDS` with "(exhaustive)".
   `design/false-holds-root-causes.md` §3.1 therefore bounds the fragment by degree.
1. **`ratio_composite_divisor.mb` — secrecy `Alice.a`.** `r1 = b + c` and
   `r2 = a*(b + c)` are revealed, so `a = r2 * inv(r1)`. The closure forms sums, scaled
   copies and one round of products but never a quotient, so a degree-1 target was
   still missed; §3.1's affine-row condition is what excludes it.

Round 2 (new):

1. **`weak_fs_constant_challenge.mb` — soundness — HOLDS, ground truth ATTACK.
   [FIXED by KOD-33: now `ATTACK`, forgery `R' = -c*X`, `s' = 0`.]**
   The challenge is the public constant `c = hash_scalar("weak-fs-constant", 0)`,
   independent of statement/commitment. A forger picks any `s`, sets
   `R = s*G - c*X`, and satisfies `s*G == R + c*X` without knowing `x`; the extractor
   gets no two distinct challenges. The engine rewound the given honest `Prover` with a
   programmed oracle, treated the programmed hash scalar as a fresh challenge, and
   extracted `x` from two honest transcripts. Class **(b) engine bug**.
2. **`weak_fs_challenge_before_commit.mb` — soundness — HOLDS, ground truth ATTACK.
   [FIXED by KOD-33: now `ATTACK`, forgery `R' = -c*X`, `s' = 0`.]**
   Challenge `c = hash_scalar("weak-fs-before", X)` depends only on the public statement
   and not on commitment `R` (challenge predictable before commit). A forger chooses `s`
   and sets `R = s*G - c*X`; the verifier accepts with no witness (simulatable proof).
   Same rewind-only extraction missed the forger. Class **(b) engine bug**.
3. **`reflection_tag_confirmation.mb` — agreement Bob accepts with Alice on {cB, tA} —
   HOLDS, ground truth ATTACK.** Bob emits `(cB, tB = H("rt-confirm", cB, K_b))` and
   later checks `tA == H("rt-confirm", cB, K_b)`; the symmetric tag has no direction or
   role binding. The attack is expressible within the single declared sequential session
   (no Bob-only session needed): (1) Bob emits `(cB, tB)`; (2) attacker delivers chosen
   `cB' != cB` with honest `tB` to Alice; (3) Alice's respond assert
   `tB == H("rt-confirm", cB', K_a)` fails, so Alice aborts and never sends `tA`;
   (4) attacker delivers Bob's own `tB` on the Alice→Bob `tA` slot; (5) `verify Bob`
   checks `tA == H("rt-confirm", cB, K_b)` using Bob's local `cB`, and `tB` is exactly
   that value (same formula, `K_a == K_b`), so Bob accepts `{cB, tA = tB}`; (6) Alice's
   session aborted holding `cB' != cB` and no `tA`, so no Alice session ran with the
   accepted values and injective agreement fails. The engine prints HOLDS because of
   (i) the cross-slot reflection gap — `Opt::Replay` copies only same-slot earlier-session
   values (`attack.rs` ~889-893), with no option to deliver `tB` from the Bob→Alice wire
   into the Alice→Bob `tA` slot — and (ii) the aborted-sender delivery drop
   `if aborted.contains(&sd.from.name) { continue; }` before `apply_opt` (`attack.rs`
   ~810-813), which skips delivering `tA` once nominal sender Alice aborts. Same
   engine-bug family round 1 adjudicated for `blinding_inv.mb` and
   `reflection_symmetric.mb`. Class **(b) engine bug** (the Bob-only-session path is
   additional, not required). **Known engine gap: the agreement coverage gate now reports
   `UNKNOWN` (wire tags `tA` and `tB` share the `rt-confirm` label), while the
   ground truth stays `ATTACK`. Recorded as a mismatch against ground truth.**
4. **`key_confusion_unknown_key_share.mb` — agreement Bob accepts with Alice on
   {A, B, tA} — HOLDS, ground truth ATTACK.** Bob receives Alice's public point `A` on
   the wire; an attacker replaces it with its own chosen `A' = z*G`, computes
   `K_b = Hscalar("ku-kdf", b*A') = Hscalar(b*z*G)` from `z` and public `B = b*G`, and
   sends `tA' = H("ku-auth", K_b)`. Bob accepts a transcript with `A' != Alice.A`.
   (The engine does flag secrecy of `Bob.K_b` ATTACK for the same substitution.) The
   agreement search's per-slot wire options (`Honest/Replay/Chosen/Offset/Identity`)
   cannot place the attacker-computed hash tag on the `tA` slot, so Bob only accepts on
   the honest transcript. Class **(b) engine bug**. **Known engine gap: the agreement
   coverage gate now reports `UNKNOWN` (`Bob` checks a hash over `A`, a public value
   received on the wire without `knows`), while the ground truth stays `ATTACK`.
   Recorded as a mismatch against ground truth.**

Round 1 (already documented below, listed here so all P0s are at the top):

5. `weak_fiat_shamir.mb` — soundness — HOLDS (missing statement `X` from Fiat-Shamir
   hash; rewind-only extractor). **[FIXED by KOD-33: now `ATTACK`.]**
6. `elgamal_exchange.mb` — agreement `{M, C1, C2}` — HOLDS (ElGamal rerandomisation
   `(C1+G, C2+B)` needs a coordinated per-wire substitution). **[FIXED by A1: now `ATTACK`.]**
7. `commit_reveal.mb` — agreement `{commitment, choice, blind}` — HOLDS (attacker cannot
   place `H(u,v)` on the commitment slot with per-slot options). **Known engine gap: the
   agreement coverage gate now reports `UNKNOWN` (the wire-delivered `commitment` hash
   is computable from the wire), while the ground truth stays `ATTACK`. Recorded as a
   mismatch against ground truth.**
8. `blinding_inv.mb` — agreement `{M, blinded, echoed}` — HOLDS (cross-wire saved-value
   substitution not representable per slot). **Known engine gap: the agreement coverage
   gate now reports `UNKNOWN` (the tuple holds a plain copy of a received wire the
   delivery menu cannot move), while the ground truth stays `ATTACK`. Recorded as a
   mismatch against ground truth, not as a change in what the protocol guarantees.**
9. `reflection_symmetric.mb` — agreement `{cA, rA}` — HOLDS (sequential replay delivery
   skipped when nominal sender aborts; plus cross-slot reflection gap). **[FIXED by A1:
   now `ATTACK`.]**
10. `or_proof.mb` — single-secret soundness — HOLDS (OR soundness is disjunctive;
    single-prover rewinding extracts the branch-1 witness; class **(a) expressiveness
    limit**). **Current: reports `UNKNOWN` under the G-8 soundness gate (#48); ground
    truth is still `ATTACK`, so it remains a mismatch.**

## Fail-closed soundness (G-8)

A `soundness` goal on the gate-pass path now requires three facts the rewind
argument claims: both sessions are accepted by the verifier, the two challenges
differ, and the response's nonce is the one the second session replayed. Where a
fact is missing the verdict is `UNKNOWN`, never `HOLDS`. The second session of the
current rewind model is not accepted (the programmed challenge never reaches the
verifier's `verify` block), so every gate-pass `soundness` goal is `UNKNOWN` today:
`chaum_pedersen`, `okamoto`, `replay_fiat_shamir`, `replay_fs_verifier_nonce_ok`,
`schnorr_interactive`, `schnorr_fiat_shamir`, `weak_fs_missing_message_binding` and
`or_proof`. The ground-truth column is unchanged: those rows are recorded as
`MISMATCH` (engine `UNKNOWN`, ground truth as derived by hand), not as a change to
what the protocol actually guarantees.

## Agreement hash-tag and inverse coverage gate (KOD-37)

An unresolved agreement goal whose tuple holds or contains a `hash`,
`hash_scalar`, or `inv` call (including nested inside arithmetic expressions)
that the per-slot delivery menu cannot cover now reports `UNKNOWN` instead of
`HOLDS`. The predicate
reads the protocol's own steps and the goal tuple; it adds no attacker option, no
search and no trace generation. Four shapes are named:

- a wire-delivered tuple hash whose binding expression is computable from the
  wire, directly or nested in arithmetic (`commit_reveal.mb` — the attacker
  chooses the opening values and replaces the commitment with `H(u,v)`; the menu
  cannot synthesise the hash; `NestedHashArithmetic` in `attack_deriv_tests.rs`
  pins the nested arithmetic shape);
- a wire-delivered tuple `inv` whose binding expression is computable from the
  wire, directly or nested in arithmetic (`ProverInvHidesForgery` and
  `NestedInvHidesForgery` in `attack_deriv_tests.rs` — the attacker sees `c` and
  synthesises `inv(c + 1)` or `2 * inv(c + 1)` and the matching linear response;
  no corpus row has this shape and the menu cannot synthesise the inverse);
- two wire tags from distinct roles under the same hash label with no
  distinguishing payload literal or role qualifier (`reflection_tag_confirmation.mb`
  — the menu cannot copy Bob's `tB` from the Bob->Alice wire onto the Alice->Bob
  `tA` wire);
- a verifier's acceptance depends on a public value received on the wire without
  `knows` (`key_confusion_unknown_key_share.mb` — the menu cannot substitute `A`
  and synthesise the matching tag).

The ground-truth column is unchanged: those three rows stay `ATTACK` in
`expected-ground-truth.txt` and are recorded as `MISMATCH` (engine `UNKNOWN`, ground
truth as derived by hand), not as a change to what the protocols guarantee. They
leave the P0 false-HOLDS class; the corpus summary at `fbf78a33` is 15
mismatches with 0 P0 false-HOLDS and 0 false-ATTACK. Supported agreement `HOLDS`
are pinned by tests and unchanged: `commit_reveal_trusted_ok`, `dh_mac_hash`,
`kex_static_auth_fix_ok`, `multiple_generators_distinct`, `pedersen_opening`,
`reflection_role_bound_fix_ok` and `replay_fs_verifier_nonce_ok`.

## Round 2 (22 new protocols, MILK-18)

All 22 new files were run with `milkybar check`, `milkybar attack` (default budget) and
`milkybar run` (default, and noted where static check rejects first). The extended
`scripts/check-corpus.sh` now also compares optional `run` expectations and labels
attack mismatches `P0-FALSE-HOLDS` / `FALSE-ATTACK`. Script summary at round-2 time:
14 mismatch lines (6 round-1 P0 + 4 new P0, all four new P0 class (b) engine bugs, +
1 false ATTACK + 3 other: run, UNKNOWN, check), i.e. 8 new mismatches across the 22
new protocols. After the KOD-33 soundness gate (`#26`) the summary is **10 mismatch
lines** (5 P0 false-HOLDS, 1 false-ATTACK, 4 other): the three weak-Fiat-Shamir
soundness P0s are fixed.

### Round 2 mismatch details

1. **`multiple_generators_distinct.mb` — run FAIL — class (b) engine bug (generator
   aliasing). [FIXED by KOD-36: `run` passes and agreement `HOLDS` is no longer
   vacuous.]** Ground truth: independent `G,H` satisfy `G != H`, so honest `run` must
   pass and `agreement ... on {X}` holds. Milkybar concretely maps both generators to
   `RISTRETTO_BASEPOINT_POINT` (`runtime.rs:150-151`; symbolically `attack.rs:146-149`
   returns constant `1` for every generator), so `assert G != H` is false, `run` exits 1,
   and attack prints HOLDS for agreement only vacuously (zero accepting sessions;
   `check_agreement` returns no attack when `accepting` is empty).
2. **`multiple_generators_mask_trap.mb` — secrecy Alice.x — engine ATTACK, ground
   truth HOLDS — class (b) engine bug (false ATTACK from aliasing). [FIXED by KOD-36:
   `G - H` stays nonzero, so secrecy is `HOLDS`.]** Ground truth:
   `out = x + Hscalar("alias-mask", x*(G-H))` with independent nonzero `D = G-H`; only
   `out` is sent, and recovering `x` requires searching ~2^252 scalars or inverting the
   random oracle, so `x` stays secret. With aliasing `G = H`, `D = 0`, `x*D` is the
   identity point, `h = Hscalar("alias-mask", identity)` is a public constant, and
   `out - h = x`. Engine reports ATTACK: linear combination of `{1, out}`, confirmed
   against concrete values.
3. **`interleaving_dual_confirmation.mb` — agreement — engine UNKNOWN, ground truth
   ATTACK — class (a) expressiveness limit (sequential-session model + sampled
   search).** Ground truth attack splices two concurrent Alice sessions that both
   answered Bob0's challenge `c0`: deliver `(n1_0,t1_0)` from Alice0 and `(n2_1,t2_1)`
   from Alice1; both tags verify at Bob0, but no single Alice session holds all four
   values. Milkybar runs sessions strictly sequentially (`attack.rs` simulate loop) and
   per-slot options cannot copy future session-1 values into session-0 Bob, nor splice
   across slots. With 2 sessions and 5 slots, `4^5 * 5^5 = 3,200,000 > 20,000` budget,
   so the search is sampled and prints UNKNOWN (not HOLDS). Class **(a)**.
4. **`weak_fs_constant_challenge.mb` — soundness — HOLDS vs ATTACK — P0, class (b).**
   See top P0 entry #1. Engine printed `rewinding extractor recovers Prover.x: linear
   combination of {s, s}`. **[FIXED by KOD-33: now `ATTACK`.]**
5. **`weak_fs_challenge_before_commit.mb` — soundness — HOLDS vs ATTACK — P0, class
   (b).** See top P0 entry #2. **[FIXED by KOD-33: now `ATTACK`.]**
6. **`reflection_tag_confirmation.mb` — agreement — HOLDS vs ATTACK — P0, class (b).**
   See top P0 entry #3 (single-session cross-slot reflection of Bob's `tB` onto the
   `tA` slot; same cross-slot-delivery / aborted-sender-drop engine gap as round-1
   `blinding_inv.mb` and `reflection_symmetric.mb`). **Engine gap: the agreement
   coverage gate now reports `UNKNOWN`; ground truth stays `ATTACK`.**
7. **`key_confusion_unknown_key_share.mb` — agreement — HOLDS vs ATTACK — P0, class
   (b).** See top P0 entry #4. Secrecy `Bob.K_b` is correctly ATTACK; agreement is now
   an `UNKNOWN` engine gap under the agreement coverage gate; ground truth stays
   `ATTACK`.
8. **`nonce_reuse_cross_session_role.mb` — check accept vs ground truth reject — class
   (a) expressiveness limit (single-run static hygiene).** `nonce k` is role-level and
   reused across both declared sessions (secret `x` recovered by subtracting two
   responses; attack engine correctly reports ATTACK). The static analyzer's nonce
   hygiene tracks use within a single syntactic path and accepts the protocol, missing
   cross-session role-level reuse.

No other mismatches: the remaining 14 new protocols match ground truth on every
declared check/attack/run expectation.

### Inexpressible / unsupported / vacuous goals (not wrong verdicts)

- **`or_proof_hvzk_inexpressible.mb`**: `goal zero_knowledge Prover.x1` and
  `goal never { false }` parse but print `UNSUPPORTED` ("simulator construction is not
  implemented yet..."; "trace predicates are not implemented yet..."). These are
  **inexpressible** in the current checker, not wrong verdicts. OR soundness is
  disjunctive (`knows x0 OR knows x1`), which Milkybar's grammar cannot express; the
  single-secret goal used in round-1 `or_proof.mb` is a category error and is not
  repeated here. Secrecy `x1` and `x0` correctly HOLDS.
- **`vacuous_corrupt_goal.mb`**: with `threat { corrupt Prover; }`, both goals print
  `VACUOUS` ("Prover is corrupted by the threat model"; "a corrupted role takes part in
  the goal"). Goals over corrupted roles are vacuous/not security verdicts; engine
  output matches expectation.
- The language has no signatures, encryption, MACs, pairings or mutable state; tags in
  the KEX/key-confusion protocols are modelled as keyed hashes in the generic-group +
  random-oracle model (model-relative verdicts, as in round 1 `dh_mac_hash.mb`).

### Round 2 full results table (at round-2 baseline `e3cd973`; historical)

Verdict shorthand: `H` = HOLDS, `A` = ATTACK, `UNSUPPORTED`/`VACUOUS`/`UNKNOWN` as
printed; `check a/r` = analyzer accept/reject; `run P/F` = exit 0 / nonzero.

| File | Ground truth | Engine verdict at round-2 baseline | Match? |
|---|---|---|---|
| `multiple_generators_distinct.mb` | check a; run P; agreement {X} H | check a; run **P**; agreement H | yes (fixed by KOD-36) |
| `multiple_generators_mask_trap.mb` | check a; run P; secrecy Alice.x H | check a (warn); run P; secrecy **H** | yes (fixed by KOD-36) |
| `or_proof_hvzk_inexpressible.mb` | check a; run P; secrecy x1 H; secrecy x0 H; zero_knowledge inexpressible; never inexpressible | check a; run P; H, H; UNSUPPORTED, UNSUPPORTED | yes (inexpressible marked) |
| `interleaving_dual_confirmation.mb` | check a; run P; agreement {c,n1,t1,n2,t2} **A** | check a (warn); run P; agreement **UNKNOWN** (sampled) | **NO (a)** |
| `weak_fs_constant_challenge.mb` | check a; run P; secrecy H; soundness **A** | check a; run P; H; **A** | yes (fixed by KOD-33) |
| `weak_fs_challenge_before_commit.mb` | check a; run P; secrecy H; soundness **A** | check a; run P; H; **A** | yes (fixed by KOD-33) |
| `weak_fs_missing_message_binding.mb` | check a; run P; secrecy H; soundness H; agreement {m,R,s} A | check a; run P; H, H, A | yes |
| `vacuous_empty_verify.mb` | check a; run P; agreement {m} A | check a; run P; agreement A | yes |
| `vacuous_corrupt_goal.mb` | check a; run P; secrecy VACUOUS; agreement VACUOUS | check a; run P; VACUOUS, VACUOUS | yes (vacuous) |
| `replay_fs_verifier_nonce_ok.mb` | check a; run P; secrecy H; soundness H; agreement {n,R,s} H | check a; run P; H, H, H (8000 exh.) | yes |
| `reflection_tag_confirmation.mb` | check a; run P; secrecy a,b,K_a H; agreement {cB,tA} **A** | check a; run P; H,H,H; agreement **UNKNOWN** (gate) | **NO — engine gap (was P0), GT stays A** |
| `reflection_role_bound_fix_ok.mb` | check a; run P; secrecy a,b,K_a,K_b H; agreements 2x H | check a; run P; all H (256 exh.) | yes |
| `pedersen_commitment_rerandomize.mb` | check a; run P; secrecy x A; secrecy r A; agreement {C,x,r} A | check a; run P; A, A, A (Offset C+G,x+1) | yes |
| `commit_reveal_trusted_ok.mb` | check a; run P; secrecy choice A; secrecy blind A; agreement H | check a; run P; A, A, H | yes |
| `key_confusion_unknown_key_share.mb` | check a; run P; secrecy a,b,K_a H; secrecy Bob.K_b A; agreement {A,B,tA} **A** | check a; run P; H,H,H,A; agreement **UNKNOWN** (gate) | **NO — engine gap (was P0), GT stays A** |
| `kex_identity_point_attack.mb` | check a; run P; secrecy a,b H; secrecy K_a,K_b A; agreement {A,B,tA} A | check a (warn); run P; H,H,A,A,A | yes |
| `kex_static_auth_fix_ok.mb` | check a; run P; secrecy a,b,K_a,K_b,S_a,S_b H; agreements 2x H | check a (2 warn); run P; all H (256 exh.) | yes |
| `nonce_reuse_cross_session_role.mb` | check r; secrecy Prover.x A | check **a**; secrecy A | **NO check (a)** |
| `nonce_deterministic_reuse.mb` | check r; secrecy Prover.x A | check r; secrecy A (run refuses static error) | yes |
| `nonce_fixed_zero.mb` | check r; secrecy Prover.x A | check r; secrecy A (run refuses static error) | yes |
| `linear_secret_relation_leak.mb` | check r; secrecy x A; secrecy y A | check r; secrecy A, A (run refuses static error) | yes |
| `blind_otp_secure.mb` | check a; run P; secrecy x H; secrecy r H | check a; run P; H, H | yes |

Notes on round-2 rows:
- `weak_fs_missing_message_binding.mb` agreement ATTACK is found by `Offset` on the
  `m` wire (challenge/assertion ignore `m`); the attack trace shows the attacker-chosen
  message value.
- `pedersen_commitment_rerandomize.mb` agreement ATTACK is found by the coordinated
  per-slot choices `C -> C+G` and `x -> x+1` along with honest `r` (both are independent
  slots so the per-slot `Offset` strategy covers the rerandomisation), confirming the
  rerandomisable-commitment break. (Identity on all slots also yields `0,0,0`.)
- `kex_identity_point_attack.mb` agreement and secrecy breaks are found with `Identity`
  point substitutions on `A` and/or `B`; `K_a`/`K_b` derive as `Hscalar(..., identity)`.
- `nonce_reuse_cross_session_role.mb`, `nonce_deterministic_reuse.mb`,
  `nonce_fixed_zero.mb`, and `linear_secret_relation_leak.mb` are intentionally
  insecure (ground truth check reject); default `milkybar run` refuses to execute when
  static check reports errors, so no `run` expectation is listed for them (honest
  execution with checks bypassed would satisfy the equations).
- Check warnings (accepted): `multiple_generators_mask_trap.mb` (deterministic hash of
  secret without nonce blinding, A-2), `interleaving_dual_confirmation.mb` (4 warnings:
  redundant reveal of n1/n2 and deterministic-hash warnings for t1/t2),
  `reflection_tag_confirmation.mb` / `reflection_role_bound_fix_ok.mb` (deterministic
  keyed hash reveals), `kex_identity_point_attack.mb` (deterministic hash reveal),
  `kex_static_auth_fix_ok.mb` (2 deterministic-hash warnings on tags).
- Generator aliasing was the root cause noted in round 2 (fixed by KOD-36 in #30):
  `multiple_generators_distinct.mb` failed `run` and `multiple_generators_mask_trap.mb`
  yielded a false ATTACK, both concrete evidence of the `runtime.rs`/`attack.rs` alias
  bug described in round 1.

## Round 1 (22 original protocols)

Engine: `main` baseline `80f20b6a9` (`cargo build --release --locked`), binary
`target/release/milkybar` (the corpus branch changes only examples/docs, no Rust
sources). All 22 protocols in this directory were run with
`milkybar check` and `milkybar attack` (default budget 20000). Every attack search below
is exhaustive within its printed bounds (largest: 8000 configurations for
`reflection_symmetric.mb`). I also ran `milkybar run` on the 20 protocols that check
accepts; all 20 exited 0. After an adversarial review of the first draft, ground truth
for three agreement goals (`blinding_inv`, `commit_reveal`, `elgamal_exchange`) and the
`weak_fiat_shamir` fixture were corrected (see "Review corrections" at the end); the
table and mismatch list below are the final post-correction results.

Ground truth for each protocol was derived by hand and is recorded in the header of each
`.mb` file and in `expected-ground-truth.txt`. The advisory script
`scripts/check-corpus.sh` prints the mismatches against that file.

Verdict shorthand in the table: `H` = HOLDS, `A` = ATTACK; `check a/r` = analyzer
accept/reject (exit 0 / exit 1). Every goal is listed in file order.

## Summary of mismatches (false-HOLDS first)

Engine returned HOLDS on six goals whose hand-derived ground truth is ATTACK. There are
**no engine false ATTACKs** and **no remaining wrong ground truth**. Five mismatches are
class (a) engine false HOLDS (weak Fiat-Shamir omission, three coordinated active attacks
the per-slot substitution search misses, and the reflection protocol whose sequential
replay is dropped by an `attack.rs` abort-before-delivery bug plus a single-session
cross-slot reflection gap); one is a class (c) known modeling limit (OR disjunction).

### 1. `weak_fiat_shamir.mb` — soundness — **(a) engine false HOLDS (worst) — FIXED by KOD-33**

`weak_fiat_shamir.mb` has the verifier accept the statement `X` from the transcript
(`Prover -> Verifier: X, R, s`) and computes the challenge `c = hash_scalar("weak-fs", R)`,
omitting `X`; it verifies `s*G == R + c*X`. This is a weak Fiat-Shamir omission: an attacker
with no witness picks arbitrary `R` (point) and `s` (scalar), computes `c = H(R)`, sets
`X' = (s*G - R)/c`, and sends `(X', R, s)`. The verifier accepts a proof for the
attacker-selected statement `X'` without the attacker knowing `dlog(X')` or `Prover.x`.
(With `c = H(X, R)`, `X'` would have to satisfy the fixed-point relation `c = H(X', R)`.)

The engine reported:

```
line 41: secrecy Prover.x  HOLDS
line 42: soundness Verifier accepts => knows Prover.x  HOLDS
```

After the KOD-33 soundness gate it reports soundness `ATTACK` (the forger delivers its
own `X`, `R`, `s` and the verifier accepts without a witness).

Its soundness procedure rewinds the protocol's given `Prover` role with the same nonces,
programs the random oracle to return a fresh challenge in the second transcript, and
extracts `x` from `s1 - s2 = (c1 - c2)*x`; that succeeds for the honest prover code and
never searches for a forger choosing `X'` after hashing `R`. The static analyzer also
accepts the omission (v1 static rules do not check Fiat-Shamir domain separation). README
lines 96–97 describe the rewind-only soundness method, but the stated goal is false and
weak-FS omission is not listed under Limits as out of scope, so this is classified as an
engine false HOLDS.

**Minimal reproducer:** `examples/corpus/weak_fiat_shamir.mb`.
`target/release/milkybar attack examples/corpus/weak_fiat_shamir.mb` (default options).

### 2. `elgamal_exchange.mb` — agreement — **(a) engine false HOLDS (worst)**

`elgamal_exchange.mb` sends `C1 = r*G`, `C2 = M + r*B`, and Bob accepts after asserting
`C2 - b*C1 == M`, where `B = b*G` is public. ElGamal ciphertexts are rerandomizable: an
active attacker replaces the delivered `C1` with `C1 + G` and `C2` with `C2 + B`. Bob then
computes `(C2 + B) - b*(C1 + G) = C2 - b*C1 + B - b*G = M` and accepts, but his `C1` and
`C2` differ from Alice's session values, so `agreement Bob accepts with Alice on
{M, C1, C2}` fails. Since `M` is public, the simpler substitution `(C1' = 0, C2' = M)`
also decrypts to `M` and breaks agreement when both wires are delivered. The rerandomization
replacements are group combinations of values the attacker has
seen (`G` and public `B`), exactly the kind of span value README lines 93–95 say the
agreement attacker may deliver, but `attack.rs` only tries independent per-slot `Opt`
choices and never the coordinated pair `(C1 + G, C2 + B)`. The engine reports:

```
line 56: agreement Bob accepts with Alice on {M, C1, C2}  HOLDS
```

**Minimal reproducer:** `examples/corpus/elgamal_exchange.mb`; the coordinated tamper
`C1 -> C1 + G, C2 -> C2 + B` is the whole attack.

### 3. `commit_reveal.mb` — agreement — **(a) engine false HOLDS (worst)**

`commit_reveal.mb` has Bob accept a commitment and its opening solely from the active
network: `commitment = H("commit-corpus", choice, blind)`, then opening `(choice, blind)`,
with Bob asserting `H(choice, blind) == commitment`. Bob has no trusted copy of the
commitment. An active attacker chooses its own scalars `u, v`, replaces the commitment
with `H("commit-corpus", u, v)`, and replaces the opening with `(u, v)`; Bob's assertion
passes with the attacker's values, none of which match Alice's session, so
`agreement Bob accepts with Alice on {commitment, choice, blind}` fails. Hash binding only
stops a committer from equivocating after committing; it does not authenticate an
attacker-replaceable commitment. The engine's per-slot bytes strategy can choose only
random bytes, not `H(u, v)` for attacker-chosen `u, v`, so it never makes Bob accept with
substituted values. The engine reports:

```
line 40: agreement Bob accepts with Alice on {commitment, choice, blind}  HOLDS
```

**Minimal reproducer:** `examples/corpus/commit_reveal.mb`; substitution
`(H(u,v), u, v)` for any scalars `u, v` is the whole attack.

### 4. `blinding_inv.mb` — agreement — **(a) engine false HOLDS (worst)**

`blinding_inv.mb`: Alice sends `blinded = r*M` (a point `P`), Bob echoes it, and Alice
accepts if `inv(r)*echoed == M`. An active attacker saves Alice's outgoing `P = r*M`,
delivers `P + G` to Bob, and replaces Bob's returned echo with the saved `P`. Bob's
`blinded` and `echoed` are both `P + G`, while Alice computes `inv(r)*P = M` and accepts;
the agreement tuple `{M, blinded, echoed}` in Alice's accepting session differs from Bob's
session, so `agreement Alice accepts with Bob on {M, blinded, echoed}` fails even with both
honest roles running in the single configured session. Tampering each direction in
isolation fails Alice's assert, but the composed substitution does not. The saved `P` is a
value the attacker has already seen (in span), yet the engine has no option to replace the
echo with an earlier-step wire value (same-session cross-slot reflection), so it reports:

```
line 52: agreement Alice accepts with Bob on {M, blinded, echoed}  HOLDS
```

**Minimal reproducer:** `examples/corpus/blinding_inv.mb`; deliver `P + G` to Bob and `P`
back to Alice.

### 5. `or_proof.mb` — single-secret soundness — **(c) known modeling limit**

Ground truth: OR-proof soundness is disjunctive — `Verifier accepts => knows Other.x0 OR
knows Prover.x1` (for `X0 = x0*G`, `X1 = x1*G`). The single-secret goal
`soundness Verifier accepts => knows Prover.x1` is false in general: a prover knowing only
`x0` can simulate branch 1 by choosing random `c1, s1`, setting
`R1 = s1*G - c1*X1`, making a genuine branch-0 proof `(R0, c0, s0)`, and sending
`(R0, R1, c0, s0, s1)`; both verifier equations hold using only `x0`, never `x1`.
The engine reports `soundness Verifier accepts => knows Prover.x1  HOLDS` because its
checker rewinds the given `Prover` role (which always executes branch 1 with `x1`) and
extracts `x1`; it cannot quantify over an alternate adversarial prover, and Milkybar goal
syntax has no disjunction (`SPEC.md` goal grammar). Classified (c), citing README lines
96–97 (`Soundness reruns the prover with the same nonces and a new challenge, then tries to
extract the witness`) and README lines 68–69 / SPEC GoalKind (only single-owner
`soundness Verifier accepts => knows Owner.Var` is expressible). Note that read literally
as a cryptographic goal the engine is still returning HOLDS on a false statement; the
class (c) reflects that this follows from the documented single-prover extraction model.

**Minimal reproducer:** `examples/corpus/or_proof.mb` (`sessions=1`, 4^5 = 1024 configs,
exhaustive). Secrecy of `x1` and `x0` correctly HOLDS.

### 6. `reflection_symmetric.mb` — agreement — **(a) engine false HOLDS (worst)**

`reflection_symmetric.mb` derives a shared key `K` from static-static DH and uses the tag
`H("auth", cA, K)` with no sender, role, or direction binding. Bob's response to `cA` is
`rB = H("auth", cA, K_b)` and Alice's response is the same value `rA = H("auth", cA, K_a)`.
A reflection attacker interacting with Bob as Alice can send challenge `cA`, receive Bob's
own `rB = H("auth", cA, K)`, and return `rB` as `rA`; `verify Bob` tests
`rA == H("auth", cA, K_b)` and accepts without Alice participating and without knowing `K`.
So `agreement Bob accepts with Alice on {cA, rA}` fails. The engine reports all secrecy
goals and agreement HOLDS after exhaustive enumeration of 2 sessions / 3 slots / 8000
configurations:

```
line 71: agreement Bob accepts with Alice on {cA, rA}  HOLDS
```

This is class **(a) engine false HOLDS**, not a class (c) model limit, for two independent
reasons that stay inside the declared `sessions = 2` active network model:

1. **Sequential replay plus an `attack.rs` abort-before-delivery bug.** No interleaving or
   Bob-only session is needed. Session 0 runs honestly; Bob session 0 accepts
   `{cA_0, rA_0}`. In session 1, Alice draws fresh `cA_1 != cA_0`; the attacker replays
   `cA_0` (`Opt::Replay(0)`) to Bob on the `cA` wire, so Bob replies `rB_1 = rB_0`.
   Alice's `assert rB == hash("auth", cA_1, K_a)` fails and Alice aborts. The attacker
   replays `rA_0` (`Opt::Replay(0)`) to Bob on the `rA` wire; `verify Bob` sees
   `{cA_0, rA_0}` and accepts a second time although only Alice session 0 ever ran with
   those values, violating the default injective agreement. The configuration
   `[Honest, Honest, Honest, Replay(0), Honest, Replay(0)]` is among the 8000 enumerated
   configurations, but `crates/milkybar-core/src/attack.rs` around lines 811–813 executes
   `if aborted.contains(&sd.from.name) { continue; }` **before** `apply_opt`/delivery, so it
   drops the replayed `rA_0` delivery because the nominal sender Alice aborted. The
   independent agy review verified in a temporary build copy that allowing the replay
   delivery immediately makes `milkybar attack` report ATTACK on this exact trace. This is
   an engine bug in `attack.rs` (the corpus task forbids editing `attack.rs`), not a model
   limit.
2. **Single-session cross-slot reflection (same gap as `blinding_inv.mb`).** In one
   sequential session with both honest roles present, the attacker delivers `cA' != cA`
   (e.g. `0` or `cA + 1`) to Bob; Bob outputs `rB = H("auth", cA', K_b)`; Alice aborts
   because her own `cA` differs. The attacker reflects Bob's already-sent `rB` into the
   Alice->Bob `rA` slot, and `verify Bob` passes on `{cA', rB}` while Alice held
   `cA != cA'`. The engine's per-wire options cannot copy a cross-wire observed value into
   `rA` (the same class of missed span/cross-slot substitution as `blinding_inv.mb`), and
   the abort check at `attack.rs:811` also skips delivering `rA` once nominal sender Alice
   aborts. This path uses no interleaving and no Bob-only session; the earlier claim that
   Alice's `rA` must equal `rB` in the engine's run is false whenever the `cA` delivered
   to Bob differs from Alice's `cA`.

**Minimal reproducer:** `examples/corpus/reflection_symmetric.mb` with
`sessions Alice = 2, Bob = 2`; the sequential replay config above is the direct engine
trigger once delivery is not skipped for an aborted nominal sender.

## Full results table (at round-1 baseline `80f20b6a9`; historical)

| File | Ground truth | Engine verdict at round-1 baseline | Match? |
|---|---|---|---|
| `blinding_inv.mb` | check a; secrecy m H; secrecy r H; agreement {M,blinded,echoed} **A** | check a; secrecy H, H; agreement **H** | **NO (a)** |
| `chaum_pedersen.mb` | check a; secrecy Prover.x H; soundness H; agreement {X,Y,R1,R2,c,s} A | check a; secrecy H; soundness H; agreement A | yes |
| `commit_reveal.mb` | check a; secrecy choice A; secrecy blind A; agreement {commitment,choice,blind} **A** | check a; both secrecy A; agreement **H** | **NO (a)** |
| `dh_mac_hash.mb` | check a; secrecy a,b,K_a,K_b,S_a,S_b H; agreement Alice{Bob} H; agreement Bob{Alice} H | check a; all 6 secrecy H; both agreement H | yes |
| `dh_static_key.mb` | check a; secrecy a,b,shared_a H; secrecy shared_a forward A | check a; H, H, H, forward A | yes |
| `dh_unauth.mb` | check a; secrecy Alice.a H; secrecy Bob.b H; secrecy Alice.shared_a A | check a; H, H, A | yes |
| `elgamal_exchange.mb` | check a; secrecy m,r,b H; agreement {M,C1,C2} **A** | check a; all secrecy H; agreement **H** | **NO (a)** |
| `nonce_bias_two_equations.mb` | check r; secrecy Prover.x A | check r (2 errors incl. cascade); secrecy A | yes |
| `nonce_reuse.mb` | check r; secrecy Prover.x A | check r (2 errors incl. cascade); secrecy A | yes |
| `okamoto.mb` | check a; secrecy x H; secrecy y H; soundness H; agreement {X,R,c,s1,s2} A | check a; H, H, soundness H, agreement A | yes |
| `or_proof.mb` | check a; secrecy Prover.x1 H; secrecy Other.x0 H; soundness **A** | check a; both secrecy H; soundness **H** | **NO (c)** |
| `pedersen_hiding.mb` | check a; secrecy x H; secrecy r H | check a; both H | yes |
| `pedersen_opening.mb` | check a; secrecy x A; secrecy r A; agreement {C,x,r} H | check a; A, A, agreement H | yes |
| `reflection_symmetric.mb` | check a; secrecy a,b,K_a H; agreement {cA,rA} **A** | check a; all secrecy H; agreement **H** | **NO (a)** |
| `replay_fiat_shamir.mb` | check a; secrecy Prover.x H; soundness H; agreement {X,R,s} A | check a; H, H, A | yes |
| `schnorr_fiat_shamir.mb` | check a; secrecy Prover.x H; soundness H | check a; H, H | yes |
| `schnorr_interactive.mb` | check a; secrecy Prover.x H; soundness H; agreement {X,R,c,s} A | check a; H, H, A | yes |
| `trap_nonce_point_reuse.mb` | check a; secrecy Alice.k H | check a; H | yes |
| `trap_point_dlog.mb` | check a; secrecy Alice.x H | check a; H | yes |
| `trap_salted_commit.mb` | check a; secrecy choice H; secrecy salt H | check a; H, H | yes |
| `trap_two_fresh_nonces.mb` | check a; secrecy Prover.x H | check a; H | yes |
| `weak_fiat_shamir.mb` | check a; secrecy Prover.x H; soundness **A** | check a; secrecy H; soundness **A** | yes (fixed by KOD-33) |

Notes on the table:
- `nonce_bias_two_equations.mb` check errors are `secret s2 cannot be sent without reveal`
  (nonce coefficient 2 is not affine-masked) and the cascading `unknown identifier s2` in
  the verifier; `nonce_reuse.mb` reports `nonce k is already linearly consumed ...` plus
  the same cascade. Both match the ground-truth "check rejects"; the cascade is a static
  analyzer diagnostic nuisance, not a verdict mismatch.
- `dh_mac_hash.mb` check exits 0 with two advisory warnings about sending a deterministic
  hash of a secret (`reveal` of `tag_a`, `tag_b`); the protocol uses `reveal` because v1
  rejects sending such a hash without it, and the tags are public commitments in the
  protocol. `commit_reveal.mb` check exits 0 with one redundant-reveal warning.
- `elgamal_exchange.mb` and `blinding_inv.mb` use `let r = random(Scalar)` rather than
  `nonce` because the v1 analyzer only permits `nonce` in additive affine masks or
  generator multiplications; the attack engine still treats `r` as fresh randomness. This
  is a language/analyzer boundary, noted in the file headers. KOD-36 now gives each
  further declared generator an independent point derived from its declaration, so
  `G - H` is nonzero and the aliasing defect described below is historical.

## Other engine limitations observed (not check/attack verdict mismatches)

- **Multiple group generators aliased the same basepoint (engine bug; fixed by KOD-36
  in #30).** Declaring `group G = Ristretto255; group H = Ristretto255;` was accepted
  statically and gave separate symbolic generator flags, but `runtime.rs` inserted
  `RISTRETTO_BASEPOINT_POINT` for every generator and `attack.rs` (`Ctx::eval`) evaluated
  any generator identifier to the same constant `1 * basepoint`. Concrete evidence at
  that baseline:
  `target/release/milkybar run examples/corpus/chaum_pedersen.mb` prints identical point
  bytes for `R1` and `R2`. Pedersen, Okamoto, and Chaum-Pedersen all legitimately live in
  one group (Ristretto255) with two independent generators `G, H`; collapsing them to
  `G == H == basepoint` is not the README "One group (Ristretto255)" limit, it is an
  engine bug. For `pedersen_opening.mb`'s `C = x*G + r*H`, the alternate opening
  `(x+1, r-1)` satisfies `C` whenever `H == G` (and would pass its assert), whereas with
  independent generators it must fail. `pedersen_opening.mb` only tests the single honest
  opening, so its stated check/attack goal verdicts still match ground truth; the engine's
  binding check itself is unsound in this instantiation.

## Review corrections (Round 1)

The first draft of this corpus marked the agreements of `elgamal_exchange.mb`,
`commit_reveal.mb`, and `blinding_inv.mb` as HOLDS (matching the engine), and had
`weak_fiat_shamir.mb` with a trusted `knows Prover.X` that an attacker could not replace.
Adversarial review showed:

- ElGamal ciphertext rerandomization `(C1+G, C2+B)` preserves Bob's decrypted `M` while
  changing the agreement transcript;
- commit-reveal without a trusted commitment lets an attacker substitute `(H(u,v), u, v)`;
- the blinding protocol falls to a composed cross-wire substitution (deliver `P+G` to Bob,
  return saved `P` to Alice);
- weak Fiat-Shamir omission needs an attacker-selectable statement for its forgery to
  target this fixture.

Those were genuine ground-truth defects (old expectations would be class (d)), now fixed:
the three agreement expectations and fixture headers are ATTACK, `weak_fiat_shamir.mb` now
sends `X` from `Prover` to `Verifier` so the omitted-`X` forgery applies, and the table and
mismatch list above reflect the corrected results. Re-running the engine after these
corrections gave the same verdicts (HOLDS on all four goals), turning the three agreement
cases into class (a) engine false HOLDS mismatches rather than matches.

An independent agy review of head `e615437` then rejected the classification of
`reflection_symmetric.mb` as (c) and identified the sequential-replay `attack.rs:811`
abort-before-delivery bug plus the single-session cross-slot reflection path; that mismatch
is reclassified to (a) in this revision, with both paths documented above. The same review's
advisories were folded in here: removed the contradictory leftover sentence from
`elgamal_exchange.mb` and noted the simpler `(C1'=0, C2'=M)` substitution; clarified in
`weak_fiat_shamir.mb` that the unknown-`dlog(X')` forgery uses `R` of unknown discrete log
(e.g. `R = Prover.X`); reframed generator aliasing as an engine bug rather than a one-group
limit; fixed the minor header nits (`blinding_inv.mb` uses `inv(r) * echoed`, and
`dh_mac_hash.mb` lists all six secrecy targets).

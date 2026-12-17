# Cross-check of Milkybar verdicts against ProVerif 2.05

Date: 2026-12-17. Thread MILK-17; CI wiring and baseline refresh KOD-49.
Engine code was **not edited** by the cross-check; findings below are reported
only. The ProVerif translations are advisory: they run in the advisory
(non-required) `.github/workflows/crosscheck.yml` job, not as a required check.

## P0 findings: Milkybar false HOLDS (Milkybar HOLDS, ground truth ATTACK)

The MILK-17 cross-check originally recorded six false-HOLDS mismatches. PR #17
fixed two of them (`elgamal_exchange.mb`, `reflection_symmetric.mb` agreement) and
the KOD-33 soundness gate fixed a third (`weak_fiat_shamir.mb` soundness) — all
three now report `ATTACK` in the live Milkybar engine, agreeing with ProVerif and
ground truth. R0 is accepted on the bounded corpus, with advisories: the R0
acceptance run at `fbf78a33` records 15 conservative `UNKNOWN`/mismatch rows and
0 P0 false `HOLDS` (0 false `ATTACK`s) on the 57-file / 220-expectation corpus.
At the earlier `3f9f2cb5` baseline the run had 15 corpus mismatches (3 P0 false
`HOLDS`, 0 false `ATTACK`s, 12 other) and was not accepted: in this 31-file
manifest one false-HOLDS remained, `commit_reveal.mb`, which is independently
confirmed as an attack by ProVerif 2.05; the full 57-file corpus also had
`reflection_tag_confirmation.mb` and `key_confusion_unknown_key_share.mb`
(outside this manifest). At `fbf78a33` the agreement coverage gate also covers
hash-tag gaps, so `commit_reveal.mb` reports `UNKNOWN` and no false-`HOLDS` row
appears in this manifest or the recorded corpus (15 mismatches: 0 P0
false-`HOLDS`, 0 false-`ATTACK`); that is a bounded corpus result, not absence
of false `HOLDS` elsewhere. Open advisories: #36 is held, KOD-39/40/41 are
backlog, and the ZK simulator checker is not wired into `attack`. Outside the
corpus, `ProverInvHidesForgery` reported menu `HOLDS` at `fbf78a33` and reports
`UNKNOWN` as of #60 (`9c4c3405`) under the agreement hash-tag and inverse
coverage gate. The other three
original rows have left the false-`HOLDS` class without becoming `ATTACK`:
`blinding_inv.mb` agreement is `UNKNOWN` because the agreement coverage gate
names a reflection the delivery menu cannot move a captured value onto;
`or_proof.mb` soundness is `UNKNOWN` because the strict two-session check
requires a second accepting transcript that the current rewind model does not
produce, and its single-secret goal is false by hand (the known class (c)
soundness-gap case, not expressible in ProVerif's Dolev-Yao /
knowledge-extraction model). Rows 1-4 are kept below as the record of what the
cross-check found and what fixed them as well as their current verdicts.

The same strict check covers every gate-pass `soundness` row in the manifest:
`chaum_pedersen`, `okamoto`, `replay_fiat_shamir`, `schnorr_fiat_shamir`,
`schnorr_interactive`, `or_proof`, `examples/goals/schnorr` and
`examples/goals/schnorr_fiat_shamir` report `UNKNOWN` (ground truth and ProVerif
are unchanged, so those rows are mismatches against ground truth rather than
false `HOLDS`). The corpus rows `weak_fs_missing_message_binding` and
`replay_fs_verifier_nonce_ok` also report soundness `UNKNOWN`; they are outside
this 31-file manifest.

| # | Protocol | Goal | Milkybar | ProVerif | Ground truth | Diagnosis |
|---|---|---|---|---|---|---|
| 1 | `examples/corpus/weak_fiat_shamir.mb` | `soundness Verifier accepts => knows Prover.x` | ATTACK (**was** HOLDS) | ATTACK (proxy) | ATTACK | **Fixed by KOD-33 (#26).** Weak Fiat-Shamir omission `c=H(R)` lets an attacker pick arbitrary `(X',R',s')`; Verifier accepts with no matching Prover run. ProVerif's acceptance-authentication proxy found the forged transcript; the engine now reports `ATTACK` because the soundness gate rejects a challenge that does not bind the untrusted statement. |
| 2 | `examples/corpus/commit_reveal.mb` | `agreement Bob accepts with Alice on {commitment, choice, blind}` | UNKNOWN (**was** HOLDS) | ATTACK | ATTACK | **Was Milkybar wrong (P0); now a mismatch against ground truth.** Bob has no trusted copy of the commitment; the attacker replaces it with `H(u,v)` and opens with `(u,v)`. ProVerif's draw of arbitrary attacker-chosen scalars finds the hash-consistent forgery. The agreement coverage gate reports `UNKNOWN` because the commitment is a wire-delivered hash over values computable from the wire, which the delivery menu cannot synthesise. |
| 3 | `examples/corpus/blinding_inv.mb` | `agreement Alice accepts with Bob on {M, blinded, echoed}` | UNKNOWN (**was** HOLDS) | ATTACK | ATTACK | **Was Milkybar wrong (P0); now a mismatch against ground truth.** ProVerif finds the active reflection/echo attack: the attacker echoes Alice's own `blinded` value back to Alice (`U=inv(r)*(r*M)=M`) with no Bob session; the ground-truth `P+G` substitution to Bob with saved `P` returned to Alice also breaks the same agreement. The agreement coverage gate reports `UNKNOWN` because the tuple holds a plain copy of a received wire the delivery menu cannot move. |
| 4 | `examples/corpus/or_proof.mb` | `soundness Verifier accepts => knows Prover.x1` | UNKNOWN (**was** HOLDS) | N/A (gap) | ATTACK | **Was Milkybar wrong relative to ground truth (P0 vs GT); now a mismatch.** The single-secret goal is false (OR proof soundness is disjunctive); Milkybar's rewinding checker always uses the honest Prover role with `x1` and cannot quantify over a prover strategy knowing only `x0`. The strict two-session check now requires a second accepting transcript the rewind model does not produce, so the engine reports `UNKNOWN`. ProVerif cannot express knowledge extraction/rewinding or the disjunction; marked a modelling gap. |

No Milkybar false ATTACK was found. In this 31-file manifest 10 rows are
`Milkybar≠GT` in the table below: `commit_reveal` and `blinding_inv` agreement and
eight soundness rows (`chaum_pedersen`, `okamoto`, `or_proof`, `replay_fiat_shamir`,
`schnorr_fiat_shamir`, `schnorr_interactive` and the two goals protocols). They
are recorded engine `UNKNOWN` gaps against ground truth, not drift. The full
57-file corpus has 15 mismatches at `fbf78a33` (0 P0 false `HOLDS`, 0 false
`ATTACK`); every row and reason is in `examples/corpus/RESULTS.md`.

## Method and tools

- **ProVerif 2.05** (command-line binary) built from source in a temporary
  directory under `~/.capy/work/crosscheck` using Homebrew `ocaml` (OCaml
  5.5.2), `opam`, and `pkg-config`; no change was made to the repository or
  global git config. ProVerif was run on every translation in
  `examples/crosscheck/` and all queries returned true/false (no `UNKNOWN`).
- **Tamarin** was not installed: the device has no Docker, GHC, Cabal, Stack,
  or Maude, `brew` has no `tamarin-prover` or `maude` formula, and building the
  Haskell/Maude stack was not feasible in this device environment. ProVerif was
  the preferred tool and was used for all cross-check results.
- Translations live in `examples/crosscheck/corpus/` and
  `examples/crosscheck/goals/`; the machine-readable goal map is
  `examples/crosscheck/manifest.tsv`. The advisory script is
  `scripts/crosscheck.sh`:

  ```sh
  PROVERIF_BIN=/path/to/proverif MILKYBAR_BIN=target/release/milkybar \
    scripts/crosscheck.sh
  ```

  It runs `milkybar attack` live when the binary exists (otherwise uses the
  manifest snapshot in local mode), runs ProVerif on every `.pv`, prints the
  per-goal table and P0 list, and exits 1 if P0 or faithful/proxy disagreement
  is found. With `CROSSCHECK_CI=1` it is strict: a missing Milkybar binary or
  an unmatched live goal line is fatal (no manifest-snapshot fallback), the
  generated table is diffed against the committed table below, and any table
  change or new non-gap HOLDS-vs-ProVerif-ATTACK contradiction fails the job
  loudly. The known non-agreeing rows above are recorded in the committed table and
  are reported without failing.
- **CI wiring.** `.github/workflows/crosscheck.yml` is advisory (not a required
  check). It runs `scripts/crosscheck.sh` with `CROSSCHECK_CI=1` on pull
  requests touching `crates/**`, `examples/**` or `design/crosscheck*` (and on
  changes to the script/workflow), and nightly. ProVerif 2.05 is built from the
  official INRIA tarball with a pinned SHA-256 and cached; the workflow writes
  the full report to the step summary.
- **Milkybar** verdicts in the table below were re-run live at `fbf78a33` with
  the release build (`target/release/milkybar`). Ground truth comes from
  `examples/corpus/RESULTS.md` and `examples/goals/expected.txt`; the R0
  acceptance block and UNKNOWN rows are in `examples/corpus/RESULTS.md`.
- **Coverage:** 75 Milkybar goals across 31 protocol files; 69 rows have a
  faithful, faithful-destructor, or soundness-proxy ProVerif query and ProVerif
  agrees with ground truth on all 69; 6 rows are marked modelling gaps and are
  not counted as ProVerif verdicts. Ten Milkybar verdicts differ from ground
  truth (the recorded `Milkybar≠GT` rows).

## Full results table

Columns: `Milkybar` = live engine verdict; `ProVerif` = query verdict (or
`N/A (gap)`); `Ground truth` = hand-derived ground truth from
`examples/corpus/RESULTS.md` / `examples/goals/expected.txt`; `Model` =
`faithful` / `faithful-destructor` / `proxy` / `gap`; `Status` = comparison.
For `gap` rows the parenthetical weak-model result is shown only to document
what the incomplete equational model returns; it is **not** a ProVerif verdict.

| Source | Goal | Milkybar | ProVerif | Ground truth | Model | Status |
|---|---|---|---|---|---|---|
| `examples/corpus/blinding_inv.mb` | secrecy Alice.m | HOLDS | HOLDS | HOLDS | faithful | Milkybar=GT; ProVerif=GT |
| `examples/corpus/blinding_inv.mb` | secrecy Alice.r | HOLDS | HOLDS | HOLDS | faithful | Milkybar=GT; ProVerif=GT |
| `examples/corpus/blinding_inv.mb` | agreement Alice accepts with Bob on {M, blinded, echoed} | UNKNOWN | ATTACK | ATTACK | faithful | Milkybar≠GT (UNKNOWN vs ATTACK); ProVerif=GT |
| `examples/corpus/chaum_pedersen.mb` | secrecy Prover.x | HOLDS | HOLDS | HOLDS | faithful | Milkybar=GT; ProVerif=GT |
| `examples/corpus/chaum_pedersen.mb` | soundness Verifier accepts => knows Prover.x | UNKNOWN | HOLDS | HOLDS | proxy | Milkybar≠GT (UNKNOWN vs HOLDS); ProVerif=GT |
| `examples/corpus/chaum_pedersen.mb` | agreement Verifier accepts with Prover on {X, Y, R1, R2, c, s} | ATTACK | N/A (gap) (weak-model HOLDS only) | ATTACK | gap | Milkybar=GT; ProVerif N/A (gap) |
| `examples/corpus/commit_reveal.mb` | secrecy Alice.choice | ATTACK | ATTACK | ATTACK | faithful | Milkybar=GT; ProVerif=GT |
| `examples/corpus/commit_reveal.mb` | secrecy Alice.blind | ATTACK | ATTACK | ATTACK | faithful | Milkybar=GT; ProVerif=GT |
| `examples/corpus/commit_reveal.mb` | agreement Bob accepts with Alice on {commitment, choice, blind} | UNKNOWN | ATTACK | ATTACK | faithful | Milkybar≠GT (UNKNOWN vs ATTACK); ProVerif=GT |
| `examples/corpus/dh_mac_hash.mb` | secrecy Alice.a | HOLDS | HOLDS | HOLDS | faithful | Milkybar=GT; ProVerif=GT |
| `examples/corpus/dh_mac_hash.mb` | secrecy Bob.b | HOLDS | HOLDS | HOLDS | faithful | Milkybar=GT; ProVerif=GT |
| `examples/corpus/dh_mac_hash.mb` | secrecy Alice.K_a | HOLDS | HOLDS | HOLDS | faithful | Milkybar=GT; ProVerif=GT |
| `examples/corpus/dh_mac_hash.mb` | secrecy Bob.K_b | HOLDS | HOLDS | HOLDS | faithful | Milkybar=GT; ProVerif=GT |
| `examples/corpus/dh_mac_hash.mb` | secrecy Alice.S_a | HOLDS | HOLDS | HOLDS | faithful | Milkybar=GT; ProVerif=GT |
| `examples/corpus/dh_mac_hash.mb` | secrecy Bob.S_b | HOLDS | HOLDS | HOLDS | faithful | Milkybar=GT; ProVerif=GT |
| `examples/corpus/dh_mac_hash.mb` | agreement Alice accepts with Bob on {EA, EB, tag_a, tag_b} | HOLDS | HOLDS | HOLDS | faithful | Milkybar=GT; ProVerif=GT |
| `examples/corpus/dh_mac_hash.mb` | agreement Bob accepts with Alice on {EA, EB, tag_a} | HOLDS | HOLDS | HOLDS | faithful | Milkybar=GT; ProVerif=GT |
| `examples/corpus/dh_static_key.mb` | secrecy Alice.a | HOLDS | HOLDS | HOLDS | faithful | Milkybar=GT; ProVerif=GT |
| `examples/corpus/dh_static_key.mb` | secrecy Bob.b | HOLDS | HOLDS | HOLDS | faithful | Milkybar=GT; ProVerif=GT |
| `examples/corpus/dh_static_key.mb` | secrecy Alice.shared_a | HOLDS | HOLDS | HOLDS | faithful | Milkybar=GT; ProVerif=GT |
| `examples/corpus/dh_static_key.mb` | secrecy Alice.shared_a forward | ATTACK | ATTACK | ATTACK | faithful | Milkybar=GT; ProVerif=GT |
| `examples/corpus/dh_unauth.mb` | secrecy Alice.a | HOLDS | HOLDS | HOLDS | faithful | Milkybar=GT; ProVerif=GT |
| `examples/corpus/dh_unauth.mb` | secrecy Bob.b | HOLDS | HOLDS | HOLDS | faithful | Milkybar=GT; ProVerif=GT |
| `examples/corpus/dh_unauth.mb` | secrecy Alice.shared_a | ATTACK | ATTACK | ATTACK | faithful | Milkybar=GT; ProVerif=GT |
| `examples/corpus/elgamal_exchange.mb` | secrecy Alice.m | HOLDS | HOLDS | HOLDS | faithful | Milkybar=GT; ProVerif=GT |
| `examples/corpus/elgamal_exchange.mb` | secrecy Alice.r | HOLDS | HOLDS | HOLDS | faithful | Milkybar=GT; ProVerif=GT |
| `examples/corpus/elgamal_exchange.mb` | secrecy Bob.b | HOLDS | HOLDS | HOLDS | faithful | Milkybar=GT; ProVerif=GT |
| `examples/corpus/elgamal_exchange.mb` | agreement Bob accepts with Alice on {M, C1, C2} | ATTACK | ATTACK | ATTACK | faithful | Milkybar=GT; ProVerif=GT |
| `examples/corpus/nonce_bias_two_equations.mb` | secrecy Prover.x | ATTACK | N/A (gap) (weak-model HOLDS only) | ATTACK | gap | Milkybar=GT; ProVerif N/A (gap) |
| `examples/corpus/nonce_reuse.mb` | secrecy Prover.x | ATTACK | ATTACK | ATTACK | faithful-destructor | Milkybar=GT; ProVerif=GT |
| `examples/corpus/okamoto.mb` | secrecy Prover.x | HOLDS | HOLDS | HOLDS | faithful | Milkybar=GT; ProVerif=GT |
| `examples/corpus/okamoto.mb` | secrecy Prover.y | HOLDS | HOLDS | HOLDS | faithful | Milkybar=GT; ProVerif=GT |
| `examples/corpus/okamoto.mb` | soundness Verifier accepts => knows Prover.x | UNKNOWN | HOLDS | HOLDS | proxy | Milkybar≠GT (UNKNOWN vs HOLDS); ProVerif=GT |
| `examples/corpus/okamoto.mb` | agreement Verifier accepts with Prover on {X, R, c, s1, s2} | ATTACK | N/A (gap) (weak-model HOLDS only) | ATTACK | gap | Milkybar=GT; ProVerif N/A (gap) |
| `examples/corpus/or_proof.mb` | secrecy Prover.x1 | HOLDS | HOLDS | HOLDS | faithful | Milkybar=GT; ProVerif=GT |
| `examples/corpus/or_proof.mb` | secrecy Other.x0 | HOLDS | HOLDS | HOLDS | faithful | Milkybar=GT; ProVerif=GT |
| `examples/corpus/or_proof.mb` | soundness Verifier accepts => knows Prover.x1 | UNKNOWN | N/A (gap) | ATTACK | gap | Milkybar≠GT (UNKNOWN vs ATTACK); ProVerif N/A (gap) |
| `examples/corpus/pedersen_hiding.mb` | secrecy Alice.x | HOLDS | HOLDS | HOLDS | faithful | Milkybar=GT; ProVerif=GT |
| `examples/corpus/pedersen_hiding.mb` | secrecy Alice.r | HOLDS | HOLDS | HOLDS | faithful | Milkybar=GT; ProVerif=GT |
| `examples/corpus/pedersen_opening.mb` | secrecy Alice.x | ATTACK | ATTACK | ATTACK | faithful | Milkybar=GT; ProVerif=GT |
| `examples/corpus/pedersen_opening.mb` | secrecy Alice.r | ATTACK | ATTACK | ATTACK | faithful | Milkybar=GT; ProVerif=GT |
| `examples/corpus/pedersen_opening.mb` | agreement Bob accepts with Alice on {C, x, r} | HOLDS | HOLDS | HOLDS | faithful | Milkybar=GT; ProVerif=GT |
| `examples/corpus/reflection_symmetric.mb` | secrecy Alice.a | HOLDS | HOLDS | HOLDS | faithful | Milkybar=GT; ProVerif=GT |
| `examples/corpus/reflection_symmetric.mb` | secrecy Bob.b | HOLDS | HOLDS | HOLDS | faithful | Milkybar=GT; ProVerif=GT |
| `examples/corpus/reflection_symmetric.mb` | secrecy Alice.K_a | HOLDS | HOLDS | HOLDS | faithful | Milkybar=GT; ProVerif=GT |
| `examples/corpus/reflection_symmetric.mb` | agreement Bob accepts with Alice on {cA, rA} | ATTACK | ATTACK | ATTACK | faithful | Milkybar=GT; ProVerif=GT |
| `examples/corpus/replay_fiat_shamir.mb` | secrecy Prover.x | HOLDS | HOLDS | HOLDS | faithful | Milkybar=GT; ProVerif=GT |
| `examples/corpus/replay_fiat_shamir.mb` | soundness Verifier accepts => knows Prover.x | UNKNOWN | HOLDS | HOLDS | proxy | Milkybar≠GT (UNKNOWN vs HOLDS); ProVerif=GT |
| `examples/corpus/replay_fiat_shamir.mb` | agreement Verifier accepts with Prover on {X, R, s} | ATTACK | ATTACK | ATTACK | faithful | Milkybar=GT; ProVerif=GT |
| `examples/corpus/schnorr_fiat_shamir.mb` | secrecy Prover.x | HOLDS | HOLDS | HOLDS | faithful | Milkybar=GT; ProVerif=GT |
| `examples/corpus/schnorr_fiat_shamir.mb` | soundness Verifier accepts => knows Prover.x | UNKNOWN | HOLDS | HOLDS | proxy | Milkybar≠GT (UNKNOWN vs HOLDS); ProVerif=GT |
| `examples/corpus/schnorr_interactive.mb` | secrecy Prover.x | HOLDS | HOLDS | HOLDS | faithful | Milkybar=GT; ProVerif=GT |
| `examples/corpus/schnorr_interactive.mb` | soundness Verifier accepts => knows Prover.x | UNKNOWN | HOLDS | HOLDS | proxy | Milkybar≠GT (UNKNOWN vs HOLDS); ProVerif=GT |
| `examples/corpus/schnorr_interactive.mb` | agreement Verifier accepts with Prover on {X, R, c, s} | ATTACK | N/A (gap) (weak-model HOLDS only) | ATTACK | gap | Milkybar=GT; ProVerif N/A (gap) |
| `examples/corpus/trap_nonce_point_reuse.mb` | secrecy Alice.k | HOLDS | HOLDS | HOLDS | faithful | Milkybar=GT; ProVerif=GT |
| `examples/corpus/trap_point_dlog.mb` | secrecy Alice.x | HOLDS | HOLDS | HOLDS | faithful | Milkybar=GT; ProVerif=GT |
| `examples/corpus/trap_salted_commit.mb` | secrecy Alice.choice | HOLDS | HOLDS | HOLDS | faithful | Milkybar=GT; ProVerif=GT |
| `examples/corpus/trap_salted_commit.mb` | secrecy Alice.salt | HOLDS | HOLDS | HOLDS | faithful | Milkybar=GT; ProVerif=GT |
| `examples/corpus/trap_two_fresh_nonces.mb` | secrecy Prover.x | HOLDS | HOLDS | HOLDS | faithful | Milkybar=GT; ProVerif=GT |
| `examples/corpus/weak_fiat_shamir.mb` | secrecy Prover.x | HOLDS | HOLDS | HOLDS | faithful | Milkybar=GT; ProVerif=GT |
| `examples/corpus/weak_fiat_shamir.mb` | soundness Verifier accepts => knows Prover.x | ATTACK | ATTACK | ATTACK | proxy | Milkybar=GT; ProVerif=GT |
| `examples/goals/bad_ecdh_leak.mb` | secrecy Alice.a | HOLDS | HOLDS | HOLDS | faithful | Milkybar=GT; ProVerif=GT |
| `examples/goals/bad_ecdh_leak.mb` | secrecy Alice.shared | ATTACK | ATTACK | ATTACK | faithful | Milkybar=GT; ProVerif=GT |
| `examples/goals/bad_mask_cancel.mb` | secrecy Alice.x | ATTACK | ATTACK | ATTACK | faithful-destructor | Milkybar=GT; ProVerif=GT |
| `examples/goals/bad_nonce_reuse.mb` | secrecy Prover.x | ATTACK | ATTACK | ATTACK | faithful-destructor | Milkybar=GT; ProVerif=GT |
| `examples/goals/commit_reveal.mb` | secrecy Alice.choice | ATTACK | ATTACK | ATTACK | faithful | Milkybar=GT; ProVerif=GT |
| `examples/goals/diffie_hellman.mb` | secrecy Alice.shared_a | ATTACK | ATTACK | ATTACK | faithful | Milkybar=GT; ProVerif=GT |
| `examples/goals/diffie_hellman.mb` | secrecy Alice.shared_a forward | ATTACK | ATTACK | ATTACK | faithful | Milkybar=GT; ProVerif=GT |
| `examples/goals/schnorr.mb` | secrecy Prover.x | HOLDS | HOLDS | HOLDS | faithful | Milkybar=GT; ProVerif=GT |
| `examples/goals/schnorr.mb` | soundness Verifier accepts => knows Prover.x | UNKNOWN | HOLDS | HOLDS | proxy | Milkybar≠GT (UNKNOWN vs HOLDS); ProVerif=GT |
| `examples/goals/schnorr.mb` | agreement Verifier accepts with Prover on {X, R, c, s} | ATTACK | N/A (gap) (weak-model HOLDS only) | ATTACK | gap | Milkybar=GT; ProVerif N/A (gap) |
| `examples/goals/schnorr_fiat_shamir.mb` | secrecy Prover.x | HOLDS | HOLDS | HOLDS | faithful | Milkybar=GT; ProVerif=GT |
| `examples/goals/schnorr_fiat_shamir.mb` | soundness Verifier accepts => knows Prover.x | UNKNOWN | HOLDS | HOLDS | proxy | Milkybar≠GT (UNKNOWN vs HOLDS); ProVerif=GT |
| `examples/goals/unbound_echo.mb` | agreement Bob accepts with Alice on {m} | ATTACK | ATTACK | ATTACK | faithful | Milkybar=GT; ProVerif=GT |
| `examples/goals/unsound_no_challenge.mb` | soundness Verifier accepts => knows Prover.x | ATTACK | ATTACK | ATTACK | proxy | Milkybar=GT; ProVerif=GT |

## Disagreement and gap diagnoses

### P0 disagreements (MILK-17 findings; #2 and #5 fixed by PR #17)

Items 1, 2 and 5 were P0 false-HOLDS in MILK-17; PR #17 fixed 2 and 5 and the
KOD-33 soundness gate (#26) fixed 1. The live Milkybar engine now reports
`ATTACK` on all three, agreeing with ProVerif and ground truth. They are kept
here as the diagnosis record. Items 3, 4 and 6 remain mismatches against ground
truth as `UNKNOWN` engine gaps: 3 and 4 through the agreement coverage gate, and
6 through the strict two-session soundness check. At `3f9f2cb5`, item 3
(`commit_reveal`) was still a P0 false `HOLDS`; at `fbf78a33` the hash-tag
coverage gate reports it `UNKNOWN` against unchanged `ATTACK` ground truth.

1. **weak_fiat_shamir.mb — soundness (fixed by KOD-33, #26).** Milkybar's
   soundness procedure used to only rewind the given honest `Prover` role with
   the same nonce and a fresh challenge, so it always extracted `x` from
   `s1-s2=(c1-c2)x`; it never searched for a transcript forged by an attacker
   that chooses `X'` after hashing `R`. ProVerif's acceptance-authentication
   proxy found such a forged accepted transcript with no matching `ProverRun`,
   confirming the ground-truth attack. The soundness gate now rejects a
   challenge that does not bind the untrusted statement and forges the
   transcript itself, so the row reads `ATTACK | ATTACK | ATTACK`.
2. **elgamal_exchange.mb — agreement (fixed by PR #17).** Milkybar's agreement
   search used independent per-wire substitutions and missed coordinated
   ciphertext substitution/rerandomization. ProVerif allows the attacker to
   choose a scalar and build a fresh accepting ciphertext (e.g. `C1'=0,
   C2'=M`, or `C1'=aG, C2'=M+aB`), breaking injective agreement. The old
   Milkybar HOLDS was wrong; PR #17's derivation-based attacker now finds the
   attack.
3. **commit_reveal.mb — agreement.** Milkybar cannot synthesize a commitment
   hash `H(u,v)` for attacker-chosen `(u,v)` and then open it consistently.
   ProVerif does not need to invert the hash: it constructs `H(u,v)` directly
   and delivers `(H(u,v), u, v)` to Bob, so Bob accepts with no matching Alice
   session. The old Milkybar HOLDS was wrong; the agreement coverage gate now
   reports `UNKNOWN` because the commitment is a wire-delivered hash over
   wire-computable values, naming the missing hash synthesis.
4. **blinding_inv.mb — agreement.** ProVerif finds an accepting Alice with no
   matching Bob echo via an even simpler reflection than the corpus
   ground-truth witness: the attacker sends Alice's `blinded=P` back to Alice,
   and `inv(r)*P=M` makes Alice accept with `(M,P,P)` while no Bob session ran.
   The ground-truth composed attack (deliver `P+G` to Bob and saved `P` back to
   Alice) also violates the same injective agreement. Milkybar's per-wire span
   search and cross-slot gap miss this; the old HOLDS was wrong and the agreement
   coverage gate now reports `UNKNOWN` (a plain wire copy the delivery menu cannot
   move).
5. **reflection_symmetric.mb — agreement (fixed by PR #17).** ProVerif's
   replicated Bob process accepted after reflecting its own `rB` as `rA` for an
   attacker-chosen `cA`; no Alice run had those `(cA,rA)`. Milkybar reported
   HOLDS (in addition to the `attack.rs` abort-before-delivery bug documented
   in RESULTS.md); PR #17's derivation-based attacker now finds the attack and
   reports ATTACK.
6. **or_proof.mb — soundness (engine `UNKNOWN` gap vs ground truth).** The
   single-secret soundness statement is false because OR-proof soundness is
   disjunctive. Milkybar's checker rewinds the honest `Prover` with `x1`, and
   the goal language cannot express the disjunction; the strict two-session check
   now reports `UNKNOWN` instead of the old false `HOLDS`. ProVerif's Dolev-Yao
   model also cannot express rewinding/extractor knowledge soundness; this is
   marked `gap`, so it is a Milkybar-vs-ground-truth mismatch that this ProVerif
   cross-check cannot independently confirm (not a ProVerif disagreement).

### Modelling gaps where ProVerif/the model is the limitation

These rows are **not** Milkybar errors: Milkybar matches ground truth on all
of them, while the ProVerif translation cannot express the required algebraic
or knowledge notion and is reported as `N/A (gap)` (or a weak-model `HOLDS*` in
the file output, explicitly not used as a verdict).

- **Associativity/commutativity of scalar addition and multiplication**
  (`chaum_pedersen.mb` agreement, `okamoto.mb` agreement,
  `schnorr_interactive.mb` agreement, `examples/goals/schnorr.mb` agreement).
  The malleability attacks `(R -> R+G, s -> s+1)` / `(R1 -> R1+G, R2 -> R2+H, s
  -> s+1)` require rearranging nested scalar sums. ProVerif's equation
  completion cannot handle associativity (or assoc+comm combined) with its
  convergent/linear rewrite engine, and a destructive encoding would be
  non-confluent/unbounded. The weak AC-free model returns HOLDS for the
  agreement query; that is a known incompleteness of this translation, not a
  disagreement with Milkybar or ground truth.
- **Distributivity and full field cancellation for related-nonce recovery**
  (`nonce_bias_two_equations.mb` secrecy). Recovering `x` from
  `s1=k+c1x`, `s2=2k+1+c2x` requires distributing multiplication over addition,
  associativity, and cancellation; the weak ProVerif model returns HOLDS and is
  marked `gap`. The `nonce_reuse`/`bad_nonce_reuse`/`bad_mask_cancel` models
  use a restricted set of sound field identities as deterministic destructors
  (common-summand cancellation, common-factor factoring, division, `-0`) with
  a distinct-challenge guard for division; they are labelled
  `faithful-destructor` and do find the algebraic key-recovery attacks.
- **OR-proof single-secret soundness** (`or_proof.mb`). Knowledge soundness /
  rewinding and disjunction are outside ProVerif's reachability/correspondence
  language; no ProVerif soundness query is emitted.

### Soundness proxy caveat

Milkybar's `soundness Verifier accepts => knows Prover.x` is a
proof-of-knowledge/extractor property. ProVerif cannot express knowledge
extraction or rewinding; for soundness rows we use a **non-injective
acceptance-authentication proxy**:

```
event(VerifierAccept(transcript)) ==> event(ProverRun(transcript))
```

This only says every accepted transcript corresponds to some honest Prover
run. It catches the `weak_fiat_shamir` and `unsound_no_challenge` forgeries;
for `replay_fiat_shamir` it correctly accepts replay of an honest transcript;
it does **not** prove soundness for `schnorr_fiat_shamir`,
`schnorr_interactive`, `chaum_pedersen`, `okamoto`, or the `or_proof`
disjunctive case. All such rows are marked `proxy` in the manifest/table and
their ProVerif verdicts are supporting checks, not faithful verdicts for
knowledge soundness.

## Algebraic-group model and faithfulness notes

- **Points and operations.** ProVerif has no native generic elliptic-curve /
  scalar-arithmetic theory here. We encode a point in one generator as
  `pt(scalar)` with deterministic group-operation destructors:
  `p_scale(s, gen) = pt(s)`, `p_scale(c, pt(a)) = pt(s_mul(c,a))`, and
  `p_add(pt(a),pt(b)) = pt(s_add(a,b))`, plus zero-point identities and
  `p_add(p_sub(P,Q), Q) = P` (group subtraction) where used. The scalar
  multiplication associativity is built into `pt`/`s_mul`; scalar commutativity
  is added as a ProVerif permutative equation only in protocols that need it
  (`dh_mac_hash`, `dh_static_key`, `dh_unauth`, `diffie_hellman`, `elgamal`,
  `reflection_symmetric`). Two-generator protocols (`chaum_pedersen`, `okamoto`,
  `pedersen_hiding`, `pedersen_opening`) use independent coordinate
  constructors `ptG`/`ptH`, matching the intended independent-generator model
  and ground truth. Milkybar used to alias declared generators to one
  Ristretto255 basepoint (the engine bug recorded in RESULTS.md); KOD-36 made
  each further generator an independent derived point, so both sides now model
  the same two-generator protocol.
- **Hashes.** `hash`/`hash_scalar` are opaque constructors with no inverse,
  modelling a random oracle / Dolev-Yao hash. This is faithful for the dominant
  symbolic-history/collision-free properties here; it does not model
  length-extension/domain-separation failures beyond what the protocol code
  exposes. Distinct domain tags are distinct function symbols in the models.
- **Secrecy.** Modelled with ProVerif `query secret v` on the protocol-local
  variable `v` (or on derived local variables), which instruments every
  binding of `v` and checks that the attacker never obtains a term equal to it.
  For `secrecy ... forward`, a separate ProVerif file leaks the role secrets to
  the attacker first (`out(ch,a); out(ch,b)`), matching the forward threat
  variant in the corpus headers.
- **Agreement.** Modelled as ProVerif injective correspondence between the
  acceptor's `Accept` event and a peer run event carrying the listed tuple
  values, with `inj-event`; this matches the corpus' injective agreement
  semantics (e.g. replay of one transcript into two sessions fails injectivity).
  `blinding_inv` peer leave event is `BobEcho(blinded,echoed)`; tuples that the
  peer role does not observe in the Milkybar text (e.g. `M` in `blinding_inv`)
  are omitted from the peer event but fixed globally, while all the values that
  can differ in the attacks are compared.
- **ElGamal subtraction.** Bob's original `M_dec = C2 - b*C1; assert M_dec==M`
  is translated to the equivalent positive form
  `C2 == M + b*C1`, avoiding scalar negation cancellation; equivalent over the
  abelian group and faithful.
- **Public values and `knows`.** Public role variables are exposed on the
  public channel (or as shared global terms) where the Milkybar semantics makes
  them attacker-known or pre-distributed; `reveal` sends are plain `out`.
- **Sessions.** Session replication is documented per file: single Alice/Verifier
  or Prover/Verifier sessions where the `.mb` declares `sessions ... = 1`,
  and ProVerif replication `!` (unbounded, at least as strong as the declared 2)
  for `replay_fiat_shamir`, `reflection_symmetric`, `schnorr` goals, and
  `schnorr_interactive`/`okamoto`/etc. where sessions are not limiting. In
  `blinding_inv`, `reflection_symmetric`, and `replay_fiat_shamir` the found
  attacks already need only a small number of sessions.
- **Variable naming.** `choice` is a ProVerif keyword, so the scalar variable
  `choice` is named `chval` in `commit_reveal.pv` (corpus and goals) and
  `trap_salted_commit.pv`; the manifest maps the Milkybar goal
  `secrecy ...choice` to the `secret chval` query.
- **Engine bugs reported, not fixed by the cross-check.** This cross-check did
  not edit `crates/milkybar-core/src/{attack.rs,analyzer.rs,zk.rs}`. PR #17
  addressed the coordinated-substitution/replay misses behind the former
  `elgamal_exchange` and `reflection_symmetric` P0s, and #30/#42/#46/#48/#55
  addressed generator identity, closure fail-closed, agreement coverage, the
  strict soundness facts and the agreement hash-tag gaps. At `3f9f2cb5` the
  remaining P0 false `HOLDS` in the full corpus were `commit_reveal` (manifest)
  plus `reflection_tag_confirmation` and `key_confusion_unknown_key_share`
  (outside the manifest); `blinding_inv` and `or_proof` soundness were `UNKNOWN`
  mismatches, not false `HOLDS`. At `fbf78a33` the agreement coverage gate also
  covers the hash-tag gaps, so `commit_reveal`, `reflection_tag_confirmation`
  and `key_confusion_unknown_key_share` report `UNKNOWN`; the recorded 57-file
  corpus has 0 P0 false `HOLDS` and 15 conservative `UNKNOWN`/mismatch rows,
  and R0 is accepted on the bounded corpus, with advisories (#36 held;
  KOD-39/40/41 backlog; ZK not wired into `attack`). Outside the corpus,
  `ProverInvHidesForgery` reported menu `HOLDS` at `fbf78a33` and reports
  `UNKNOWN` as of #60 (`9c4c3405`). That is
  a bounded corpus result, not absence of false `HOLDS` elsewhere. Existing
  RESULTS.md/ADJUDICATION_LOG.md also record generator aliasing and the
  abort-before-delivery defect in `attack.rs`. The ProVerif models deliberately
  test the intended independent-generator and algebraic-group semantics.

## Reproduction artifacts

- Translations: `examples/crosscheck/corpus/*.pv`,
  `examples/crosscheck/goals/*.pv` (33 `.pv` files including two forward-threat
  variants).
- Manifest: `examples/crosscheck/manifest.tsv`.
- Advisory script: `scripts/crosscheck.sh`.
- ProVerif 2.05 binary used for the run:
  `~/.capy/work/crosscheck/proverif2.05/proverif` (temporary build directory;
  not committed).

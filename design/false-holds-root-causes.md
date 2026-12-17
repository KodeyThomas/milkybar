# False HOLDS: root causes and a completeness-based verdict discipline

Status: **design proposal** (no engine change). Owner decision recorded at the
bottom: `HOLDS` is default-deny — it may only be printed for a goal whose search
is provably complete for a *stated* fragment.

## 1. Current inventory (main `7cadc15f2`, `scripts/check-corpus.sh`)

14 mismatches against `examples/corpus/expected-ground-truth.txt` on `main`
(`7cadc15f2`): **9 P0 false HOLDS** (rows 1-8 plus row 14), 1 false ATTACK (row 9), 4
other (rows 10-13). Row 14, `prod3_leak.mb`, is the P0 this review found and is now a
corpus fixture:

| # | Protocol | Goal | Engine | Ground truth | Class |
|---|---|---|---|---|---|
| 1 | `weak_fiat_shamir.mb` | soundness x | HOLDS | ATTACK | B |
| 2 | `weak_fs_constant_challenge.mb` | soundness x | HOLDS | ATTACK | B |
| 3 | `weak_fs_challenge_before_commit.mb` | soundness x | HOLDS | ATTACK | B |
| 4 | `or_proof.mb` | soundness x1 | HOLDS | ATTACK | B (expressiveness) |
| 5 | `blinding_inv.mb` | agreement {M, blinded, echoed} | HOLDS | ATTACK | A |
| 6 | `commit_reveal.mb` | agreement {commitment, choice, blind} | HOLDS | ATTACK | A |
| 7 | `reflection_tag_confirmation.mb` | agreement {cB, tA} | HOLDS | ATTACK | A |
| 8 | `key_confusion_unknown_key_share.mb` | agreement {A, B, tA} | HOLDS | ATTACK | A |
| 9 | `multiple_generators_mask_trap.mb` | secrecy Alice.x | ATTACK | HOLDS | C (false ATTACK) |
| 10 | `multiple_generators_distinct.mb` | run | fail | pass | C |
| 11 | `interleaving_dual_confirmation.mb` | agreement | UNKNOWN | ATTACK | A (expressiveness) |
| 12 | `replay_fs_verifier_nonce_ok.mb` | secrecy Prover.x | UNKNOWN | HOLDS | A (false UNKNOWN) |
| 13 | `nonce_reuse_cross_session_role.mb` | check | accept | reject | D |
| 14 | `prod3_leak.mb` | secrecy Alice.s | HOLDS | ATTACK | A (closure depth) |

Two round-1 agreement false HOLDS recorded in `RESULTS.md` —
`elgamal_exchange.mb` and `reflection_symmetric.mb` — are already fixed by A1
(`#17`) and are kept here only for the classification history.

## 2. Root-cause classes

The owner's four hypotheses are all **confirmed**. Each class below names the
exact code path, the protocols it breaks, and the structural fix.

### Class A — "HOLDS from an incomplete menu search" (hypothesis 1, confirmed)

The per-slot menu (`Honest`, `Replay(j)`, `Chosen`, `Offset`, `Identity`,
`attack.rs::options_for` at ~1093) is enumerated exhaustively over its own option
space, but the option set is **not** a complete Dolev-Yao attacker:

- `Opt::Replay(j)` copies only the **same slot** from an earlier session
  (`apply_opt`, `attack.rs` ~1683-1687, and the aborted-sender replay path at
  ~1516-1527). There is no way to deliver a value observed on one wire into a
  *different* wire slot (the cross-slot reflection gap).
- No option synthesises an **attacker-computed hash tag** (`hash`/`hash_scalar`
  of attacker-known values); the derivation search deliberately refuses any
  protocol containing a hash (`in_fragment`, `attack.rs` ~2706).
- The aborted-sender path (A1) now delivers a type-only placeholder
  (`aborted_sender_template`, ~1232), so `Chosen`/`Offset`/`Identity` work on an
  aborted sender's slot, but a value computed from an earlier wire still cannot
  be placed there.

When the exhaustive menu finds nothing, `attack()` falls through to
`Verdict::Holds("no attack found within bounds: ...")` (`attack.rs` ~4528) with
**no completeness argument**. That is the false HOLDS.

The same absence-of-argument defect has a second form inside the secrecy closure:
`push_products` (`attack.rs` ~687-711) forms **one round** of pairwise products over
the base observed rows, so a product of three rows is never formed. `prod3_leak.mb`
(row 14) sends `r1 = u1*u2`, `r2 = u3*u4`, `r3 = u5*u6` and asks whether
`s = u1*u2*u3*u4*u5*u6` is secret: the attacker multiplies the three observed rows,
but the closure only ever holds `r1*r2` (degree 4), so a degree-6 target is reported
underivable and the goal `HOLDS`. Nothing is truncated, so no cut note fires.

**Affected:** agreement — `commit_reveal` (attacker-computed `H(u,v)`),
`blinding_inv` (cross-wire saved-value reflection), `reflection_tag_confirmation`
(cross-slot reflection + aborted sender), `key_confusion_unknown_key_share`
(attacker-computed keyed tag); secrecy — `prod3_leak` (closure stops at pairwise
products). Also the false **UNKNOWN** `replay_fs_verifier_nonce_ok` secrecy (the
14-observed-scalar-row cap cuts the closure; `attack.rs` ~4430).

**Structural fix:** a per-goal `search_complete(proto, goal)` predicate (a
generalised `in_fragment`). `HOLDS` only inside it; everything else `UNKNOWN`.
The predicate is defined in §4 with a written completeness argument.

### Class B — "the check is not the property" (hypothesis 2, confirmed)

Soundness is checked by rewinding the **honest** prover role, not by modelling a
cheating prover. `attack()`'s soundness loop (`attack.rs` ~4376-4443):

- builds a two-session run with `rewind = owner` (~4382-4392);
- **unconditionally** reprograms every `hash_scalar` call in the owner's session-1
  bindings to a fresh attacker scalar (`program_oracle`, `attack.rs` ~329-331);
- requires only that **honest session 0** is accepted (`run.accepted[0]`, ~4394);
- then reports `HOLDS` when the witness is derivable from the two transcripts
  (~4412-4417) — which is true of any honest prover that uses the witness, and
  therefore proves nothing about a forger.

**Affected (soundness):** `weak_fiat_shamir` (challenge omits the untrusted
statement), `weak_fs_constant_challenge` (constant challenge),
`weak_fs_challenge_before_commit` (challenge before commitment), the vacuous
`verify { assert true; }` reproducer (`examples/docs/vacuous_verify.mb`), and
`or_proof` (disjunctive soundness the single-owner grammar cannot state).

**Structural fix:** a structural soundness gate before the rewind extractor:
`HOLDS` requires (i) the verifier's `verify` block constrains the proof and
(ii) the challenge binds commitment and statement (interactive verifier random,
or an FS hash over the commitment and, when the statement is untrusted, the
statement). Otherwise run a **forger search** that constructs a transcript the
verifier accepts without the witness: confirmed forgery → `ATTACK`; unconstructible
→ `UNKNOWN`. `or_proof` stays `UNKNOWN` (expressiveness), never `HOLDS`.

### Class C — "symbolic abstraction collapses distinct terms" (hypothesis 3, confirmed)

Every declared generator aliases the single Ristretto255 basepoint:

- concretely: `runtime.rs` ~151 inserts `RISTRETTO_BASEPOINT_POINT` for every
  `group` declaration;
- symbolically: `attack.rs` ~208-209 maps every generator to the constant
  polynomial `1`.

**Affected:** `multiple_generators_distinct.mb` (honest `run` fails `assert G != H`,
so its agreement `HOLDS` is only vacuous) and `multiple_generators_mask_trap.mb`
(false `ATTACK`: `x*(G-H)` collapses to the identity, exposing the mask).

**Structural fix:** per-generator term identity — each generator becomes a
distinct symbolic atom (not constant `1`), and the runtime maps distinct
generators to distinct points (or refuses to `run` multi-generator protocols
rather than aliasing them). The derivation search and secrecy closure must treat
generators distinctly or decline the protocol.

### Class D — "analyzer/attack disagreement" (hypothesis 4, confirmed, partial)

`check` accepts programs the runtime/attack model cannot represent faithfully.

**Affected:** `nonce_reuse_cross_session_role.mb` (check accepts role-level nonce
reuse across two declared sessions; attack correctly reports `ATTACK`) and
`multiple_generators_distinct.mb` (check accepts, `run` fails on aliasing).

**Structural fix:** the analyzer must reject (or `run`/`attack` must refuse with
`UNKNOWN`, never a verdict) anything the model cannot represent. `analyzer.rs` is
security-critical and owned by a sibling thread — any analyzer change is a
separate, flagged PR; `attack`/`run` can guard independently.

## 3. Completeness discipline (owner-approved)

`HOLDS` may be printed only for a goal whose search is **provably complete for a
stated fragment**. Everywhere else the verdict is `UNKNOWN` with exact bounds.

### 3.1 The per-goal predicate

Replace the ad-hoc fallbacks with one entry point:

```
search_complete(proto, goal) -> Result<Fragment, String>
```

returning the named fragment when the search for that goal is provably complete,
or the reason it is not. The three fragments and their completeness arguments:

- **`secrecy: single-generator degree-2 closure`.** In the generic-group +
  random-oracle model the only ways to derive a secret scalar are group-linear
  combinations and products of observed scalars, plus recomputation of a
  hash/inverse whose inputs are all observed.

  The `Know` closure (`rebuild` → `push_products`, `attack.rs` ~787-825) does
  **one round** of pairwise products over the base observed rows and never
  composes a product of three or more rows. So the closure is the complete
  attacker only for **degree ≤ 2**: every monomial of the target, reduced by the
  attacker's known atoms, must have total degree ≤ 2 in the remaining unknown
  atoms, and so must every observed scalar row. Then pairwise products already
  cover every product a real attacker can form, and no iterated product can
  exist.

  Two further preconditions: `know.is_truncated()` is false (no product-row,
  term, cell or work-budget cap cut the closure), and every `hash`/`hash_scalar`/
  `inv` atom the target depends on is either fully recomputable (all of its
  inputs attacker-derivable — `Know::reduce` then substitutes its concrete value
  exactly) or opaque and independent of the target. That is a per-atom check on
  the target's dependency closure, not a protocol-level "no hashes anywhere"
  rule.

  Completeness argument: with degree ≤ 2 and each reachable hash/inverse atom
  either exactly recomputable or unusable, the closure enumerates the whole
  generic-group attacker, so a failed derivation is a real absence of attack.

  **`Prod3Leak` (KOD-52) is the counterexample that forced the degree bound.**
  Six secret scalars, three sent rows `r1 = u1*u2`, `r2 = u3*u4`, `r3 = u5*u6`,
  target `s = u1*u2*u3*u4*u5*u6`: single generator, no hash, no cap cut, yet the
  attacker computes `s = r1*r2*r3`. Degree 6, outside the fragment — so it must
  be `UNKNOWN`, never a false `HOLDS`.

  The alternative, and the recommended follow-up as its own PR, is to iterate
  `push_products` to a fixed point: over ≤ 14 base rows the full squarefree
  product closure is ≤ 2^14 monomials per row, inside the 400,000-term cap. That
  would widen the fragment to "products of any degree within the caps" and turn
  `Prod3Leak` into a true `ATTACK`.

- **`agreement: single-generator linear acceptance`.** For a single verifier role,
  no global `verify`, every `verify` assert an equality, every expression built
  from `+ - *`, constants, variables, `G` and `random(Scalar)` with degree ≤ 2,
  no `hash`/`hash_scalar`/`inv`/`Str`/`Bool`/`Bytes`/comparison, no step assert,
  no step `public`, no `passive`/`corrupt`/`leak` (the existing `in_fragment`
  whitelist, `attack.rs` ~2706), the derivation search enumerates the **full**
  span of attacker choices (linear algebra over the generic group). Completeness
  argument = in this fragment a delivery is exactly "honest value plus a member of
  the attacker's span", and solving the linear acceptance condition over that
  span is complete. This requires promoting `derive_for_session` from
  "best-effort" to "exhaustive within the fragment" and testing that claim — and
  it is **not** exhaustive today: the span enumeration is bounded by
  `MAX_DERIV_BASIS = 128`, `MAX_DERIV_VARS = 512`, `MAX_DERIV_ROWS = 4096`, the
  elimination caps, and `MAX_DERIV_REPLAYS = 8` replays of confirmed candidates
  (`attack.rs` ~2070-2075). A protocol with more than 8 viable candidates could
  miss a forgery and false-`HOLDS`. KOD-37 must lift these caps (or report the
  cut) before the agreement fragment can justify `HOLDS`.

- **`soundness: challenge-bound Schnorr`.** The structural gate (§2-B) plus the
  rewind extractor. The gate is now implemented (KOD-33, `analyze_soundness` and
  `classify_challenge` in `attack.rs`), so "the verifier's `verify` block
  constrains the proof" has an operational definition: **the block is non-empty
  and does not consist solely of `assert true`**, and a shipped `hash_scalar`
  challenge must reference the commitment and, unless the verifier holds it via
  `knows Owner.X`, the statement. Those are exactly the conditions whose failure
  produced the corpus false HOLDS.

  Completeness argument = standard special soundness: if `verify` ties
  `s, R, c, X` linearly, `c` is bound, and the statement is trusted or bound,
  then two accepting transcripts sharing `R` with distinct `c` force
  `x = (s - s')/(c - c')`. The gate is necessary but not sufficient: an
  assertion shape the classifier cannot read leaves a gap, which is why the gate
  passes only shapes it recognises and the extractor's `HOLDS` stays
  bounded-search evidence.

### 3.2 Verdict wording (proposal; applied in implementation PRs)

- `HOLDS` (complete fragment only):
  `no attack found within the complete fragment: <fragment> (<bounds>)`
- `UNKNOWN` (no attack found, incomplete search):
  `no attack found within bounds (incomplete search): <bounds> — <reason>`
- `UNKNOWN` (a cap cut the search) keeps its current wording, which already says
  the search was cut.
- `ATTACK`, `VACUOUS`, `UNSUPPORTED` are unchanged.

Exit codes are unchanged: `ATTACK` → 1; `HOLDS`/`UNKNOWN`/`UNSUPPORTED`/`VACUOUS`
→ 0 unless another goal is `ATTACK`.

### 3.3 Which current `HOLDS` survive (to be applied incrementally)

| Fragment | Survives as `HOLDS` | Becomes `UNKNOWN` (or `ATTACK`) |
|---|---|---|
| soundness | `schnorr` (goals+corpus), `schnorr_fiat_shamir` (goals+corpus), `schnorr_interactive`, `replay_fiat_shamir`, `replay_fs_verifier_nonce_ok`, `weak_fs_missing_message_binding`, `chaum_pedersen`, `okamoto` — **all already achieved by KOD-33 (#26)** | `weak_fiat_shamir`/`weak_fs_constant_challenge`/`weak_fs_challenge_before_commit` → `ATTACK` (forger, **done in #26**); `or_proof` → `UNKNOWN`; `vacuous_verify` → `ATTACK` (**done in #26**) |
| agreement | single-generator linear acceptance cases whose span enumeration stayed inside every cap (no current corpus `HOLDS` is in this class; a plain Schnorr agreement is already `ATTACK`) | every hash-tagged and multi-generator agreement `HOLDS`: `dh_mac_hash`, `kex_static_auth_fix_ok`, `commit_reveal_trusted_ok`, `reflection_role_bound_fix_ok`, `replay_fs_verifier_nonce_ok`, `pedersen_opening` |
| secrecy | single-generator, non-truncated, degree ≤ 2 target-and-rows, with every reachable hash/inverse atom exactly recomputable or opaque: `schnorr`, `trap_two_fresh_nonces`, `trap_nonce_point_reuse`, `trap_point_dlog`, `trap_salted_commit`, `blind_otp_secure`, `pedersen_hiding`, `weak_fs_missing_message_binding`, `schnorr_interactive` | (a) protocols whose **secrecy slice contains a hash atom the target depends on** — `schnorr_fiat_shamir`, `replay_fiat_shamir`, `weak_fiat_shamir`, `weak_fs_constant_challenge`, `weak_fs_challenge_before_commit`, `replay_fs_verifier_nonce_ok` — are in-fragment *only* if the per-atom recomputable check proves the atom opaque; otherwise `UNKNOWN`; (b) multi-generator secrecy `HOLDS` (`dh_mac_hash`, `dh_static_key`, `dh_unauth`, `reflection_*`, `kex_*`, `elgamal`, `blinding_inv`, `chaum_pedersen`, `okamoto`); (c) `replay_fs_verifier_nonce_ok`'s secrecy is already a cap-cut `UNKNOWN` today |

Two caveats that keep this table honest:

- Row (a) is a **per-atom** test, not a protocol-level "no hashes" rule, because
  `Know::reduce` substitutes a fully recomputable hash atom by its concrete value
  exactly. Whether `schnorr_fiat_shamir`'s secrecy survives therefore depends on
  whether the challenge atom is ever copied to the wire in full — implementing the
  check and running it is what decides the list, not this document.
- `replay_fs_verifier_nonce_ok` secrecy is already `UNKNOWN` on `main` (the
  14-observed-row closure cap), so it is a **false UNKNOWN** to fix, not a
  surviving `HOLDS`.

This is the honest consequence of default-deny: the engine becomes more useful at
*finding* attacks (unchanged) and much more conservative at *claiming* absence.

## 4. Prioritised implementation plan (smallest risk first)

Each step is its own PR, independently reviewed, with failing-first tests and
corpus/README/docs/`SPEC.md` updates for the verdicts it changes.

1. **Flaky-test hygiene** — `#19`, merged: wall-clock asserts removed from the
   r7/r8/r9 budget regressions and replaced by deterministic verdict/note checks.
2. **KOD-33 weak Fiat-Shamir soundness** — the structural gate + forger. Smallest
   surface, fixes three P0 false HOLDS and the vacuous-verify reproducer. **Done:
   #26**, which also gave the soundness gate its operational definition (§3.1). The
   `search_complete` predicate and wording still land in step 6.
3. **KOD-36 generator aliasing** — per-generator term identity in `runtime.rs`
   and `attack.rs`; fixes the run failure and the false `ATTACK`, then lifts A1's
   multi-generator refusal only where sound.
4. **KOD-37 agreement false HOLDS** — cross-slot delivery option and
   attacker-computed-value synthesis for the four agreement P0s, gated behind the
   `agreement` fragment predicate.
5. **KOD-52 product-closure depth (Prod3Leak)** — either iterate
   `push_products` to a fixed point within the term cap (turning `prod3_leak` into a
   true `ATTACK`), or gate secrecy `HOLDS` on the degree ≤ 2 condition in §3.1 and
   report the deeper target `UNKNOWN`. Either way the fix is small and isolated to the
   secrecy closure, so it can land ahead of the wording sweep.
6. **The default-deny wording sweep** — after the fragments exist, relabel every
   remaining out-of-fragment `HOLDS` as the bounded `UNKNOWN` wording, and update
   the corpus ground-truth snapshots, `README`, `docs/`, and `SPEC.md` in one
   coordinated pass so `check-docs.sh` / `check-examples.sh` / `check-corpus.sh`
   stay green.

`or_proof` soundness and `interleaving_dual_confirmation` are expressiveness
limits (class A/B), documented as `UNKNOWN` and not claimed as `HOLDS`;
`nonce_reuse_cross_session_role` is an analyzer change flagged to the analyzer
owner.

## 5. Owner decisions recorded

- **Default-deny `UNKNOWN`** (approved): `HOLDS` only in a proven-complete
  fragment, elsewhere `UNKNOWN` or an explicitly bounded wording.
- Exact printed wording is proposed in §3.2 and applied in the implementation
  PRs, not in this design-only PR.

Open questions for the owner (non-blocking for the first implementation PRs):
- Whether the agreement/secrecy fragments should be split further before the
  wording sweep (e.g. keep a separate `BOUNDED` verdict vs folding into
  `UNKNOWN`).
- Whether `or_proof` and `interleaving_dual_confirmation` should print `UNKNOWN`
  with an "expressiveness limit" reason, or a new `UNSUPPORTED`-style note.

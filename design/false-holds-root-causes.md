# False HOLDS: root causes and a completeness-based verdict discipline

Status: **design proposal** (no engine change). Owner decision recorded at the
bottom: `HOLDS` is default-deny — it may only be printed for a goal whose search
is provably complete for a *stated* fragment.

## 1. Current inventory (main `7cadc15f2`, `scripts/check-corpus.sh`)

15 mismatches against `examples/corpus/expected-ground-truth.txt` on `main`
(`7cadc15f2`): **10 P0 false HOLDS** (rows 1-8, 14 and 15), 1 false ATTACK (row 9), 4
other (rows 10-13). Rows 14 and 15 are the P0s the two review rounds found; both are
now corpus fixtures:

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
| 15 | `ratio_composite_divisor.mb` | secrecy Alice.a | HOLDS | ATTACK | A (closure has no division) |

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

The third form is division. `ratio_composite_divisor.mb` (row 15) reveals
`r1 = b + c` and `r2 = a*(b + c)`; the attacker divides, `a = r2 * inv(r1)`, but the
closure holds only linear combinations, scaled copies and one round of products, so
`a` is "underivable" and secrecy reports `HOLDS`. A degree bound alone does not catch
this one: the target `a` is degree 1. The fragment therefore also has to exclude
quotients, which §3.1 does by making the rows affine.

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
stated fragment**, *within one session with fresh per-session randomness*.
Everywhere else the verdict is `UNKNOWN` with exact bounds.

The session qualifier is not decoration. A role-level `nonce` or `secret` that is
reused across sessions is outside the fragment: `StaticNonceSchnorr` (role-level
`secret k = random(Scalar)` used as the nonce, two sessions) prints `HOLDS` for
`secrecy Prover.x` because one session's menu cannot subtract two equations, while
two runs of the protocol leak `x` from `s1 - s2 = (c1 - c2)*x`. Until the search
models cross-session row subtraction, a single-session `HOLDS` says only that no
attack exists inside one session, so the fragment must be read that way or the
goal is `UNKNOWN`.

### 3.1 The per-goal predicate

Replace the ad-hoc fallbacks with one entry point:

```
search_complete(proto, goal) -> Result<Fragment, String>
```

returning the named fragment when the search for that goal is provably complete,
or the reason it is not. The three fragments and their completeness arguments:

- **`secrecy: single-generator affine closure`.** In the generic-group +
  random-oracle model the attacker's scalar arithmetic is `+`, `-`, `*` and
  `inv` over observed values. The `Know` closure has only linear combinations,
  scaled copies and **one round of pairwise products** (`rebuild` →
  `push_products`, `attack.rs` ~700), and no division at all.

  Two counterexamples fix the fragment. `Prod3Leak` (KOD-52) forms
  `s = r1*r2*r3` from three observed rows, which one round of products cannot
  reach. `RatioCompositeDivisor` (row 15) reveals `r1 = b + c` and
  `r2 = a*(b + c)` and derives `a = r2 * inv(r1)` — a quotient of two observed
  rows, which the closure never forms even though the target `a` is degree 1.

  The smallest condition that excludes both is to make every row **affine**:

  1. one declared generator;
  2. every observed scalar row and the target reduce to total degree **≤ 1** in
     attacker-unknown atoms;
  3. every `hash`/`hash_scalar`/`inv`/`Bytes` atom in the target's dependency
     closure is either exactly recomputable (all inputs attacker-derivable, so
     `Know::reduce` substitutes its concrete value) or opaque and independent of
     the target;
  4. `know.is_truncated()` is false (no product-row, term, cell or work-budget
     cap cut the closure).

  Completeness argument. Products: with every row affine, a product of two rows
  is degree ≤ 2, so it can only contribute to a degree-≤ 1 target when a factor
  is a constant — and the scalar basis already carries `1` and every scaled row,
  so the product adds nothing the span lacks. Quotients: `r_i * inv(r_j)` is
  affine only when `r_i` is a scalar multiple of `r_j`, in which case the
  quotient is a constant the span already contains; otherwise it is a ratio of
  non-proportional affine functions and is not affine, so it cannot equal an
  affine target. Hence within the fragment the linear span of the observed rows
  *is* the whole attacker, and a failed derivation is a real absence of attack.

  The price is breadth: a protocol whose rows include a product (a masked
  Diffie-Hellman value `a*B`, say) falls outside the fragment and is reported
  `UNKNOWN`. Two follow-ups would widen it without losing soundness — iterate
  `push_products` to a fixed point (≤ 2^14 monomials over 14 rows, inside the
  400,000-term cap) and model exact quotients where one row divides another.
  Neither is in this design's scope; both are cheaper than a false `HOLDS`.

  **`Prod3Leak` (KOD-52) and `RatioCompositeDivisor` (row 15) are the two
  counterexamples that forced this shape**, and both are corpus fixtures with
  ground truth `ATTACK`.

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
| secrecy | single-generator, non-truncated, **affine rows and target**, with every reachable hash/inverse atom exactly recomputable or opaque — the list must be produced by running the implemented predicate, not asserted here; `trap_point_dlog`, `trap_salted_commit`, `blind_otp_secure` and `pedersen_hiding` are the plausible members because their rows are linear | (a) protocols whose **secrecy slice contains a hash atom the target depends on** — `schnorr_fiat_shamir`, `replay_fiat_shamir`, `weak_fiat_shamir`, `weak_fs_constant_challenge`, `weak_fs_challenge_before_commit`, `replay_fs_verifier_nonce_ok` — are in-fragment *only* if the per-atom recomputable check proves the atom opaque; otherwise `UNKNOWN`; (b) multi-generator secrecy `HOLDS` (`dh_mac_hash`, `dh_static_key`, `dh_unauth`, `reflection_*`, `kex_*`, `elgamal`, `blinding_inv`, `chaum_pedersen`, `okamoto`); (c) `replay_fs_verifier_nonce_ok`'s secrecy is already a cap-cut `UNKNOWN` today |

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
5. **KOD-52 product-closure depth (Prod3Leak) and the quotient gap
   (RatioCompositeDivisor)** — either iterate `push_products` to a fixed point and
   model exact quotients (turning both fixtures into true `ATTACK`s), or gate secrecy
   `HOLDS` on the affine-row condition in §3.1 and report both `UNKNOWN`. The gate is
   the smaller change and is the one that cannot be wrong; either way the work is
   isolated to the secrecy closure, so it can land ahead of the wording sweep.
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

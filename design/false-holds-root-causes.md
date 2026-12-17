# False HOLDS: root causes and a completeness-based verdict discipline

Status: **design proposal** (no engine change). Owner decision recorded at the
bottom: `HOLDS` is default-deny — it may only be printed for a goal whose search
is provably complete for a *stated* fragment.

## 1. Current inventory (main `7cadc15f2`, `scripts/check-corpus.sh`)

13 mismatches against `examples/corpus/expected-ground-truth.txt`:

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

**Affected:** agreement — `commit_reveal` (attacker-computed `H(u,v)`),
`blinding_inv` (cross-wire saved-value reflection), `reflection_tag_confirmation`
(cross-slot reflection + aborted sender), `key_confusion_unknown_key_share`
(attacker-computed keyed tag). Also the false **UNKNOWN**
`replay_fs_verifier_nonce_ok` secrecy (the 14-observed-scalar-row cap cuts the
closure; `attack.rs` ~4430).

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

- **`secrecy: single-generator generic-group closure`.** In the generic-group +
  random-oracle model, the only ways to derive a secret scalar are group-linear
  combinations and bounded products of observed scalars, plus recomputation of a
  hash/inverse whose inputs are all observed. For a single-generator protocol
  with no `hash`/`hash_scalar`/`inv`/`Bytes` in the secrecy-relevant slice, the
  hash/inverse path is absent and the `Know` closure is the complete attacker,
  **provided** `know.is_truncated()` is false (no product/row/cell/budget cap
  cut). Completeness argument = the generic-group model is the whole model when
  the only primitives in play are group operations.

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
  "best-effort" to "exhaustive within the fragment" and testing that claim (it is
  already exhaustive over its candidate span; the claim to prove is that the span
  is complete).

- **`soundness: challenge-bound Schnorr`.** The structural gate (§4-B) plus the
  rewind extractor. Completeness argument = standard special soundness: if
  `verify` ties `s, R, c, X` linearly, `c` is bound (interactive verifier random
  or an FS hash over the commitment, and over the statement when the statement is
  not trusted), and the statement is trusted or bound, then two accepting
  transcripts sharing `R` with distinct `c` force `x = (s - s')/(c - c')`.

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
| soundness | `schnorr` (goals+corpus), `schnorr_fiat_shamir` (goals+corpus), `schnorr_interactive`, `replay_fiat_shamir`, `replay_fs_verifier_nonce_ok`, `weak_fs_missing_message_binding`, `chaum_pedersen`, `okamoto` | `weak_fiat_shamir`/`weak_fs_constant_challenge`/`weak_fs_challenge_before_commit` → `ATTACK` (forger); `or_proof` → `UNKNOWN`; `vacuous_verify` → `ATTACK` |
| agreement | single-generator linear acceptance cases (none in the current corpus carry `HOLDS`; e.g. a plain Schnorr agreement is already `ATTACK`) | all hash-tagged and multi-generator agreement `HOLDS` (`dh_mac_hash`, `kex_static_auth_fix_ok`, `commit_reveal_trusted_ok`, `reflection_role_bound_fix_ok`, `replay_fs_verifier_nonce_ok`, `pedersen_opening`) |
| secrecy | single-generator hash/inv-free closures that complete (`schnorr`, `weak_fs_*`, `replay_fiat_shamir`, `schnorr_fiat_shamir`, `trap_*`, `blind_otp_secure`, `pedersen_hiding`) | hash- or multi-generator-based secrecy `HOLDS` (`dh_mac_hash`, `dh_static_key`, `dh_unauth`, `reflection_*`, `kex_*`, `elgamal`, `blinding_inv`, `chaum_pedersen`, `okamoto`, `replay_fs_verifier_nonce_ok`) |

This is the honest consequence of default-deny: the engine becomes more useful at
*finding* attacks (unchanged) and much more conservative at *claiming* absence.

## 4. Prioritised implementation plan (smallest risk first)

Each step is its own PR, independently reviewed, with failing-first tests and
corpus/README/docs/`SPEC.md` updates for the verdicts it changes.

1. **Flaky-test hygiene** — `#19` (done): remove wall-clock asserts from the
   r7/r8/r9 budget regressions. (Already open, green.)
2. **KOD-33 weak Fiat-Shamir soundness** — the structural gate + forger. Smallest
   surface, fixes three P0 false HOLDS and the vacuous-verify reproducer. First
   place the `search_complete` predicate + wording lands.
3. **KOD-36 generator aliasing** — per-generator term identity in `runtime.rs`
   and `attack.rs`; fixes the run failure and the false `ATTACK`, then lifts A1's
   multi-generator refusal only where sound.
4. **KOD-37 agreement false HOLDS** — cross-slot delivery option and
   attacker-computed-value synthesis for the four agreement P0s, gated behind the
   `agreement` fragment predicate.
5. **The default-deny wording sweep** — after the fragments exist, relabel every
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

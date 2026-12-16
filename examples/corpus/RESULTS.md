# Differential corpus results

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

### 1. `weak_fiat_shamir.mb` — soundness — **(a) engine false HOLDS (worst)**

`weak_fiat_shamir.mb` has the verifier accept the statement `X` from the transcript
(`Prover -> Verifier: X, R, s`) and computes the challenge `c = hash_scalar("weak-fs", R)`,
omitting `X`; it verifies `s*G == R + c*X`. This is a weak Fiat-Shamir omission: an attacker
with no witness picks arbitrary `R` (point) and `s` (scalar), computes `c = H(R)`, sets
`X' = (s*G - R)/c`, and sends `(X', R, s)`. The verifier accepts a proof for the
attacker-selected statement `X'` without the attacker knowing `dlog(X')` or `Prover.x`.
(With `c = H(X, R)`, `X'` would have to satisfy the fixed-point relation `c = H(X', R)`.)

The engine reports:

```
line 41: secrecy Prover.x  HOLDS
line 42: soundness Verifier accepts => knows Prover.x  HOLDS
```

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

## Full results table

| File | Ground truth | Engine verdict | Match? |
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
| `weak_fiat_shamir.mb` | check a; secrecy Prover.x H; soundness **A** | check a; secrecy H; soundness **H** | **NO (a)** |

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
  is a language/analyzer boundary, noted in the file headers.

## Other engine limitations observed (not check/attack verdict mismatches)

- **Multiple group generators alias the same basepoint (engine bug).** Declaring
  `group G = Ristretto255; group H = Ristretto255;` is accepted statically and gives
  separate symbolic generator flags, but `runtime.rs` inserts `RISTRETTO_BASEPOINT_POINT`
  for every generator and `attack.rs` (`Ctx::eval`) evaluates any generator identifier to
  the same constant `1 * basepoint`. Concrete evidence:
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

# Differential corpus results

Engine: current `main` at `80f20b6a9` (`cargo build --release --locked`), binary
`target/release/milkybar`. All 22 protocols in this directory were run with
`milkybar check` and `milkybar attack` (default budget 20000). Every attack search below
is exhaustive within its printed bounds (largest: 8000 configurations for
`reflection_symmetric.mb`). I also ran `milkybar run` on the 20 protocols that check
accepts; all 20 exited 0.

Ground truth for each protocol was derived by hand before looking at the verdicts and is
recorded in the header of each `.mb` file and in `expected-ground-truth.txt`. The advisory
script `scripts/check-corpus.sh` prints the mismatches against that file.

Verdict shorthand in the table: `H` = HOLDS, `A` = ATTACK; `check a/r` = analyzer
accept/reject (exit 0 / exit 1). Every goal is listed in the file order.

## Summary of mismatches (false-HOLDS first)

Engine returned HOLDS on three goals whose hand-derived ground truth is ATTACK. There are
**no engine false ATTACKs** and **no cases where ground truth was wrong** in the final
corpus.

### 1. `weak_fiat_shamir.mb` — soundness — **(a) engine false HOLDS (worst)**

`weak_fiat_shamir.mb` hashes only the commitment: `c = hash_scalar("weak-fs", R)` omits the
statement `X`, and verifies `s*G == R + c*X`. It is a standard weak Fiat-Shamir omission:
for any `R` and `s`, a forger computes `c = H(R)` and then sets
`X' = (s*G - R) * inv(c)`; the verifier accepts `(R, s)` for `X'` without knowing the
discrete log of `X'`. Therefore `soundness Verifier accepts => knows Prover.x` is false.

The engine reports:

```
line 41: secrecy Prover.x  HOLDS
line 42: soundness Verifier accepts => knows Prover.x  HOLDS
```

Its soundness procedure rewinds the protocol's given `Prover` role with the same nonces,
programs the random oracle to return a fresh challenge in the second transcript, and
extracts `x` from `s1 - s2 = (c1 - c2)*x`; that succeeds for the honest prover code and
never searches for a forger that chooses the statement after querying `H(R)`. The static
analyzer also accepts the omission (v1 static rules do not mention Fiat-Shamir domain
separation). README lines 96–97 describe the rewind-only soundness method, but the stated
goal is false and the omission is not listed under Limits as out of scope, so this is
classified as an engine false HOLDS.

**Minimal reproducer:** `examples/corpus/weak_fiat_shamir.mb`.
`target/release/milkybar attack examples/corpus/weak_fiat_shamir.mb` (default options).
Reducing it further: keep `Prover`/`Verifier` with `c = hash_scalar("fs", R)` and the same
verifier equation; the soundness goal still reports HOLDS.

### 2. `or_proof.mb` — single-secret soundness — **(c) known modeling limit**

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

### 3. `reflection_symmetric.mb` — agreement — **(c) known limit (session/attacker model)**

Ground truth: the shared-key tag `H("auth", cA, K)` is symmetric — it binds neither sender
nor direction, and in this protocol Bob's response is `rB = H("auth", cA, K_b)` while Alice's
verification response is the same value `rA = H("auth", cA, K_a)`. A reflection attacker
interacting with Bob as Alice can send challenge `cA`, receive Bob's own
`rB = H("auth", cA, K)`, and return `rB` as `rA`; `verify Bob` tests
`rA == H("auth", cA, K_b)` and accepts without Alice participating and without knowing `K`.
So `agreement Bob accepts with Alice on {cA, rA}` fails in a Dolev-Yao attacker model with
attacker-initiated sessions (and the symmetry lets Bob serve as a reflection oracle across
two interleaved sessions).

The engine reports all secrecy goals and agreement HOLDS after exhaustive enumeration of
2 sessions / 3 slots / 8000 configurations:

```
line 71: agreement Bob accepts with Alice on {cA, rA}  HOLDS
```

Milkybar always runs both honest roles in each sequential session and only offers per-wire
honest/replay/chosen/offset/zero choices, so it cannot run a Bob-only session or copy Bob's
`rB` into the Alice->Bob `rA` slot. Classified (c), citing README Limits line 110
(`Sessions run one after another. Interleaving inside a session is not modelled.`) and
README lines 93–95 (attacker choices: replay, tamper, send zero, or a value in the span
that makes asserts hold; per-slot options do not include reflecting the peer's message).
Caveat for rigor: in the engine's run where honest Alice also executes, Alice's `rA` equals
`rB`, so the values in the transcript coincide; the break is authentication against an
attacker acting as Alice, which the engine's goal/session model cannot express.

**Minimal reproducer:** `examples/corpus/reflection_symmetric.mb` with
`sessions Alice = 2, Bob = 2`; manual reflection trace is the three-line exchange above.

## Full results table

| File | Ground truth | Engine verdict | Match? |
|---|---|---|---|
| `blinding_inv.mb` | check a; secrecy Alice.m H; secrecy Alice.r H; agreement {M, blinded, echoed} H | check a; all H | yes |
| `chaum_pedersen.mb` | check a; secrecy Prover.x H; soundness H; agreement {X,Y,R1,R2,c,s} A | check a; secrecy H; soundness H; agreement A | yes |
| `commit_reveal.mb` | check a; secrecy Alice.choice A; secrecy Alice.blind A; agreement {commitment, choice, blind} H | check a; both secrecy A; agreement H | yes |
| `dh_mac_hash.mb` | check a; secrecy a,b,K_a,K_b,S_a,S_b H; agreement Alice{Bob} H; agreement Bob{Alice} H | check a; all 6 secrecy H; both agreement H | yes |
| `dh_static_key.mb` | check a; secrecy a,b,shared_a H; secrecy shared_a forward A | check a; H, H, H, forward A | yes |
| `dh_unauth.mb` | check a; secrecy Alice.a H; secrecy Bob.b H; secrecy Alice.shared_a A | check a; H, H, A | yes |
| `elgamal_exchange.mb` | check a; secrecy m,r,b H; agreement {M,C1,C2} H | check a; all H | yes |
| `nonce_bias_two_equations.mb` | check r; secrecy Prover.x A | check r (2 errors incl. cascade); secrecy A | yes |
| `nonce_reuse.mb` | check r; secrecy Prover.x A | check r (2 errors incl. cascade); secrecy A | yes |
| `okamoto.mb` | check a; secrecy x H; secrecy y H; soundness H; agreement {X,R,c,s1,s2} A | check a; H, H, soundness H, agreement A | yes |
| `or_proof.mb` | check a; secrecy Prover.x1 H; secrecy Other.x0 H; soundness **A** | check a; both secrecy H; soundness **H** | **NO (c)** |
| `pedersen_hiding.mb` | check a; secrecy x H; secrecy r H | check a; both H | yes |
| `pedersen_opening.mb` | check a; secrecy x A; secrecy r A; agreement {C,x,r} H | check a; A, A, agreement H | yes |
| `reflection_symmetric.mb` | check a; secrecy a,b,K_a H; agreement {cA,rA} **A** | check a; all secrecy H; agreement **H** | **NO (c)** |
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

- **Multiple group generators alias the same basepoint.** Declaring
  `group G = Ristretto255; group H = Ristretto255;` is accepted statically and gives
  separate symbolic generator flags, but `runtime.rs` inserts
  `RISTRETTO_BASEPOINT_POINT` for every generator and `attack.rs` (`Ctx::eval`) evaluates
  any generator identifier to the same constant `1 * basepoint`. Concrete evidence:
  `target/release/milkybar run examples/corpus/chaum_pedersen.mb` prints identical point
  bytes for `R1` and `R2`. This affects the Pedersen/Okamoto/Chaum-Pedersen instantiation:
  for a Pedersen commitment `C = x*G + r*H`, the alternate opening `(x+1, r-1)` would also
  pass the runtime equation when `H == G`, whereas with independent generators it must
  fail. (`pedersen_opening.mb` tests the single honest opening, so its check/attack
  verdicts still match ground truth.) This aligns with README Limits line 112 ("One group
  (Ristretto255)"); it is an instantiation limitation rather than a false verdict on the
  stated goals.

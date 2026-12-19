# milkybar-core

The protocol language: lexer, parser, static analyzer (`milkybar check`),
concrete runtime (`milkybar run`) and the bounded attack engine
(`milkybar attack`). The root README introduces the syntax. This file covers
details the syntax leaves implicit.
`src/attack/README.md` holds the WS15 design for a general equational engine,
interleaved sessions and time-based corruption.

## `Bytes` is a 32-byte digest or draw

`Bytes` has no width. Every `Bytes` value is either the 32-byte SHA-256 output
of `hash(tag, ...)` or a 32-byte `random(Bytes)` draw. The language has no byte
literals, concatenation, slicing or length. The runtime, the attack engine and
the generated code (`[u8; 32]`, sent raw; see `crates/milkybar-proto`) all
treat `Bytes` as 32 bytes.

A protocol value of another width therefore cannot be written. Examples are a
16-byte nonce, a 64-byte SHA-512 digest or a variable-length message. Modelled
as `Bytes`, such a value silently becomes 32 bytes, which can change what the
attacker learns from it or how it collides. `check` does not warn about this,
because nothing in the source says another width was meant. A declared width
(`Bytes<N>`) is not implemented.

## Weak secrets and PAKEs (WS20 design, part e)

Status: design for owner review. Nothing below is implemented. It covers WS20
20.d: low-entropy secrets (passwords, PINs) and an attacker that guesses
them, so that PAKEs (SPAKE2, CPace, later OPAQUE) can be analysed. It builds
on part a's `psk` (#212), part b's `Bytes<N>` (#213), part d's `hash_point`
(#216) and WS15's `Theory` trait (`src/attack/README.md` §2). It proposes no
VM, ISA or gas change. §10 lists the decisions for the owner.

Every reference below is `origin/main` at `e67ea447`.

### 1. Today, measured

- **Every secret is high-entropy.** A `random(..)` draw is an atom the
  attacker can only derive, never guess. There is no way to say that a value
  comes from a small set; `weak`, `password` and `guess` appear nowhere in
  `src/`, and no file under `examples/` is a PAKE.
- **The WS15 table has a placeholder.** Its `weak/1` row reads "offline
  guessing: any weak secret appearing in a verifiable term is derivable",
  `Complete { guessable }`. "Verifiable term" is not defined, and the rule
  is wrong both ways: SPAKE2's `X = x*G + w*M` contains `w` in a term the
  attacker cannot test, and a test can come from a relation among several
  terms, none of which is "verifiable" alone. §4 replaces the row.
- **Parts a and d defer here.** Part a's PSKs are stated in the bounds line
  as uniformly random; part d's `hash_point` inputs are stated as
  high-entropy. Both said 20.d decides guessing.
- **Concrete confirmation cannot hash for the attacker yet.** WS15 M15.3b
  (#211) leaves a candidate that uses an attacker-computed hash unreplayed
  (`UNKNOWN`). An offline dictionary attack is exactly such a computation,
  so §6 adds the missing piece.

### 2. Syntax

```text
protocol Spake2 {
    group G = Ristretto255;
    weak psk pw: Bytes<16> shared A, B;

    role A { let w = hash_scalar("w", pw); }
    role B { let w = hash_scalar("w", pw); }
    // M and N by hash-to-curve: points of unknown discrete log (part d)
    step one {
        A { let M = hash_point("M"); nonce x = random(Scalar); let X = x * G + w * M; }
        A -> B: X;
        B {
            let M = hash_point("M"); let N = hash_point("N");
            nonce y = random(Scalar); let Y = y * G + w * N;
            let K = y * (X - w * M);
            let k = hash("k", X, Y, K, w);
            let cb = hash("cb", k);
        }
        B -> A: Y; B -> A: cb;
        A { let N = hash_point("N"); let K = x * (Y - w * N); let k = hash("k", X, Y, K, w); }
    }
    verify A { assert cb == hash("cb", k); }
    threat { sessions A = 2, B = 2; network active; }
    goal guessing A.pw;
    goal secrecy A.k;
    goal agreement A accepts with B on { X, Y };
}
```

- **`weak psk NAME: Bytes<N> shared R1, R2..;`** is part a's `psk` with the
  `weak` qualifier: drawn from a dictionary the attacker knows and can
  enumerate. It is `secret` in each sharing role, never on a wire, and
  revealed by `corrupt`. Only `Bytes<N>` may be weak (decision 1); a
  protocol that wants a scalar or key derives it (`hash_scalar`, `K.extract`,
  `hash_point`), and anything derived from a weak value is weak-dependent
  (§3.3).
- **`goal guessing R.NAME;`** asks whether the attacker can do better than
  one guess per active session (§3). It is the only goal a weak binding may
  name: `goal secrecy R.pw` is error M0250 with a help line pointing to
  `guessing` (decision 2).
- **No dictionary size.** The language does not state `|D|`; verdicts are
  stated per guess, and the user multiplies (§3.4).

### 3. Semantics

#### 3.1 Attacker model

The weak secret `w` is drawn uniformly from a dictionary `D` the attacker
knows. The attacker can run any number of protocol sessions within the
threat's bounds and then compute offline without limit. Two kinds of attack:

- **Offline.** After some run, the attacker holds values that let it check a
  candidate `g` for `w` with no further interaction. It then tries every
  `g ∈ D` and recovers `w`. This is always a break, whatever `|D|`.
- **Online.** The attacker puts a guess `γ` into a session (plays B with
  `Y = y*G + γ*N`) and learns whether `γ = w` from the honest party's
  response. Every PAKE allows one such guess per active session; it is the
  security bound, not an attack. Testing **two or more** guesses with one
  session is an attack.

#### 3.2 How a guess is tested: static inequivalence

Let `K` be the attacker's knowledge at the end of a run (wires, leaks,
corruptions), as the engine computes it today. Add a fresh public atom `g`,
the candidate. Compare two worlds:

- **real:** `K[w ↦ g] ∪ {g}`: the candidate is right, so every occurrence of
  `w` in observed terms is the attacker's own `g`;
- **fresh:** `K ∪ {g}`: the candidate is wrong, so `g` is independent of
  everything observed.

A **test** is a pair of attacker recipes that evaluate to the same term in
the real world and to different terms in the fresh world. An offline attack
exists if and only if a test exists (static inequivalence of the two frames,
the standard symbolic definition of guessing attacks; ProVerif's
`weaksecret` decides the same property).

The engine decides it by **running one closure over one recipe set in both
worlds** and comparing ranks. Every recipe the attacker can build from
`K ∪ {g}` (the existing closure: spans, one round of products, hash atoms
whose arguments are derivable, theory destructors) is evaluated in both
worlds. In the real world the images can only collapse; a rank drop is a
relation that holds only when the guess is right, and its two sides are the
printed test. Examples:

- `r = hash("resp", pw, n)` observed with `n` public: the recipe
  `hash("resp", g, n)` equals `r` in the real world and is a new atom in the
  fresh one. Test.
- SPAKE2's `X = x*G + w*M`: in the real world `X - g*M = x*G`, a new
  column; in the fresh world `X - g*M = x*G + (w - g)*M`, also one new
  column. Same rank, no test.

#### 3.3 Weak-dependent values

A term whose atom closure contains a weak atom is weak-dependent. Its
secrecy is never better than the guessing bound, so:

- a `secrecy` goal on a weak-dependent target reports `HOLDS` only when the
  guessing check (§3.4) holds for every weak atom it depends on, run whether
  or not the protocol states a `guessing` goal, and the verdict line carries
  "up to online guessing" (decision 5);
- `ATTACK` on such a target needs a derivation that uses a guessed `w`
  recovered by an offline test, confirmed as §6 says;
- these checks run in the fresh world: deliveries come from the attacker's
  knowledge, which holds `w` only through a guess constant independent of
  it (§4.2). Runs where a guess constant equals `w` are the online bound,
  counted by §4.2, not searched as secrecy or agreement attacks;
- `agreement` is otherwise unchanged: an online guess that wins a session
  is the accepted bound, not an agreement failure. The note says so.

#### 3.4 Verdicts and bounds

`goal guessing R.pw`:

- **ATTACK** when an offline test is found in some run and confirmed (§6),
  or when one session's deliveries test two distinct guesses (§4.2).
- **HOLDS** only when every explored run has no test in the fresh-vs-real
  comparison, every theory touching a weak-dependent term declared
  completeness for static equivalence (§4.1), and every session's delivery
  space was covered (`DerivState::covered()`). The bounds line then prints:
  `weak: pw uniform in an attacker-known dictionary; offline tests: none
  (static-eq fragment); online: ≤ 1 guess per active session (≤ 2 guess
  constants explored per session); active sessions ≤ n`, with `n` from the
  threat. The user's bound is `n / |D|` per run.
- **UNKNOWN** otherwise, with the reason: a theory without a static-
  equivalence fragment, a budget cut, an uncovered delivery, or a term
  outside the fragment.
- **VACUOUS** when every role sharing `pw` is corrupt, as today.

### 4. Engine changes

#### 4.1 `weak/1` is a driver, not a theory

`weak/1` has no symbols and no equations, so it does not fit the `Theory`
row WS15 gave it. It becomes a **driver** over the existing theories, plus
one trait method (decision 3):

```rust
/// A test separating `real` from `fresh`, or why none exists. `No` is sound
/// only inside the theory's declared static-equivalence fragment.
fn distinguish(&self, real: &Knowledge<F>, fresh: &Knowledge<F>, w: &WorkBudget)
    -> Answer<GuessTest> { Answer::Unknown(Reason::NoStaticEq) }
```

The default is `Unknown`, so a theory nobody has reviewed for guessing
contributes attacks only. Implementations:

| Theory | Test | Fragment (`Complete { .. }`) |
|---|---|---|
| `hash.free/1` | a computable hash atom coincides with an observed one | `static-eq-subterm`: locality (WS15 §3.1) bounds the recipes to subterms of `K[w ↦ g]` |
| `group.<curve>/1` | rank drop of the point and scalar spaces over the same recipes | `static-eq-affine-deg2`: today's fragment; the product-closure cap (`MAX_PRODUCT_SINGLES`) hit means `Unknown` |
| `aead/1`, `mac/1`, `kdf/1` (part a) | `adec` with a guessed key rewrites only in the real world; a MAC or KDF output is a free atom | `static-eq-subterm` |
| `sig/<scheme>/1` | `verify` under a guess-derived key succeeds only in the real world | with the scheme's strength rule (WS15 decision 6) |
| `kem/<scheme>/1` | none from `decaps` (implicit rejection never fails); the key is a free atom | `static-eq-subterm` with the rejection rule, else `BestEffort` |
| `xor/1`, `pairing/1`, `bytes/1` over a structured atom | not reviewed | `BestEffort` |

Combination follows WS15 §2.3: purify, run `distinguish` per theory on its
pure part with alien constants shared, and report `No` only when every
participant answered `No` inside a declared fragment.

**Degree and dlog-unknown atoms** (decision 6). Part d counts a hashed
point's atom `d` toward the affine-degree-2 limit, so SPAKE2's `x*w*N` is
degree 3 and out of fragment. `d` never enters scalar knowledge (part d §4),
so a monomial containing it can only label a point column, as a base point
does. This design counts degree over learnable scalar atoms only: `x*w*N` is
degree 2 on base `N`. Without that change SPAKE2 and CPace stay `UNKNOWN`.

#### 4.2 Runs with guesses in them

The delivery menu and the derivation search gain **guess constants**: up to
`MAX_GUESSES_PER_SESSION = 2` fresh public atoms `γ` per session the attacker
may build deliveries from (decision 4). For each explored run:

1. **Offline.** Run §3.2 with every `γ` independent of `w`. A test is an
   offline attack. This covers the passive attacker (no deliveries), an
   attacker that replays, and active-then-offline attacks such as the broken
   SPAKE2 of §7.
2. **Online count.** For each session `s` and each of its guess constants,
   substitute `γ := w` and rerun §3.2. A collapse is that session's online
   guess. Two distinct constants of one session that both collapse are an
   ATTACK ("one session tests two guesses").

The search space grows by the guess constants only; budgets are WS15's
(`MAX_ATTACK_WORK` shared, every cut is `UNKNOWN`). A new constant
`MAX_GUESS_CHECKS = 256` bounds the §3.2 comparisons per goal.

#### 4.3 What changes in the code

- `attack/weak.rs`: the driver, the guess substitution `K[w ↦ g]` over the
  node store, and the online count.
- `Theory::distinguish` on the trait (WS15 M15.2) with the group and free-
  hash implementations; the others with WS15 M15.8–M15.9.
- `sim.rs`: guess constants in the menu; `goals.rs`: the `guessing` goal and
  the weak-dependent gate on `secrecy`.
- symvm (WS18): nothing new. A weak PSK is a PSK atom labelled weak in the
  summary's initial state; the driver reads `RunData`, which both engines
  produce.

### 5. Language, generated code and VM

- **Checker.** M0250 (`secrecy` on a weak binding), M0251 (`weak` on a
  non-`Bytes<N>` type), M0252 (a weak value sent raw: today's "secret sent"
  error, with the weak wording). A weak value compared with `==` against a
  received value is allowed; it is the protocol's own test, and the engine
  sees it.
- **Generated code.** A weak PSK is part a's PSK. The manifest's `psks[]`
  entry gains `weak: true` and `source: "input"`: the application supplies
  the password, and the host never draws it at random outside tests.
- **WS14.** A weak PSK is `secret`; `hash_scalar` and `hash_point` over it
  are already constant-time (part d §3).
- **No password stretching.** A real deployment runs a memory-hard KDF
  (Argon2, scrypt) over the password. It costs nothing in the symbolic model
  (a free function) and would dominate gas on the VM, so it is not modelled
  or generated; the bounds line says "no stretching modelled" (decision 8).
- **VM.** No change to milkybar-vm, the ISA or the gas schedule.

### 6. Confirmation

An offline ATTACK is confirmed by running it:

1. The host draws `pw` from a fixed test dictionary `D_test` of 16 entries
   (`hash("milkybar/dict/v1", i)` truncated to `Bytes<N>`), at two seeds.
2. The run is replayed as today (`--confirm-vm` on the VM).
3. The attacker evaluates the test's two recipes for every candidate in
   `D_test` on the observed values. Exactly one candidate must pass, and it
   must equal `pw`, at both seeds.
4. For a `secrecy` ATTACK, the target is then derived with that candidate
   and compared with the honest value.

Step 3 needs the attacker to compute hashes and group operations
concretely. For core-profile operations (`hash`, `hash_scalar`, group
arithmetic) the oracle (WS18 M5) computes the same bytes as the VM. For a
part-a or part-d primitive, whose AST-runtime stand-in has different bytes,
the recipe is evaluated by an **attacker program**: the recipe lowered to a
`lib/lang` function over the same `std/` modules, run on the VM outside the
protocol's entries (decision 7). Until that exists, an offline test through
such a primitive is `UNKNOWN` with "offline test found in the ideal model;
not confirmed on the real scheme".

Online guesses are never confirmed as attacks; they are the bound.

### 7. Examples and expected verdicts

New files under `examples/primitives/pake/`, with hand-derived ground truth
and ProVerif `weaksecret` cross-check rows (§9).

| File | Shape | Goal | Expected |
|---|---|---|---|
| `challenge_hash_broken.mb` | B sends nonce `n`; A answers `r = hash("resp", pw, n)` | `guessing A.pw` | ATTACK, passive offline: `hash("resp", g, n) == r` |
| | | `secrecy A.k`, `k = hash("k", pw, n)` | ATTACK via the guessed `pw` |
| `spake2.mb` | §2, `M`, `N` by `hash_point` | `guessing A.pw` | HOLDS, ≤ 1 guess per active session |
| | | `secrecy A.k` | HOLDS, up to online guessing |
| | | `agreement A accepts with B on {X, Y}` | HOLDS |
| `spake2_known_dlog_broken.mb` | §2 with `M = hash_scalar("M") * G`, `N = hash_scalar("N") * G` | `guessing A.pw` | ATTACK, active then offline: play A with `X = x'*G` (no guess in it); B answers `Y` and `cb`; for each `g` compute `K_g = (x' - g*m)*(Y - g*n*G)` and check `cb` |
| `cpace.mb` | `P = hash_point("cpace", pw, sid)`; `Ya = a*P`, `Yb = b*P`; `K = a*Yb`; `isk = hash("isk", sid, Ya, Yb, K)` | `guessing A.pw`, `secrecy A.isk` | HOLDS, HOLDS up to online guessing |
| `spake2_leaked_x.mb` | `spake2.mb` with `leak A.x` | `guessing A.pw` | ATTACK: `X - x*G == g*M` |

`spake2.mb` and `cpace.mb` need decision 6; without it they are `UNKNOWN`,
which is honest but leaves the good PAKEs undecided.

OPAQUE comes later (M6): it needs part d's 2HashDH, part a's AEAD envelope
and a server-side record. Expected then: `guessing Client.pw` HOLDS with no
corruption, and ATTACK under `corrupt Server` (the record allows an offline
search after compromise, which is inherent to every augmented PAKE).
Precomputation resistance is a different property and is `UNSUPPORTED`.

### 8. Soundness

| # | Risk | What closes it |
|---|---|---|
| 1 | A test the engine misses (false HOLDS) | `No` only inside each theory's reviewed static-eq fragment; one recipe set in both worlds; a property test evaluates random small frames concretely and checks that every concrete relation that holds only for the right guess is found |
| 2 | A test reported that does not exist (false ATTACK) | every offline ATTACK replays with `D_test` at two seeds and needs a unique passing candidate; recipes through stand-ins need the attacker program, else `UNKNOWN` |
| 3 | An online guess counted as offline | guess constants are independent of `w` in step 1 of §4.2; only `γ := w` substitutions count as online |
| 4 | A session that tests three guesses but not two | the claim is bounded and printed (`≤ 2 guess constants explored per session`) |
| 5 | A weak PSK treated as high-entropy before the engine lands | M1 makes every goal whose terms reach a weak atom `UNKNOWN` ("weak secrets are not modelled yet") |
| 6 | The dlog-unknown degree rule (decision 6) is unsound | `d` is excluded from scalar knowledge by kind (part d §5 risk 2); a unit test that no closure step multiplies by `d` |
| 7 | Stretching, password reuse, two users with one password | not expressible; each weak PSK is an independent uniform atom; the bounds line states it |
| 8 | XOR, pairings, structured byte slices | `BestEffort`: attacks only |

### 9. Milestones

Each is one small PR with tests. They come after WS15 M15.3b and M15.4, and
the PAKE examples after part d's M4.

- **M0** (this PR): the design.
- **M1, syntax and fail-closed gate:** `weak psk`, `goal guessing`,
  M0250–M0252, the manifest flag; every goal reaching a weak atom is
  `UNKNOWN`. Acceptance: all example files unchanged in check, run, attack
  and artifacts; a fixture per diagnostic.
- **M2, passive guessing:** `Theory::distinguish` for `group` and
  `hash.free/1`, the driver over honest runs and leaks, the property test of
  §8 item 1. Acceptance: `challenge_hash_broken.mb` and
  `spake2_leaked_x.mb` ATTACK (confirmed in the oracle), and a passive-only
  SPAKE2 HOLDS.
- **M3, active guessing:** guess constants, the online count, the
  weak-dependent `secrecy` gate, decision 6. Acceptance: the table of §7
  except OPAQUE; 0 false HOLDS and 0 false ATTACK on heldout and corpus
  (neither has a weak secret, so no verdict may move).
- **M4, cross-check:** ProVerif `weaksecret` rows for the §7 files in
  `scripts/crosscheck.sh`; a Milkybar HOLDS against a ProVerif attack is a
  P0, as today.
- **M5, part a primitives:** `distinguish` for `aead`, `mac`, `kdf`, `sig`,
  `kem`; the attacker program for confirmation; an AEAD-envelope PAKE trap.
- **M6, OPAQUE:** server-side record syntax (decision 8) and the OPAQUE
  example.

### 10. Decisions for the owner

Each decision has a recommendation.

1. **Surface.** Recommended: a `weak` qualifier on part a's `psk`, on
   `Bytes<N>` only; derived scalars and points are weak-dependent.
   Alternative: a `Password` type, which reads well but needs conversions to
   every type a PAKE derives from it.
2. **Goal.** Recommended: `goal guessing R.pw`, meaning no offline test and
   at most one guess per active session; `secrecy` on a weak binding is an
   error. Alternative: reuse `secrecy` with a weak meaning, which hides that
   the verdict is a bound.
3. **Definition and procedure.** Recommended: offline guessing is static
   inequivalence of `K[w ↦ g] ∪ {g}` and `K ∪ {g}`, decided by one closure
   over one recipe set in both worlds; `weak/1` becomes a driver plus
   `Theory::distinguish` (default `Unknown`), replacing WS15's `weak/1` row
   and its `Complete { guessable }`.
4. **Online bound.** Recommended: up to 2 guess constants per session; two
   collapsing constants in one session is ATTACK; HOLDS prints "≤ 1 guess
   per active session (≤ 2 guess constants explored)".
5. **Secrecy of weak-dependent values.** Recommended: HOLDS only when the
   guessing check holds, with "up to online guessing" on the verdict line and
   the bound in the bounds line; no new verdict (as WS15 decision 9).
   Alternative: always `UNKNOWN`, which leaves every PAKE key undecided.
6. **Degree over learnable atoms.** Recommended: dlog-unknown atoms (part d)
   do not count toward the affine-degree-2 limit, amending part d §4. Needed
   for SPAKE2 and CPace to reach HOLDS. Alternative: keep part d's count;
   those files stay `UNKNOWN`.
7. **Confirmation.** Recommended: a 16-entry test dictionary at two seeds
   with a unique passing candidate; core-profile recipes in the oracle, and
   an attacker program on the VM for part-a/d primitives (M5), `UNKNOWN`
   until then.
8. **Augmented PAKEs and stretching.** Recommended: defer the server record
   to M6; do not model memory-hard stretching (stated in the bounds line);
   precomputation resistance `UNSUPPORTED`.
9. **Examples.** Recommended: `examples/primitives/pake/` with its own
   expectations, beside part a's `examples/primitives/`; corpus and heldout
   untouched.
10. **Diagnostic codes.** Recommended: `M0250–M0259`, inside part a's WS20
    block.

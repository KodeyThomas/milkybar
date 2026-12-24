# WS15 design: general equational engine, interleaving and time-based corruption

Status: **design only** (plan workstream WS15, with 15.a, 15.b and 15.c, and the
theory half of WS20 20.a–20.g). No code changes in this PR. **The owner approved
this design, and all 11 recommendations in §10, on 2026-12-19**; the milestones
below can start.

## What the search covers today

- **Bounds.** Without a `threat` block, `scan` searches one session. Declare `threat { sessions A = N, B = N; }` for more.
- **Sessions.** Sequential by default. `interleave;` lets deliveries copy values across sessions; arbitrary concurrent schedules are not searched. Where sequential execution could hide ROS-style attacks, agreement and soundness `HOLDS` fall back to `UNKNOWN` unless the [concurrency guard](#47-when-the-ws138-guard-lifts) lifts.
- **Cryptography.** One group per protocol (`Ristretto255` or `Secp256k1 encoding sec1_compressed hash sha256`) and a random-oracle hash; `hash` and `inv` are opaque atoms. Every delivery uses the group wire codec.
- **Algebra.** Scalar knowledge covers linear spans, one round of pairwise products, inverses of derivable `inv(..)` values, and up to 16 exact quotients. Non-rational steps, unmodelled products of deliveries, and most hashed targets report `UNKNOWN`.
- **Soundness.** `HOLDS` is granted only by special soundness; multiple generators assume no known discrete-log relation.
- **Randomness.** Every `HOLDS` assumes independent random draws of at least 128 bits are uniform and unguessable. Goals that depend on narrower or unknown-width entropy report `UNKNOWN` because an attacker may enumerate the value. Independent draws add their entropy; reuse of one draw does not.

The rest of this page is the design record of the engine.

**Where this lives.** `crates/milkybar-core/README.md` documents the protocol
language for users; this is a design note about one module, so it sits next to
the module it describes and the crate README links to it. Nothing here is a new
`docs/` directory (plan rule 7).

**Fit with WS18.** PR #175 (`crates/milkybar-symvm/README.md`, owner-approved
2026-12-19) decided that the search stops reading the AST and reads *entry
summaries* lifted from bytecode, that `RunData` is the seam, and that a `Theory`
trait plus `Sym::App` constructor nodes land at **M9** with the group theory as
their only implementation. WS15 is the body of work behind that trait. The two
designs share three contracts, and this document holds to all three:

1. `RunData` stays the solver's input, so `know.rs`, `linalg.rs`, `goals.rs` and
   `budget.rs` are reused by both engines unchanged.
2. Terms are nodes in one arena: `Sym::{Scalar(Poly), Point(Poly), Bytes(atom),
   Cat(parts), Bool, Str}` today, `Sym::App { theory, f, args }` from M9.
3. Interleaving and corruption change **the schedule** `simulate`/`simulate_vm`
   runs, never the summaries. Entries are pure, so any interleaving is another
   order of summary evaluations (WS18 §4.8).

Every file and line reference below is `origin/main` at 193da210.

---

## 1. The engine today, and the two walls

### 1.1 One theory, hard-wired

`attack/algebra.rs` is a polynomial ring over atoms, with `Sym::Scalar`/`Point`
carrying `Poly<F>` and everything else (hashes, inverses, byte strings) carrying
an atom id. `eval.rs:197 intern` gives every `hash`/`hash_scalar`/`inv` call an
atom keyed by `(to_scalar, tag, arg syms)`, so **hash terms already exist and are
already compared by congruence**: two calls with equal arguments intern to one
atom, two calls with different arguments never do. `algebra.rs:311 atom_closure`
walks through those atoms' `deps`.

So the free-function theory of hashes is half-built. The deduction rule is built
too: `know.rs:399` marks an atom known once every `dep` is derivable, which is
exactly "the attacker computes `H(x, y)` when it has `x` and `y`". What is
missing is a *theory interface*: the rules are open-coded in `know.rs::close`,
the equality is open-coded in `intern`, and nothing else can be added without
editing both.

### 1.2 Wall one: a hash anywhere disables the derivation search (audit H2)

`fragment::in_fragment` is a default-deny whitelist over the **whole protocol**,
not over the goal: `fragment.rs:32`–`:34` and `:135`–`:137` reject any `hash`, `hash_scalar`
or `inv`, in *any* role binding, step statement or verify assert. `driver.rs:611`
calls it before `derive_for_session` and, on rejection, sets
`DerivState::NotApplicable` (`search.rs:41`), which surfaces as the note at
`driver.rs:968`: "derivation search not applied for `<goal>`: hash_scalar appears
in a protocol expression".

**Since M15.3a** a tagged `hash`/`hash_scalar` is admitted as an opaque atom, so
only `inv` still refuses a protocol outright. The search now runs on these
protocols and, where acceptance hashes a delivered value, stops there instead
(`search.rs`, "the acceptance condition hashes or inverts a delivered value") —
the same fail-closed `UNKNOWN`, reached with a reason about the goal rather than
about the whole protocol. **Since M15.3b** (`freehash.rs`) those goals are
decided: each hash of a delivered value in the acceptance condition, the
messages or the attacker's span is split by collision. It equals a hash of the
run or an earlier hash of a delivered value of the same tag and arity, and the
equality of their arguments joins the condition; or it is a fresh oracle
answer, which joins the span of every delivery except those it hashes. The cases
partition every delivery, so the search covers the goal only when every case
comes back empty, and the report names the split (`hash.free/1`). A hash of a
hash of a delivered value, or of delivered bytes, or an `inv`, still stops the
search. The rest of this section describes the wall as the design found it.

Two consequences, and only the second is the real problem:

- The *attack-finding* half loses the algebraic solver. The menu search
  (`sim.rs:86 options_for`: honest, replay, chosen, offset, identity) still runs,
  so obvious attacks are still found.
- The *HOLDS* half loses its completeness argument. `driver.rs:991–1090` will
  not report HOLDS for an agreement goal while `fragment_cut` is set; it reports
  `UNKNOWN` with "the affine closure cannot be shown complete for this goal".
  That is correct fail-closed behaviour — and it is why every Fiat-Shamir
  signature and every MAC confirmation lands on `UNKNOWN`.

One narrow hash path does reach HOLDS: `bind.rs` (`tag_binding`) settles an
agreement goal when the verifier checks `t == H(L, a..)`, the label `L` is used
only by the peer's binding, and one hash argument is a network-independent key
the attacker never derives. `driver.rs:283–300` allows it only at
`sessions == 1`, active network, no corrupt role and no leak. It is a
hand-proved special case of what §3 generalises.

The whitelist is also protocol-wide rather than goal-wide: a protocol with one
hash in an unrelated role loses the search for every goal. WS20 makes that
untenable, because a KEM or a signature protocol has *no* polynomial content at
all.

### 1.3 Wall two: sessions run one after another

`mod.rs:60` states it: "Sessions run one after another, `0..sessions`, on top of
role-level bindings evaluated once and shared by every session." In code that is
`sim.rs:499`, `for s in 0..sessions`, whose body runs every step of session `s`
to completion before session `s+1` starts. Two things follow:

- `sim.rs:86 options_for(session, ..)` offers `Opt::Replay(j)` only for `j <
  session`, i.e. copying a value *backwards in time* is impossible by
  construction. A value of session 1 can never reach session 0.
- A role's state is per session (`RunData::envs`), and role-level state is
  computed once (`sim.rs:401–480`), so nothing carries across sessions except
  long-term keys. There is no notion of a session being *suspended* mid-run.

Attacks that need one party to hold two sessions open simultaneously — relaying
a challenge from a session that has not yet finished, combining responses from
two live sessions into one — are therefore outside the model, not merely
unfound. Plan risk 5 and the WS13.8 guard both name this. WS13.8 (not yet on
main; another agent is building it; this design does not edit it) refuses HOLDS
for aggregated-nonce, blind/unblind and multi-session-response shapes and
returns UNKNOWN with the reason. §4.7 says when that guard can lift and when it
must stay.

### 1.4 Time is almost modelled already

`know.rs:618 build_knowledge_until` takes `before: Option<usize>`, a global slot,
and already builds a *timed* view of the attacker's knowledge: wires before that
slot, plus public and corrupted values. The timed view deliberately drops leaks
and forward compromise (`know.rs:620`), which under-approximates it. The syntax
already has `leak A.x after step_name` (`ast.rs`, `after_step`) and
`goal secrecy A.x forward` (`ast.rs`, `GoalKind::Secrecy { forward }`), but the
engine ignores the timing: `search.rs:560` takes any protocol with a timed leak
out of fragment, and `know.rs:641` grants an untimed leak from slot zero. So 15.b is mostly about honouring a syntax that exists.

---

## 2. Term algebra and theories

### 2.1 The `Theory` interface

One trait, defined in `attack/theory.rs`, with the three methods WS18 §4.8
promised plus the two the existing code needs (equality and a completeness
declaration). `Answer` is what makes it fail closed.

```rust
pub(crate) enum Answer<T> {
    /// A witness: a recipe, a solution, a decided equality.
    Yes(T),
    /// Proved impossible *within a fragment the theory declares complete*.
    No(Reason),
    /// Undecided: a budget, an unmodelled construct, an unreviewed primitive.
    Unknown(Reason),
}

pub(crate) trait Theory<F: Coeff> {
    fn id(&self) -> TheoryId;                 // `group.ristretto255/1`, `hash.free/1`, ...
    fn sorts(&self) -> &[Sort];               // Scalar, Point, Bytes(n), Key, Ct, Sig, Bool
    fn signature(&self) -> &[FnSig];          // constructors and destructors, with sorts

    /// Rewrite to the theory's normal form; `None` when no rule applies.
    fn normalise(&self, s: &mut Store<F>, n: NodeId) -> Option<NodeId>;

    /// Equality modulo the theory, for two nodes of one of its sorts.
    fn equal(&self, s: &Store<F>, a: NodeId, b: NodeId) -> Answer<bool>;

    /// Can the attacker compute `target` from `k`? `Yes` carries the recipe the
    /// report prints; `No` is the only answer that can license a HOLDS.
    fn deduce(&self, k: &Knowledge<F>, target: NodeId, w: &WorkBudget) -> Answer<Recipe>;

    /// Solve acceptance constraints for the marker unknowns (`sim.rs::SolveTrace`).
    fn solve(&self, c: &[Constraint], unknowns: &[NodeId], w: &WorkBudget)
        -> Answer<Solution<F>>;

    /// The fragment in which `No` is sound. Outside it, `deduce` returns `Unknown`.
    fn complete_for(&self) -> Completeness;
}
```

`Completeness` is a value, not a bool: `Complete { fragment: FragmentId, note:
&'static str }` or `BestEffort`. The driver's HOLDS gate requires, for each goal,
that every theory touching the goal's terms answered `No` **and** declared
completeness for the fragment those terms lie in. A `BestEffort` theory can only
produce attacks, never HOLDS. This is the generalisation of today's
`in_fragment`, moved from "one syntactic whitelist for the whole protocol" to
"one per-theory, per-goal predicate".

### 2.2 The theories

| Theory id | Sorts | Constructors | Destructors / equations | Completeness |
|---|---|---|---|---|
| `group.<curve>/1` | Scalar, Point | `+ - * neg`, `smul`, `msm`, generators | `inv`: `inv(x)*x = 1` (x ≠ 0), bounded exact division (`algebra.rs:125 exact_div`) | `Complete { affine-deg2 }`: today's `fragment.rs` fragment, restated per goal |
| `hash.free/1` | Bytes(n), Scalar | `h[tag](items..)`, `hs[tag](items..)` | none (free) | `Complete { subterm }`, see §3.1 |
| `senc/1` | Key, Ct, Msg | `senc(k, m)` | `sdec(k, senc(k, m)) = m` | `Complete { subterm-convergent }` |
| `aead/1` | Key, Nonce, Ad, Ct | `aenc(k, n, ad, m)` | `adec(k, n, ad, aenc(k, n, ad, m)) = m`; `adec_ok(..) : Bool` | same |
| `mac/1` (HMAC, KMAC) | Key, Bytes | `mac(k, m)` | `mac_ok(k, m, mac(k, m)) = true` | same |
| `kdf/1` (HKDF) | Key, Bytes | `extract(salt, ikm)`, `expand(prk, info, n)` | free, length-indexed | `Complete { subterm }` |
| `sig/<scheme>/1` | Sk, Pk, Msg, Sig | `pk(sk)`, `sign(sk, m, r)` | `verify(pk(sk), m, sign(sk, m, r)) = true`; optional `msg(sign(sk,m,r)) = m` | `Complete { subterm-convergent }` only with `strong = true` (§6.5) |
| `kem/<scheme>/1` | Sk, Pk, Ct, Key | `pk(sk)`, `encaps(pk, r)` | `decaps(sk, encaps(pk(sk), r)) = key(pk(sk), r)` (the key binds the public key, WS20 part a §3.3 item 1); implicit rejection `decaps(sk, c) = kdf_rej(sk, c)` | `Complete { subterm-convergent }` when the rejection rule is declared, else `BestEffort` |
| `bytes/1` (WS20 part b) | Bytes(n) | `concat`, `slice(i, j)`, literals | the four slice/concat equations | `Complete { byte-ranges }` over opaque atoms, see §2.8 |
| `xor/1` | Bytes(n) | `xor` (AC, unit `0`, `x ⊕ x = 0`) | linear over GF(2) | `Complete { linear-f2 }` alone; `BestEffort` combined with `group` (§2.4) |
| `weak/1` (20.d) | Guess | low-entropy atoms | offline guessing: any weak secret appearing in a verifiable term is derivable | `Complete { guessable }` |
| `pairing/1` (20.c) | G1, G2, Gt | `e(P, Q)` bilinear | bilinear polynomial algebra, degree ≤ 2 per side | **later**: `BestEffort` at first (§2.5) |

Hashes stay free functions: no preimages, no collisions, no length extension.
That is an explicit model assumption, already implicit in `eval.rs:197`, and it
is now stated in the report's bounds line (§6.1).

### 2.3 How theories combine

The signatures are **disjoint**: no symbol belongs to two theories, and sorts are
distinct except `Bytes(n)`, the common carrier. Combination is by purification
(the standard Baader–Schulz shape):

1. **Purify.** Each node is assigned the theory of its head symbol. A subterm
   whose head belongs to another theory is replaced by a fresh *alien constant*
   of the right sort, and the substitution is remembered. A protocol's term set
   becomes one pure problem per theory, sharing alien constants. This is already
   how the current engine treats a hash inside a polynomial: `hs("c", R, m)` is
   an atom in `Poly`.
2. **Saturate.** Run every theory's `deduce` on its pure problem. A theory that
   derives an alien constant publishes it, and the others rerun. Iterate to a
   fixpoint, charged to the goal's `WorkBudget`. Today's `know.rs::close` loop is
   this fixpoint with two theories hard-coded; it becomes the generic driver.
3. **Answer.** `Yes` from any theory wins. `No` is reported only when the
   fixpoint is reached, *every* participating theory answered `No`, and every
   participating theory declared completeness for its fragment. Any `Unknown`,
   any budget cut, any `BestEffort` participant, or a fixpoint that did not
   converge, gives `Unknown`.

Step 3 is sound for disjoint, subterm-convergent theories combined with the
group theory under the alien-constant abstraction (no shared equational
structure to transfer). It is **not** sound in general for a theory with its own
AC operator, so XOR is the exception in §2.4.

### 2.4 What the existing linear algebra needs

`linalg::{Echelon, Space}` and `algebra::Poly` are generic over
`crate::group::Field`, which carries `GROUP: GroupId`, an associated `Point`,
`Into<Fq>` and `from_elem` (`group/field.rs:274`). GF(2) cannot implement it.
Three changes, all mechanical and each its own PR:

1. **Split `Coeff` out of `Field`.** `Coeff` holds exactly what elimination needs
   — `Copy + Eq + Add + Sub + Mul + Neg + AddAssign + SubAssign + MulAssign +
   From<u64> + Sum`, `ZERO`, `ONE`, `invert` — and `Field: Coeff` keeps every
   existing bound working. `Echelon`, `Space`, `Poly`, `Mono` and the budget
   charges move to `Coeff`. No behaviour change; the existing
   `linalg_tests.rs` (1,434 lines) is the regression suite.
2. **`F2` as a `Coeff`.** One byte-sized type, `invert(1) = 1`, `invert(0) = 0`
   as `Fq::invert` already does. Rows stay `Vec<F2>` at first; a bitset row
   representation is an optimisation for later, gated on a measurement.
3. **A second space per run.** `Know` grows from one scalar space and one point
   space to a map from `(TheoryId, Sort)` to a space. `MAX_KNOW_CELLS` and
   `MAX_ATTACK_WORK` (`budget.rs`) are shared across all of them, so adding
   theories cannot increase the total work bound.

XOR needs no products, only the linear span of byte-string atoms, so it is one
`Echelon<F2>` whose columns are atoms of sort `Bytes(n)`. Mixing XOR with the
group theory (`x ⊕ H(k*G)` style constructions) is where purification stops being
complete: an alien constant can be xored into several equations, and the
combination result for AC theories plus a polynomial ring is not one we are
prepared to claim. The XOR theory therefore declares `Complete { linear-f2 }`
only when no group-sorted term flows into an XOR node in the goal's term set,
and `BestEffort` otherwise. Owner decision 4.

### 2.5 Pairings later

The pairing theory needs `Poly` over three sorts with a bilinear product
(`e(aP, bQ) = e(P, Q)^{ab}`), i.e. degree bookkeeping per source group, and
`search.rs` already declines messages that "would need bilinear scaling"
(`DerivOutcome::Stopped`). It ships as `BestEffort` (attacks only, never HOLDS)
whenever it is introduced, and a completeness fragment is a separate design.
WS20 20.c also waits on VM-side decision W1 for BN254.

---

### 2.6 As landed (M15.8): `mac`, `kdf`, `aead`, `psk`

`symmetric.rs` adds the three theories over WS20 part a's declarations (crate
README, *Primitives*). The engine keeps its shape: each operation is an atom
interned by its arguments, as a hash is, so purification (§2.3) is the existing
atom table; only `aead` has a destructor, and it is a new rule in `know.rs`.

- **Terms.** `M.mac(k, items..)` and `K.extract(salt, items..)` are one free
  function, HMAC-SHA-256 under the key: a `mac` and an `extract` with equal
  arguments are equal. `K.expand(prk, info)` is free and indexed by its output
  length (`E.Nonce` 12 bytes, every other type 32), named by the binding's
  annotation. `E.enc(k, n, ad, m)` is a constructor whose atom keeps `m`'s
  concrete value; `E.dec` evaluates through it (a ciphertext the run did not
  build, or one of another key, nonce, ad or plaintext sort, fails the step).
  A `psk` is drawn once per run and is long-term state of each role it names.
- **Concrete values.** `AttackOptions::schemes` supplies the real schemes
  (`Schemes`: HMAC-SHA-256, HKDF-Expand, ChaCha20-Poly1305 seal and open). The
  CLI passes `milkybar_proto::schemes::LangSchemes`, which runs the `lib/lang`
  modules that the code of a role calls on the reference interpreter (part a
  decision 5: the semantics live in `lib/lang` only, core has no crypto
  dependency), so a trace's bytes are the VM's and the replay compares them
  exactly. Items are framed `tag || LE32(len) || encoding` (proto README,
  *Primitives*). A key or nonce of the wrong length fails the step, as the
  code of a role cannot hold it. Without `schemes` (the core API and its
  tests) `eval` computes ideal stand-ins over the protocol's hash (a keystream
  and tag keyed by `(k, n)`, plaintext framed by its sort), which only give the
  closure values to confirm.
- **Deduction.** From a known `E.enc(k, n, ad, m)` whose `k`, `n` and `ad` are
  derivable, the closure learns `m`: a byte string becomes known, a scalar or
  point becomes a row of the linear span. `explain` says "decrypted from".
- **Completeness, statically** (`static_gap`, every secrecy goal of the
  protocol): the theory assumes what part a §3.3 says the analyzer enforces, and
  answers UNKNOWN where the text does not show it. A nonce that is not a fresh
  `random(E.Nonce)` of the block that encrypts with it once (nonce reuse is
  keystream reuse, which the theory does not model); one `kdf` expanding to two
  lengths (an HKDF output is a prefix of a longer one); an HMAC key that depends
  on a delivered value when two HMAC uses exist (the attacker may steer it onto
  another use's key).
- **Completeness, per run** (`run_gap`): the per-slot menu never builds a
  ciphertext or a tag, so a run where the attacker derives a key an honest role
  decrypts with, or checks a MAC with inside a step, before the run ends, is
  UNKNOWN. A tag checked only in a `verify` block cannot change a run.
- **Verdicts.** Secrecy is decided: HOLDS within the bounds above, naming the
  theories. Part a decision 6: a VIOLATED through these declarations stands
  only once it replays on the VM. With the real schemes the engine reports it
  and sets `AttackReport::replay_required`; the CLI then turns any VIOLATED whose
  replay is not `confirmed` (`--no-confirm-vm`, a skipped compile, a
  disagreeing or inconclusive replay) into UNKNOWN naming the attack and the
  replay's outcome. With the ideal stand-ins the engine itself reports UNKNOWN,
  naming the attack. Agreement and soundness HOLDS become UNKNOWN: the
  derivation search does not model the theories (it rejects the qualified
  calls, so it ends NotApplicable today). `milkybar run` and `build` run the
  declarations on the VM (WS20 part a M3/M4).
- **Tests.** `symmetric_tests.rs`, the examples in `examples/primitives/`
  (golden verdicts in `scripts/check-examples.sh`), and five false-HOLDS
  generator shapes: a known AEAD key, nonce reuse, an HKDF prefix, a steered
  HMAC key and a leaked MAC key.
- **Not done here.** ProVerif cross-check rows (§9; ProVerif was not available
  where this landed), `senc` (part a has no unauthenticated cipher), agreement
  with MACs, the `hash`/`sig`/`kem` declarations (M15.9). Since the schemes run
  on the interpreter, a primitives attack takes seconds rather than
  milliseconds; `LangSchemes` caches calls by their inputs. So that the cache
  hits, the menu walk of a protocol with primitives replays one random tape in
  every configuration. Each configuration alone sees the same distribution of
  draws as with fresh ones, but a coincidence between concrete values now
  holds in every configuration at once, so the search no longer retries it.
  The bound on such a coincidence is negligible only when every draw it
  involves is large. A protocol that feeds a call, an arithmetic operation or a
  comparison with a value under 128 bits (a short draw, or a short slice of a
  draw or a hash) gets no HOLDS: `low_entropy.rs` reports UNKNOWN and names the
  value, for every goal, on any network. Two such values coincide when the
  parts in which they differ coincide, so what counts is the width of those
  parts, not of the whole value: `d1 ++ w` and `d2 ++ w` coincide with the
  probability of `d1 == d2`. The guard compares every pair of values the
  protocol consumes and drops the whole draws they share, including through a
  derived or received value. A role-level draw or a `psk` is shared by every
  session, so it is also dropped when a value is compared with its copy in
  another session. Only a whole draw counts as shared; a slice never does.
  AEAD nonces are exempt, since their uniqueness is already an assumption of
  the `aead` theory.

### 2.7 As landed (M15.9): `sig`, `kem` and the probabilistic rule

`asym.rs` adds the two theories over WS20 part a's `sig` and `kem`
declarations, in the shape of §2.6: each operation is an atom interned by its
arguments, and the destructors are rules in `know.rs`.

- **Terms.** `S.pk(sk)` and `Q.pk(sk)` are one-way free functions.
  `S.sign(sk, items..)` is a constructor, deterministic as every listed scheme
  is; `S.verify(pk(sk), items.., sign(sk, items..)) = true` and nothing else
  verifies. The optional `msg` rule is on: the attacker reads the items of a
  signature it knows (the attacker-favourable choice). `Q.encaps(pk, r)` and
  `Q.key(pk, r)` are free functions; `Q.decaps(sk, c)` rewrites by
  `decaps(sk, encaps(pk(sk), r)) = key(pk(sk), r)`, or by implicit rejection to
  the free function `rej(sk, c)`. The attacker decapsulates a known
  `encaps(pk(sk), r)` once it derives `sk`; `explain` says "decapsulated from".
  Both KEM families have implicit rejection (DHKEM returns a key for every
  ciphertext but the low-order points, where it aborts the receiver), so the
  theory declares completeness for both.
- **The attacker's own keys and ciphertexts.** The per-slot menu's chosen value
  for a wire whose honest value is a public key is now `pk(sk')` for a fresh
  `sk'` the attacker holds, and for a KEM ciphertext an encapsulation under the
  attacker's coins to whichever key decapsulates it. Key substitution and
  ciphertext substitution are therefore searched, not assumed away; nothing
  changes for a protocol without these declarations.
- **Concrete values** are ideal stand-ins (part a §3.4): keyed random oracles
  over the protocol's hash, and tables of every key pair and encapsulation
  the run computed, which `verify` and `decaps` consult.
- **Completeness, statically.** Every `Q.encaps` takes coins drawn by
  `random(Q.Coins)` in its own block and used by no other encapsulation
  (ML-KEM's decapsulation recovers the coins, so reuse towards a key the
  attacker holds gives them away). When a step, not a `verify` block, checks
  `S.verify`, the declaration has one `S.sign` call site and signs no
  delivered value: the menu replays a signature only with its own session's
  items, so a second signing site or a signing oracle is UNKNOWN.
- **Completeness, per run.** A step that verifies under a key that is not an
  honest `S.pk(sk)`, or whose `sk` the attacker derives before the run ends, is
  UNKNOWN: the menu builds no signature. So is a decapsulation of a value that
  is neither a ciphertext of its declaration nor the attacker's.
- **Strength** (decision 6). `ed25519` and `bip340` are strongly unforgeable.
  `ecdsa_secp256k1` accepts `(r, n - s)`: its theory is best-effort and no
  goal of a protocol that declares it reaches HOLDS.
- **The probabilistic rule** (§6, decision 10). ML-KEM's decapsulation
  equation is probabilistic. A secrecy goal whose value is computed from an
  ML-KEM decapsulation, through its role's bindings and the wires feeding them,
  is UNKNOWN with the reason "the verdict would depend on a decryption-failure
  event"; any other goal is UNKNOWN when the protocol decapsulates with ML-KEM
  at all. A goal that does not use the equation (the encapsulator's key, the
  secret key itself) is decided; failure-boosting attacks on `sk` are outside
  the symbolic model, and the HOLDS line does not claim them.
- **Verdicts** as in §2.6: secrecy is decided, and agreement and soundness
  HOLDS become UNKNOWN. With the concrete schemes (`Schemes::asym`, WS20 part
  a M5a) Ed25519 and BIP-340 sign and verify the framed items with the VM's
  bytes, the ideal tables are bypassed, and a VIOLATED stands pending its VM
  replay when every declared `sig` and `kem` is one the VM runs
  (`ASYM_SCHEMES`; M5b adds DHKEM, whose attacker ciphertext is the
  encapsulation under the attacker's coins, which `key` maps back to, and
  whose refused decapsulation stops the role). The concrete schemes run
  only when every declared `sig` and `kem` is replayable. Any other VIOLATED
  becomes UNKNOWN naming the ideal-model attack and the declarations the VM
  does not run (ECDSA, ML-KEM), as does one whose derivation reads a signed
  message: the theory allows it, but neither scheme reveals the message.
- **Examples (M5a).** `signed_dh` and its BIP-340 twin run their scheme on the
  VM (UNKNOWN, UNKNOWN: Client keys by multiplying a delivered point, which
  the search does not cover); `unbound_dh` and its BIP-340 twin, whose
  signature does not cover the share, have a secrecy VIOLATED confirmed on the
  VM. With M5b, `kem_static` (Server.k), `kem_unsigned` (Client.k) and
  `signed_kem` (Server.k) move from UNKNOWN to their hand-derived VIOLATED,
  confirmed on the VM.
- **Tests.** `asym_tests.rs`; five examples in `examples/primitives/`
  (`kem_static`, its ML-KEM twin, `signed_kem`, its ECDSA twin, `kem_unsigned`);
  four false-HOLDS shapes: a forgeable signature (known signing key or a
  verification key from the wire), a signature that does not bind the key it
  vouches for, a known KEM secret key, and ML-KEM coin reuse.
- **Not done here.** `hash` declarations, agreement with signatures (the
  derivation search does not model the theories yet), ProVerif rows, and VM
  replay.

### 2.8 As landed (WS20 part b, M2): `bytes/1`

The byte-range theory of `crates/milkybar-core/README.md`, "Byte strings and
state", §2.3, in `bytes.rs`.

- **Terms.** A whole byte atom stays `Sym::Bytes(atom)`; every other byte
  string is `Sym::Cat(parts)`, its normal form: maximal parts, each bytes
  `lo..hi` of one atom or public literal bytes, adjacent ranges of one atom
  merged. `eval.rs` builds it from literals, `++` and slices on concrete
  values; the symbolic-only marker run does not (it has no atom widths), so
  an assert over byte strings is not algebraic there.
- **Deduction.** `Know` holds, besides whole atoms, the byte ranges of atoms
  the attacker observes (`Ranges`). A part is derivable when its atom is
  known or a held range covers it; an atom every byte of which is held is
  known whole, so a hash over it is recomputable. A derivation prints the
  parts and is confirmed by rebuilding the bytes from the atoms' values.
- **Completeness** holds when every byte atom is opaque, so partial
  knowledge of an atom says nothing of its other bytes. Draws, hash outputs
  and delivered values are. The AEAD, signature and KEM rules match whole
  atoms, so a protocol that builds byte strings and declares a primitive or
  a `psk` is not analysed: every goal is UNKNOWN.
- **Widths on delivery.** A delivered byte string of another width than its
  slot's aborts the receiver, in the engine, `runtime::replay`
  (`Value::transmit`, with the slot types of `analyzer::wire_types`) and the
  host (which drops the delivery). The menu's chosen value has the slot's
  width; a stopped sender's slot takes it from the protocol.
- **Verdicts.** Secrecy is decided. Its HOLDS is UNKNOWN when a role that
  receives a byte string also builds byte strings (a literal, `++` or a
  slice in its expressions, or a `knows` import from a role that does, or a
  global `verify`): the menu delivers byte strings whole (honest, replayed,
  fresh, flipped) and never delivers a literal or a value built from known
  parts, which such a role could compare with a literal or take apart at
  offsets where other values line up. Agreement and
  soundness HOLDS become UNKNOWN in a protocol that builds byte strings (the
  derivation search and the tag binding do not model them), except agreement
  on a passive network. Every VIOLATED replays on the VM.
- **Tests.** `bytes_tests.rs` (one per equation; partial, full and nested
  cover), `tests/bytes.rs`, and `examples/bytes/` (`halves` VIOLATED by
  assembly, `half_key` HOLDS under partial knowledge, `short_nonce` VIOLATED
  with a chosen 16-byte value, `split_key` UNKNOWN by the receive-and-build
  rule).

### 2.9 Persistent state (WS20 part b, M3): not analysed yet

`state.rs` reports why a protocol is outside the engine when it has a
`state` binding, a `set`, a `: Counter` binding, an ordering or `be_bytes`.
`attack_in` then makes every goal UNKNOWN before any search, as for §2.8's
primitives guard. The engine has no state terms, so it would replay each
session from the initial state and miss what one session leaves for the next.
M4 brings the state terms and the counter intervals.

## 3. Deduction and search with hashes in checks

The goal is narrow and testable: **a protocol whose verify block contains a hash
must be able to reach HOLDS**, with the same fail-closed discipline as today.

**Correction (2026-12-19).** An earlier draft of this section claimed that 13 of
the corpus's 14 advisory mismatches were blocked by a hash in a check. That was
inferred from the protocols' shape — they do hash in their checks — and not from
their notes. Reading every goal's note on all 96 files gives the real breakdown:

| Blocker | Goals | Which |
|---|---:|---|
| Cross-wire delivery coverage gap (`coverage.rs`): "X multiplies a delivered value by one the attacker cannot compute, and deliveries related across wires are not searched" | 9 | `dh_mac_hash` ×4, `kex_static_auth_fix_ok` ×4, `key_confusion_unknown_key_share` ×1 |
| Product-closure budget (the `MAX_PRODUCT_SINGLES` 14-row cap) | 1 | `replay_fs_verifier_nonce_ok` secrecy |
| **A hash in a check (this section)** | **1** | `replay_fs_verifier_nonce_ok` agreement |
| Multiple generators: derived terms gated to one anchor generator (`sim.rs derived_terms_allowed`); each generator is its own atom | 1 | `pedersen_opening` |
| "a verify assert is not an equality" | 1 | `multiple_generators_distinct` |
| Soundness, WS8 priority 2 | 1 | `or_proof` |

Current status of every row, and the decision for each blocker, is in §11
(close-out §1.7); the table above is the 2026-12-19 baseline.

So the acceptance list for this section is **two goals**, not thirteen:

```text
examples/heldout/q10_challenge_resp_auth.mb   agreement B accepts with A on {n}
examples/corpus/replay_fs_verifier_nonce_ok.mb  agreement Verifier accepts with Prover on {n, R, s}
```

Both report "derivation search not applied ...: in verify: hash_scalar appears in
a protocol expression" today. `q10` is a heldout goal, so deciding it is a STOP
for owner review before it lands, however well-argued the change.

The nine goals in the first row are the largest single block of undecided
corpus goals, and they are **not** this section's work: they need the delivery
menu to carry a value observed on one wire onto another, which is WS8 priority
1. They are tracked there, not here.

**The case for this section does not rest on that count.** Across `examples/`,
14 goals lose the derivation search entirely, because one unsupported call
anywhere in the protocol takes the *whole protocol* out of fragment: 12 for a
hash in a verify block (6 `hash`, 6 `hash_scalar`), 1 for an `inv` in a verify
block, and 1 for an `inv` in a step. Most of them are decided by other
means today — `bind.rs`'s tag rule, or an attack the menu finds — so the lost
search shows up as missing attack-finding power rather than as UNKNOWN. Since
hashing in a check is what most real protocols do, and since WS20's primitives
have no polynomial content at all, a per-goal fragment is a prerequisite for the
theories rather than a yield play.

### 3.1 Why `No` is sound for free hashes

For a convergent subterm theory — free symbols included — deduction is *local*:
if the attacker can derive `t` from knowledge `K`, it can do so using only
subterms of `K ∪ {t}` (the standard locality result behind ProVerif's and
Tamarin's deduction rules). Two consequences the design leans on:

- The saturation of §2.3 needs no constructor applications beyond the subterms
  already present, so the fixpoint is finite and `No` at the fixpoint is a proof,
  not a timeout.
- A hash atom whose argument list contains one underivable, non-public subterm
  that occurs nowhere else is underivable. This is precisely the hand-proof in
  `bind.rs`, now a theory rule rather than a syntactic special case.

The group theory keeps its own completeness argument (affine/degree-2 span with
the product closure, `know.rs:76 push_products` and `budget.rs`
`MAX_PRODUCT_SINGLES`). Hash atoms occurring inside polynomials are independent
indeterminates: that is the random-oracle abstraction, stated in the bounds line.

### 3.2 What changes in the code

- **`fragment.rs` becomes per-goal and per-theory.** `in_fragment(proto,
  verifier)` is replaced by `fragment_of(goal_terms) -> Result<FragmentId,
  Reason>`, computed from the goal's term set (its polynomials, its atoms, their
  `deps` closure), not from a syntactic walk of the whole protocol. A hash in an
  unrelated role stops mattering. The construct whitelist survives as the
  group theory's own fragment test, applied to the group-sorted part only.
- **`know.rs::close` becomes the generic fixpoint** of §2.3; today's hash rule
  (`know.rs:399`), inversion rule (`:422`) and quotient rule (`:474`) become the
  free, group and group theories' `deduce` steps respectively.
- **Acceptance solving keeps its linearity guard.** `eval.rs:30 marker_deps`
  records opaque atoms whose inputs involve a marker, and the solver refuses a
  condition that mixes them (`algebra.rs:294 marker_linear_poly`). With hashes
  admitted, an acceptance condition of the form `t == H(c, x)` where `c` is a
  marker is *not* linear in the attacker's choice, and must stay refused:
  inverting a hash is not an attacker capability. Nothing in this design relaxes
  it; §4.6's programmable oracle sidesteps it only to emit a note, never a
  verdict.
- **`bind.rs` is kept and re-derived.** During migration a HOLDS from the general
  rule that `bind.rs` does not also produce is a harness failure, and vice versa,
  mirroring WS18 §6 item 10. `bind.rs` is deleted only after a release.

### 3.3 Termination bounds

Every bound gives `UNKNOWN`, never a verdict. New constants go in `budget.rs`
next to the existing ones and are printed in the bounds line:

| Bound | Default | What it limits |
|---|---:|---|
| `MAX_THEORY_ROUNDS` | 16 | purify/saturate fixpoint rounds in §2.3 |
| `MAX_THEORY_NODES` | 200,000 | nodes in the store per goal |
| `MAX_DESTRUCTOR_DEPTH` | 8 | nested destructor applications in one recipe |
| `MAX_CONSTRUCTOR_DEPTH` | 2 | constructor applications *beyond* the subterm set (0 suffices for subterm theories; 2 is slack for `Unknown`-free reporting) |
| `MAX_THEORY_EQUATIONS` | 64 | rewrite rules per theory, so a user-declared primitive cannot be unbounded |
| `MAX_XOR_ROWS` | 2,048 | rows in the GF(2) echelon |

All of them are charged against the same per-goal `WorkBudget`
(`MAX_ATTACK_WORK / active goals`, `driver.rs:270`), so total work is unchanged.

---

## 4. Interleaving (15.a)

### 4.1 Session model

The loop at `sim.rs:499` is replaced by an explicit scheduler over **session
instances**. One instance is `(role, session index)` with its own environment and
a program counter over that role's ordered items (role block statements, sends,
receives, verify). The run state is:

```text
Schedule := [Event]
Event    := Step { inst, item }        // run one role-block statement or verify
          | Send { inst, slot }        // put a value on the wire
          | Deliver { slot, opt }      // attacker hands a value to the receiver
          | Corrupt { role, inst? }    // §5
```

Sequential composition is the schedule that emits every event of session 0,
then session 1, and so on; it must produce byte-identical `RunData` to today's,
which is the migration test (§6.4). M15.4 landed this: `schedule.rs` builds the
sequential `Event` list (`Step` per role block, `Send` + `Deliver` per wire
slot, `Verify` per session; no `Corrupt` yet), and `sim.rs`'s `Run` executes it
over per-session state, with sent values held in flight by slot until delivered. Interleaving relaxes two things, both of
which are what the attacks need:

- A send may be delivered at any later point, including into another session, so
  `Opt::Replay(j)` generalises from `j < session` to any *already observed* slot.
- A role instance may be suspended between items, so two instances of one role
  can be open at once and the attacker can choose which one receives next.

Long-term state stays shared and computed once; per-session state stays per
instance. WS20 20.f (counters, ratchets, persistent state) adds a third tier,
per-role state that survives a session, which the scheduler threads between
instances in schedule order. That tier is listed as a milestone, not designed
here.

### 4.2 Scheduling and partial-order reduction

The naive schedule count is the multinomial of per-session event counts: for the
corpus's common shape (4 steps, 3 sends, 2 sessions) it is `C(8,4) = 70`
schedules times the existing `4^3 · 5^3 = 8,000` delivery configurations, i.e.
560,000 runs where today there are 8,000. Three reductions, applied in this
order:

1. **Independence (classical POR).** Two events commute when they touch disjoint
   state: different instances, no shared wire slot, no shared long-term write.
   Only one representative of each equivalence class ("Mazurkiewicz trace") is
   explored, by a sleep-set/persistent-set walk. Local computation steps of one
   instance are merged into the send or verify that consumes them, which alone
   collapses the shape above from 70 schedules to the 6 interleavings of the
   three *observable* events per session.
2. **Delivery-driven scheduling.** Only an event the attacker can observe or
   influence — a send, a delivery, a verify, a corrupt — is a choice point. A
   role runs as far as it can until it needs a delivery. This is the standard
   "attacker-driven" reduction and it is sound because honest roles are
   deterministic given their deliveries and draws (the WS18 summaries make this
   explicit: entries are pure functions).
3. **Symmetry.** Sessions of one role with no distinguishing input are
   interchangeable, so schedules that differ only by a permutation of equal-role
   sessions are explored once. `declared.rs`'s collapse already relies on a
   related symmetry.

**As landed (M15.5).** `schedule::interleaved` takes the configuration's
reads-from map (which session's send each replayed delivery copies) and returns
one topological order of three kinds of edge: each role instance's events in
protocol order, each delivery after its own send, each copying delivery after
the send it copies. Instances share no state but the sent values (`Run::sent`),
so every schedule respecting those edges yields the same run up to the order of
fresh draws; the configuration *is* the Mazurkiewicz trace, and the menu walks
configurations, never raw schedules. Reductions 1 and 2 are that quotient;
reduction 3 (symmetry) is not applied. Lowest sequential position first makes
the order exactly `sequential` when every copy reads an earlier session, so an
interleaved run of a backward-only configuration is the sequential run.

Every configuration has a schedule: a copy reads the same position in another
session, and every edge strictly increases an event's position within its
session's layout (identical for all sessions), so no cycle exists. A miss is
therefore reported as an engine error, never skipped. `interleave_tests.rs`
holds the differential of §7.1 risk 4: on two sessions it runs every
order-preserving merge of the two sessions' events that realises each relay
configuration and requires the reduced schedule's outcome (acceptances and the
agreement verdict) from each.

A conservative but important rule: POR is applied to *exploration*, not to the
verdict. If the reduction's independence test is unsure about two events (a
shared alien constant, an unmodelled state write), they are treated as
dependent, which only costs time.

### 4.3 Budgets

Interleaving is **off by default**. `threat { ... }` grows one knob,
`interleave` (owner decision 5), and a protocol with `sessions > 1` and no
`interleave` is analysed exactly as today, with a note saying so. With
`interleave`:

| Bound | Default | Effect when hit |
|---|---:|---|
| `MAX_SCHEDULES` | 4,096 after POR | `UNKNOWN` for every undecided goal, with the count in the bounds line |
| `MAX_OPEN_INSTANCES` | 4 | refuse to suspend a fifth instance; `UNKNOWN` |
| `MAX_INTERLEAVED_SESSIONS` | 3 | above this, `UNKNOWN` rather than a partial exploration |
| per-protocol wall clock | 20 s | soft cap; on expiry undecided goals are `UNKNOWN` |
| `MAX_ATTACK_WORK` | unchanged | shared with everything else |

The existing `AttackOptions::budget` (20,000 configurations, `mod.rs:168`) keeps
its meaning and now bounds schedules × deliveries jointly.

**As landed (M15.5).** The menu gives every session `Honest`, `Replay(j)` for
each other session `j`, `Chosen`, `Offset` and `Identity`. When the whole menu
exceeds the budget, the walk first covers every relay-only configuration (each
delivery honest or a copy) if those fit in half the budget, then samples the
rest. `MAX_OPEN_INSTANCES` has no counterpart: a configuration's representative
never pays for suspending an instance, and the configuration budget bounds the
walk. There is no wall clock, so verdicts stay a function of the seed.
`MAX_INTERLEAVED_SESSIONS` (`budget.rs`) is 3. The derivation search, the
oracle, the secrecy constant deliveries and `delivery_facts` still run on the
sequential schedule; they only add attacks, but their misses are no evidence
once sessions interleave, so under `interleave` an agreement `HOLDS` becomes
`UNKNOWN`, secrecy ignores the masking fact, and a secrecy `HOLDS` above 3
sessions becomes `UNKNOWN`. Soundness keeps its proof rule, still under the
WS13.8 guard. `interleave` with one session or a passive network
changes nothing. A replay copies a session's wire as delivered if it already
was, else as sent; a value injected for an aborted sender is copied only once
delivered. `Declared` counts a copy of a wire later in the trace as tainted. When
`Declared` rejects a menu attack, the interleaved walk keeps searching for one
that holds under the declared counts, and settles the first rejected one only
if none does. Exhaustiveness is
reported as it is today (`driver.rs` `menu_bounds`, "(exhaustive)" vs "(random
sample)"); a sampled schedule space can never give HOLDS.

### 4.4 What interleaving buys

Three classes move from "outside the model" to "in reach", each with an
acceptance example:

- **Cross-session relay while a session is open.** A challenge taken from a live
  session and relayed into another, which today's backwards-replay ban forbids.
  Corpus `interleaving_dual_confirmation.mb` is the standing case (it is also the
  engine's most expensive file, 5.3 s).
- **Two live sessions of one role combined in one response**, the shape WS13.8
  guards.
- **Reflection into an unfinished session**, where the sender has not aborted yet
  — related to the delivery-order gap recorded in the header of
  `corpus/reflection_symmetric.mb`.

### 4.5 ROS-style attacks on MuSig/blind Schnorr: the honest answer

A ROS attack (Benhamouda–Lepoint–Loss–Orrù–Raykova; Drijvers et al. for two-round
MuSig) opens `ℓ` concurrent signing sessions, obtains `ℓ` commitments, and finds
coefficients `a_1..a_ℓ` and a message such that `Σ a_i c_i = c*` where `c* =
H(...)` is the challenge of a *forged* signature. Its two essential ingredients
are (a) concurrency and (b) *solving for a hash output*: finding inputs whose
hash satisfies an algebraic relation, by `O(2^{√})` Wagner-style search.

Ingredient (b) is not a Dolev-Yao capability. With a free hash, no symbolic
engine can find it — ProVerif and Tamarin cannot either. So:

- **Interleaving alone will not find ROS.** Promising otherwise would be
  dishonest, and reporting HOLDS after an interleaved search that cannot express
  ROS would be a false HOLDS.
- **What is detectable is the *precondition*, not the attack.** Split the ROS
  witness in two. The part the attacker really controls is the values it puts on
  the wire: in blind Schnorr the blinded challenges it sends to the signer, in
  two-round MuSig its own nonce contribution. The part it does not control is the
  oracle's output, `c*`: making `Σ a_i c_i = c*` hold needs the Wagner search,
  which is a computational capability outside the symbolic model. So the engine
  can decide the first part — "the `ℓ` concurrent acceptance conditions plus the
  forgery form a solvable linear system in the attacker's wire choices, with the
  challenge left free" — and cannot decide the second.
- **That is a vulnerability signal, not a demonstrated attack.** A solvable
  system means the scheme has the structure ROS exploits (a challenge that is a
  linear form the attacker can span). It does not mean the attacker can force the
  needed challenge value, so reporting it as a VIOLATED would risk a false VIOLATED,
  which plan rule 2 forbids as firmly as a false HOLDS.
- **Verdict class.** The finding is reported as **`UNKNOWN` carrying a
  `RosLinear { verifier, sessions, relation }` note**: "the challenge is a linear
  form the attacker can span over `n` concurrent sessions; a ROS-class forgery
  needs a hash relation (Wagner-style search, outside the symbolic model), so
  this is not decided". It does not set exit code 2, it never enters
  `--confirm-vm`, and it never becomes a HOLDS. The report prints the relation so
  a human can judge it.
- **Why `NoExtractor` is different.** `AttackClaim::NoExtractor` is a VIOLATED
  today, under a programmed oracle (`eval.rs:291`, `sim.rs:542`), because it is a
  statement about the *proof structure* of a `soundness` goal — no extractor
  exists for the rewound owner — and not a claim that an attacker reaches a
  state. A secrecy or agreement claim cannot borrow that licence.
- **If milestone M15.6 cannot produce a concrete witness** — and on this design's
  own reasoning it cannot, for blind Schnorr or two-round MuSig — the answer is to
  report them out of reach: those shapes keep the WS13.8 UNKNOWN, with the reason
  naming ROS and, where it applies, the `RosLinear` relation. That outcome is
  acceptable; a HOLDS there is not, and nor is a VIOLATED.

### 4.6 Programmable-oracle mode is a proof abstraction, not an attacker

Letting a `hash_scalar` node become a fresh attacker-known scalar
(`eval.rs:291`, as `sim.rs:542` already does while rewinding) gives the
*reduction's* power to program oracle answers, which a real attacker does not
have: it may query the oracle, not choose its outputs. The mode is therefore
labelled as an analysis abstraction and fenced in:

- It is selected explicitly — `threat { rom programmable; }` — and the setting is
  printed in every bounds line of that run, so no verdict from it can be read as
  an ordinary Dolev-Yao result.
- **It never produces a HOLDS and never produces a VIOLATED.** Its only output is
  a note class (`RosLinear`, and any later sibling) attached to an `UNKNOWN`
  verdict. The exit code of such a run is 3, not 2.
- A note from it is never confirmed on the VM, so it cannot reach
  `--confirm-vm`'s "not reproduced" exit 4 path.
- Its findings therefore need no ground-truth column: the expectation files see
  `UNKNOWN`, which is what they already express. New examples (decision 7) are
  still wanted so the notes have regression tests.

The one pre-existing use of the programmed oracle, `NoExtractor`, keeps its
current VIOLATED status for the reason in §4.5 and is not widened.

**What M15.6 landed (narrowed, owner decision 2026-12-19).** The scope is
defensive: no ROS relation is solved and no forgery is built. `threat { rom
programmable; }` parses and is printed in the threat line; under it every HOLDS
becomes UNKNOWN, and each agreement or soundness goal left UNKNOWN on a shape
the WS13.8 guard matches carries a `RosLinear:` note naming the concurrent-session
risk and pointing here (`concurrency::ros_note`). The note prints no linear
relation yet. The oracle is not programmed: verdicts still come from the ordinary
search, so a VIOLATED it finds (and the VM confirms) stands. Without the setting
the output is unchanged. `examples/concurrent/` holds interleaved twins of the
blind Schnorr and two-round MuSig goals examples, checked against
`examples/concurrent/expected.txt` by `scripts/check-examples.sh`, which also
fails on any HOLDS there.

### 4.7 When the WS13.8 guard lifts

The guard refuses HOLDS for aggregated-nonce, blind/unblind and multi-session
response shapes. It lifts **per shape**, each with a test, and only when all
three hold for that shape:

1. interleaved scheduling covers it (the schedule space includes the concurrent
   witness), and the exploration was exhaustive, not sampled;
2. the goal's terms lie in a fragment every participating theory declares
   complete;
3. the programmable-oracle run for the same goal produced no `RosLinear` note.
   A note means the challenge is a linear form the attacker can span, which is
   the structure ROS exploits, so the verdict stays `UNKNOWN` with that note
   rather than becoming `HOLDS`.

In practice: blind Schnorr and two-round MuSig keep their UNKNOWN (condition 3
fails by design). Three-round MuSig2-style shapes with binding commitments, and
multi-session confirmation protocols, can reach HOLDS once interleaving is
exhaustive for them. Every change to a heldout verdict remains a STOP for owner
review, as WS13.8 requires.

**As landed (M15.12, first shape: aggregated nonces).** The driver lifts the
guard when every shape `concurrency::shapes` finds is an aggregate (`R1 + R2`)
and all of these hold: `interleave` with at most `MAX_INTERLEAVED_SESSIONS`
sessions and an exhaustive menu (condition 1); no `mac`/`kdf`/`aead`/`psk`/
`sig`/`kem` declaration, so only the group and free-hash theories take part,
and no corruption or leak, timed or not (condition 2, kept coarse); and
`concurrency::ros_risk` finds nothing (condition 3). That check stands in for
the programmable-oracle run: ROS needs an input the attacker picks after
seeing a session's nonce to reach the coefficient of the signer's secret, so
for every response a role sends, each term carrying its secret or a draw may
depend (through hashes and its own bindings) only on values received before
the role first sent a value carrying one of those draws, or on a later value
bound by an earlier step assert `hash(.., v, ..) == t` with `t` received
before that reveal. A name the check cannot place is a risk. A lifted HOLDS
says so in its reason; a guarded one is unchanged, and so are the `RosLinear`
notes. Only soundness can reach HOLDS here: under `interleave` an agreement
HOLDS is already `UNKNOWN` (§4.3), and `rom programmable` still never gives
HOLDS.

- `examples/concurrent/nonce_fold.mb` is the acceptance case: B signs with no
  input, A folds B's checked nonce point into its own commitment, and A's
  special-soundness HOLDS on B's key survives two interleaved sessions.
- Two-round MuSig and blind Schnorr fail condition 3 (the signer's challenge
  `c` arrives after its nonce), as designed, and keep their UNKNOWN.
- Three-round MuSig with nonce commitments passes condition 3 (a unit test),
  but stays guarded: its six wire slots per session give a sampled menu under
  the default budget, so condition 1 fails.
- `goals/half_aggregate.mb` passes condition 3 but is sequential, so it stays
  guarded.
- No verdict on `examples/heldout` or `examples/corpus` moves: the guard
  fires on none of their goals.

**As landed (M15.12, remaining shapes: summed responses and unblinding).** The
same conditions now lift the guard for every shape `concurrency::shapes`
finds, so the per-kind filter is gone. Nothing new was needed for condition 3:
`ros_risk` already checks each signer's response, whatever role later sums or
offsets it, and the role that does so holds no secret in that value, so it is
not a signer. The acceptance cases:

- `examples/concurrent/response_sum.mb`: S answers two challenges, each over
  its key and its own nonce point, and V sums the responses. V's
  special-soundness HOLDS on S's key survives two interleaved sessions.
- `examples/concurrent/unblind_offset.mb`: U sends S a point of its draw
  `alpha`, S signs with a challenge it picks itself, and U offsets the
  response by `alpha`. U's HOLDS survives the same.
- Blind Schnorr still fails condition 3 and keeps its UNKNOWN, as do both
  examples with three sessions (sampled menu) or without `interleave`.
- Condition 1 is the binding limit. Five menu options per slot at two
  sessions make the menu exhaustive only up to three wire slots per session
  under the default budget, so most realistic protocols with these shapes
  (three-round MuSig, batch verification with both signatures checked) stay
  guarded. Lifting that limit for proof-rule HOLDS, whose argument does not
  rest on the menu, is an open owner question (#282).
- The unblinding example's challenge leaves out `A`. With `A` hashed in, the
  special-soundness rule declines before the guard applies (the rewound
  session is not accepted), so that goal is UNKNOWN for a reason unrelated to
  concurrency.

---

## 5. Time-based corruption (15.b)

### 5.1 Corrupt events in a trace

`Corrupt { role, inst }` becomes a schedule event. When it fires, the attacker
gains that role's long-term state and, if `inst` is given, that instance's
session state at that point. Knowledge is then **time-indexed**: the existing
`build_knowledge_until(run, spec, before, budget)` (`know.rs:618`) already slices
knowledge at a global slot; the change is to make the slice the normal path
rather than a special case, and to stop granting leaks and forward compromise
from slot zero (`know.rs:641`). A corrupt event contributes only the values the
role held *at that event*, which the scheduler knows exactly.

Soundness note: granting knowledge earlier than it is due over-approximates the
attacker and risks a **false VIOLATED**, not a false HOLDS. Today that risk is
contained because `search.rs:560` takes a timed leak out of fragment and because
every VIOLATED is confirmed concretely. Timed corruption must keep that: an attack
whose claim depends on a corrupt event is replayed with the corruption applied at
the same point, or it is `UNKNOWN`.

### 5.2 Goals

Two goal kinds, both expressible once corruption has a time:

- **Forward secrecy**: `goal secrecy A.k forward after step s` — `A.k` stays
  secret against an attacker that corrupts every role *after* `s`. Today's
  `forward` flag (`GoalKind::Secrecy { forward }`) is the untimed version; the
  timed one subsumes it, and the bare `forward` keeps meaning "corrupt at the end
  of the run".
- **Post-compromise security**: `goal secrecy A.k healing after step s` — `A.k`
  (drawn after `s`) stays secret although the attacker corrupted `A` *before*
  `s`, provided an honest exchange happened in between. The engine checks it as
  secrecy under a knowledge view that includes the corruption and then requires
  the goal's term to be underivable with the post-`s` draws treated as fresh.

### 5.3 Syntax

Minimal, and it extends forms the parser already has:

```text
threat {
    sessions A = 2, B = 2;
    network active;
    corrupt B after step confirm;      // new: `after step <name>`, as `leak` has
    leak A.k after step confirm;       // already parsed; now honoured
    interleave;                        // §4.3
    rom programmable;                  // §4.6
}

goal secrecy A.k forward after step confirm;
goal secrecy A.k healing after step rekey;
```

`corrupt B` without `after` keeps today's meaning (corrupt from the start), and
`driver.rs:250–261` keeps declining goals whose own role is corrupt from the
start. A timed corrupt makes those goals meaningful again, which is the point.

Analyzer work: unknown step names in `after step` become errors (the WS13.2
pattern, PR #176), and `forward after` on a value with no post-`s` draw warns.

### 5.4 As landed (M15.7)

`timed.rs` places each compromise at one global slot, and `know.rs` honours it.

- **When.** "After step `s`" is the moment step `s` first completes: after
  session 0's step `s` on the sequential schedule, so the attacker may use what
  it learns for the delivery at slot `cut(s)` (the sends of steps `..=s`) and
  later. `corrupt R, S after step s;` corrupts several roles at once.
- **What.** A corruption reveals what the role holds then: its long-term state
  and the session-0 values it bound or received in steps `..=s`. A name bound
  both by `s` and later is left out (the run keeps only its final value) and
  the corruption is marked inexact. A timed leak exposes the variable from
  `cut(s)` on, so every instance reaches the end-of-run knowledge, as an untimed
  leak does. `forward after step s` reveals every role's long-term state (never
  session state) at `cut(s)`; `healing after step s` corrupts the owner at
  `cut(s)` and keeps every later delivery honest, the honest exchange of §5.2.
  A healing target already bound by `s`, and an unknown step, are errors in
  `check` and `scan`.
- **Knowledge.** `KnowledgeSpec::timed` carries the grants. The timed view
  (`build_knowledge_until(Some(t))`) adds a grant's long-term values once its
  slot precedes `t`, so the derivation search and the oracle use them only from
  then on (a timed leak is no longer out of the search's time model, though any
  leak or corruption still takes agreement out of `in_fragment`); the untimed
  view adds everything. `timed_tests.rs` checks `knowledge(∞) ⊇ knowledge(t+1)
  ⊇ knowledge(t)` with every grant in play over honest and attacked runs (risk
  6), and that a corruption after the last step of one session derives exactly
  what an untimed `corrupt` does.
- **Verdicts.** Secrecy is judged on the end-of-run knowledge, which a later
  corruption cannot shrink, and every delivery the menu tries is one the
  attacker makes without the compromised values; so an explored run is a run of
  the timed model, and every VIOLATED replays on the VM as before (the corruption
  only adds knowledge, never a delivery). What the search never tries is a
  delivery forged *with* compromised keys, so a secrecy HOLDS becomes UNKNOWN
  whenever an attacker-chosen delivery can follow a corruption (`corrupt ..
  after step` or `forward after step` on an active network with a later send,
  before any healing point), under `interleave` (times are placed on the
  sequential schedule), or when the revealed state is inexact. A `healing` goal
  under `interleave` is UNKNOWN outright. Agreement and soundness goals whose
  verifier or peer is corrupted after a step are VACUOUS: every `verify` block
  runs after the last step, so the corruption precedes acceptance. Not done
  here: the `forward after` no-post-`s`-draw warning.

---

## 6. Probabilistic failure (15.c)

Lattice KEMs and signatures fail with small probability (decryption failure,
rejection sampling). The engine has no probability and will not grow one here.
The rule is one line in the theory table and one in the driver:

- A theory may mark an equation `probabilistic`. `kem.ml-kem-768/1`'s decapsulation
  equation is marked; so is any scheme declared with a failure bound.
- A goal whose derivation or whose acceptance condition **uses** a probabilistic
  equation is reported `UNKNOWN` with the reason "the verdict would depend on a
  decryption-failure event, which is not modelled". It is never HOLDS and never
  VIOLATED.
- Attacks that do *not* traverse a probabilistic equation are unaffected.

That keeps ML-KEM protocols analysable for everything except failure-boosting
attacks, and says so.

---

## 7. Soundness

### 7.1 New ways a false HOLDS could arise, and what closes each

| # | New risk | What closes it |
|---|---|---|
| 1 | A theory answers `No` outside the fragment where `No` is sound | `Answer::No` carries a `FragmentId`; the driver's HOLDS gate requires each participating theory to declare completeness *for the fragment the goal's terms actually lie in*. Unit test per theory: a term outside the fragment yields `Unknown`. |
| 2 | A missing equation (implicit KEM rejection, malleable signature, length extension) lets the implementation satisfy a relation the theory omits, so the attacker's `No` is wrong | Only reviewed primitives may declare completeness; everything else is `BestEffort`. WS18 §4.4's per-call dynamic check compares the declared normal form with the bytecode's bytes on every lifted call, which catches an implementation that breaks a declared equation. A scheme without strong unforgeability declares `BestEffort` (decision 6). |
| 3 | Combination: purification loses an inference across theories (the XOR + group case) | §2.4's rule — XOR declares completeness only with no group-sorted input; otherwise `BestEffort`. A fixpoint that did not converge within `MAX_THEORY_ROUNDS` is `Unknown`. |
| 4 | Interleaving explores fewer schedules than it claims (a POR bug drops the witness) | POR independence is conservative (unsure ⇒ dependent); a sampled or capped schedule space can never give HOLDS; and a differential test runs the unreduced schedule space on small protocols (≤ 2 sessions, ≤ 4 events each) and requires identical verdicts. |
| 5 | A HOLDS from the sequential model is kept while the interleaved search was cut | Verdicts are per *(goal, model)*: when `interleave` is on, a sequential-only HOLDS is downgraded to `UNKNOWN` unless the interleaved space was exhaustive. |
| 6 | Timed corruption grants too little knowledge (the mirror of §5.1) and so hides a derivation | The timed view must be a superset of the untimed view restricted to the prefix; a property test asserts `knowledge(before = ∞) ⊇ knowledge(before = t)` for every `t`, and that corruption at the end equals today's untimed corruption. |
| 7 | Post-compromise goals treat post-`s` draws as fresh when the attacker influenced them | The healing check requires the draws to be honest (`random` in a non-corrupt instance) in the explored run; an attacker-influenced draw makes the goal `UNKNOWN`. |
| 8 | A probabilistic equation silently supports a HOLDS | §6's rule, enforced where the recipe is assembled: any probabilistic step taints the whole answer to `Unknown`. |
| 9 | New budgets quietly decide a goal | Every bound in §3.3 and §4.3 sets a note and forces `UNKNOWN`, following `driver.rs:900–1050`; the bounds line prints every one that was hit. `milkybar-record` writes them into certificates as `attack_work_total` does today. |
| 10 | The rewritten `fragment.rs`/`bind.rs` rules match more loosely than the hand-proved ones | During migration, a HOLDS from the general rule that `bind.rs` does not also produce (or the reverse) is a harness failure; `bind.rs` is removed only one release after the general rule ships. |

Fail-closed by default stays literal: a theory with no `complete_for`
implementation returns `BestEffort`, a sort with no theory is `Unknown`, and an
unrecognised primitive name is a `check` error rather than a silent free symbol.

**And the new way a false VIOLATED could arise**, which matters just as much under
plan rule 2: a model that gives the attacker more than it has. Two sources, both
closed above. Timed corruption applied too early (§5.1) is closed by replaying
the attack with the corruption at the same point, or reporting `UNKNOWN`. The
programmable-oracle abstraction (§4.6) is closed by construction: it emits notes
on `UNKNOWN` verdicts and cannot emit a VIOLATED, because programming the
oracle's answers is a reduction's power and not an attacker's.

### 7.2 The verdict gate

Same shape as WS18 §7, so one gate serves both:

- **0 false HOLDS and 0 false VIOLATED on `examples/heldout` and
  `examples/corpus`**, enforced by `scripts/check-heldout.sh` and
  `scripts/check-corpus.sh --soundness-only` in CI, which is already a required
  job.
- No goal is weaker than before. Measured on 193da210: `check-heldout.sh` reports
  34 goals, 33 agree, 1 open UNKNOWN, 0 failures; `check-corpus.sh
  --soundness-only` reports 0 false HOLDS, 0 false VIOLATED and 14 advisory
  mismatches. Neither open count may rise.
- Every newly decided goal has a unit test naming the theory and the fragment
  that decided it.
- Any change to a heldout verdict is a STOP for owner review (WS13.8's rule,
  kept).
- `--confirm-vm` still replays every VIOLATED, except the `NoExtractor` class.
  The programmable-oracle mode produces no VIOLATED at all (§4.6), so nothing from
  it reaches the replay.

#### As landed (M15.11): the harness, with one engine

`scripts/check-engines.sh` is the harness WS18 §7 names, built ahead of the VM
engine it is for. It runs `milkybar scan` at a fixed seed on every protocol
under `examples/` except `lang` and `unified`, once with a reference engine and
once with a candidate, and classifies each goal. A CI job (`engines` in `ci.yml`) runs it with
`--soundness-only --time` and puts the output in the job summary.

- **The candidate, until WS18 M8–M11.** The only other engine today is the AST
  engine with the schedule flipped: `interleave;` added to a sequential
  multi-session threat block, or removed from an interleaved one, on the same
  line so goal lines match. The interleaved attacker includes the sequential
  one, so a sequential VIOLATED against an interleaved HOLDS is a `CONFLICT` (a
  P0); a VIOLATED only the interleaved schedule finds, an interleaved `UNKNOWN`
  where the sequential run decided (the §4.3 agreement rule) and the reverse
  are classified but pass. Single-session and passive-network protocols run the
  reference only. A flip that does not change the model line, a goal only one
  run reports, an engine error or a VIOLATED the VM does not reproduce fails the
  job; a VIOLATED with no VM confirmation fails it outside `--soundness-only`.
  WS18 M11 adds the VM column to the same rows (below).
- **The VM column (WS18 M11).** When the binary has `scan --engine` (WS18
  M11's CLI engine column; `MILKYBAR_VM_ENGINE=0` turns it off), every
  protocol also runs with `--engine vm`, the attack engine over the symbolic
  VM's entry summaries, at the same seed. Each goal is classified against the
  AST reference: `VM-CONFLICT` (one engine VIOLATED, the other HOLDS or VACUOUS:
  a P0 that fails the job, as does a goal only one engine reports),
  `VM-WEAKER` (AST decided, VM undecided: a summary gap or a rule the VM
  source does not conclude), `VM-STRONGER`, `VM-DIFFER` or `same`, with one
  summary row per example set. A VM VIOLATED must be confirmed by its replay
  like the reference's. Under `--time` the VM engine's total is printed beside
  the AST reference's, against WS18 §7's 1.5x gate, which is reported and not
  enforced until the default flips (WS18 M12). Without `--engine` the column
  prints as blocked.
- **Rows for theories and schedules.** Every goal is labelled with its
  protocol's theories (`group`, plus `hash`, `mac`, `kdf`, `aead`, `psk`,
  `sig`, `kem` from its declarations) and its written schedule; the summary
  has one row per theory and per schedule, and a census of the reference
  verdicts by theory. There is no `xor` row: 20.b has no surface yet (M15.10).
- **`--time`** prints the §8.1 table (runs, total, median, p90, max) per set
  for each schedule, and every run over the §8.2 budgets, without failing.

**The gate run**, on 67af89ac's tree (ws15-m10) plus this harness:
`check-heldout.sh` 34 goals, 34 agree, 0 open, 0 failures (both open counts
of the 193da210 baseline fell: q10 is decided since M15.3b);
`check-corpus.sh --soundness-only` 0 false HOLDS, 0 false VIOLATED, 0
unreproduced, 13 advisory mismatches; `check-examples.sh` clean. The harness
reports 274 goals, 0 conflicts, 0 engine errors, 0 unconfirmed VIOLATED verdicts. Of
the 45 goals on 18 multi-session files that ran both schedules, 43 agree and 2
are interleaved-weaker: `goals/schnorr.mb` `secrecy Prover.x` (HOLDS → UNKNOWN,
the scalar product closure hits its budget once relays are in the menu) and
`corpus/replay_fs_verifier_nonce_ok.mb`'s agreement (HOLDS → UNKNOWN, the §4.3
rule). No interleaving-only VIOLATED appears in these sets.

| Theory | Goals | HOLDS | VIOLATED | UNKNOWN | other | both schedules: same / weaker |
|---|---:|---:|---:|---:|---:|---:|
| group | 274 | 116 | 101 | 49 | 8 | 43 / 2 |
| hash | 156 | 73 | 54 | 26 | 3 | 22 / 1 |
| mac | 8 | 2 | 0 | 6 | 0 | — |
| kdf | 8 | 2 | 0 | 6 | 0 | — |
| aead | 15 | 5 | 0 | 10 | 0 | 3 / 0 |
| psk | 15 | 5 | 0 | 10 | 0 | 3 / 0 |
| sig | 6 | 2 | 0 | 4 | 0 | 6 / 0 |
| kem | 14 | 7 | 0 | 7 | 0 | 14 / 0 |

**Wall clock is not settled here.** The run above was taken with a load
average of 60–130 on 18 cores from other jobs, so its times are upper bounds:
127 sequential runs in 177 s (corpus 102 s, against 51.7 s unloaded in §8.1,
which also predates the default VM replay), and the 18 flipped runs in 156 s.
Four runs printed `OVER-BUDGET`: the interleaved flips of
`corpus/reflection_symmetric.mb` (38 s; 103 s in an earlier, more loaded run)
and `corpus/replay_fs_verifier_nonce_ok.mb` (54 s), `concurrent/musig_2of2.mb`
as written (21 s) and its sequential flip (30.5 s). None of these is a default
configuration except `musig_2of2`; the §8.2 budget is the CI runner's to
measure, which the `engines` job's summary now records.

### 7.3 Differential tests against ProVerif and Tamarin

CI already has `.github/workflows/crosscheck.yml`: an advisory, non-required
ProVerif 2.05 job pinned by sha256, running `scripts/crosscheck.sh` on
`examples/crosscheck` and failing loudly on a non-gap Milkybar-HOLDS vs
ProVerif-VIOLATED contradiction. WS15 extends it rather than adding anything new:

- **ProVerif, extended.** The new theories map almost directly onto ProVerif's
  `fun`/`reduc` declarations: hash as a free `fun`, `senc`/`adec`/`sign`/`verify`
  as its standard destructors, KEM as a pair of equations, XOR left out (ProVerif
  handles it poorly). The translator gains one case per theory, and a protocol
  using a theory the translator cannot express is skipped with a recorded reason,
  not silently dropped.
- **Tamarin, new and advisory.** Tamarin is the better oracle for the WS15
  features ProVerif cannot express: interleaving is native to its multiset
  rewriting, `Reveal`/`Corrupt` facts give time-indexed corruption, and XOR has
  built-in support. Proposal: a second advisory workflow,
  `.github/workflows/crosscheck-tamarin.yml`, pinned by version and hash exactly
  as the ProVerif job is, covering the interleaving and forward-secrecy corpus
  only, and non-required (it needs Maude and can be slow). Milestone M15.10;
  owner decision 8 covers whether to add a second external tool at all.
- **Contradiction policy.** Unchanged: a Milkybar HOLDS against an external
  VIOLATED is a P0; the reverse is a gap note.

#### As landed (M15.10): the Tamarin job

`.github/workflows/crosscheck-tamarin.yml` runs `scripts/crosscheck-tamarin.sh`
nightly and on demand, advisory and non-required, with Tamarin 1.12.0 pinned by
release URL and sha256 (Maude from the runner's package index). Rows come from
`examples/crosscheck/manifest-tamarin.tsv`; the record is
`examples/crosscheck/results-tamarin.md`.

- **Scope**, as decision 8 set it: the timed-corruption examples
  (`examples/timed/forward_secrecy.mb`, `healing.mb`, `corrupt_after.mb`), the
  `forward` goal of `examples/corpus/dh_static_key.mb`, and the cross-session
  splice of `examples/corpus/interleaving_dual_confirmation.mb` — 13 goals over
  5 models. Everything skipped is listed with its reason in the record, the ROS
  examples among them (§4.5 is outside Tamarin's model too).
- **How the threat model is encoded.** Role values are drawn once by a `Setup`
  rule under a `once` restriction, matching "long-term values drawn once and
  shared by every session"; `knows` is a persistent fact the adversary cannot
  replace; `network passive` is an authentic channel fact whose value is also
  published through `Out`; a timed corruption reveals exactly the state
  Milkybar reveals at that step, and the `forward` lemmas carry the `#r < #i`
  ordering rather than assuming the reveal away.
- **A third model class.** Besides ProVerif's `faithful`/`proxy`/`gap`, a row
  can be `superset`: Tamarin's adversary is strictly stronger than the declared
  threat model (unbounded sessions against `sessions Alice = 2`, a compromise
  available at any point after the step Milkybar fixes). A Milkybar HOLDS
  against a Tamarin VIOLATED is a P0 on a `faithful` row and a printed warning on
  a `superset` one — the stronger model's trace has to be read first. The
  false-HOLDS check against ground truth is unconditional.
- **A model Tamarin cannot analyse fails the job** (exit 2), as does a missing
  lemma or goal name; a timeout or an incomplete analysis is an UNKNOWN row.
- **Not done here.** The models have not been run: the environment where
  M15.10 landed had no Tamarin and no Maude, and installing them was refused by
  a permission check. Every Tamarin verdict in the record is a hand-derived
  expectation, the Milkybar column is live, and the drift gate stays off until
  a real run's table is recorded. The first nightly run is the first evidence
  and may be red on a model that does not parse.

---

## 8. Performance

### 8.1 Today's cost, measured

`origin/main` 193da210, release build, Apple M5 Pro, one fixed seed, per-file
wall clock of `milkybar scan <file> --seed 0x11..11` (which includes process
start, parse and `check`, about 30 ms of the floor):

| Set | Files | Total | Median | p90 | Max |
|---|---:|---:|---:|---:|---:|
| `examples/corpus` | 57 | 51.7 s | 36 ms | 0.55 s | 23.7 s (`reflection_symmetric.mb`) |
| `examples/heldout` | 30 | 1.9 s | 24 ms | 0.10 s | 0.74 s (`q10_challenge_resp_auth.mb`) |
| `examples/goals` | 9 | 20.4 s | 36 ms | 20.1 s | 20.1 s (`schnorr.mb`) |
| **all three** | **96** | **74.0 s** | **36 ms** | **0.54 s** | **23.7 s** |

79 of 96 files finish under 100 ms; four files are 91% of the total. This agrees
with WS18 §1.3, which counted 59,782 symbolic runs for all of `examples/` in 53 s
on one thread, with the same four files dominating.

Session scaling, measured on `reflection_symmetric.mb` with only the `sessions`
count edited (copies in a scratch directory, nothing in the repo):

| Sessions | Wall | Verdicts |
|---:|---:|---|
| 1 | 0.44 s | 3 HOLDS, 2 VIOLATED |
| 2 | 32.6 s | 3 HOLDS, 1 VIOLATED |
| 3 | 59.7 s | 2 VIOLATED, 6 UNKNOWN (budget exhausted) |

So the configuration budget already binds at three sessions, and the cost per
added session is roughly two orders of magnitude. Interleaving multiplies the
schedule space on top of that: 70 raw schedules for this shape, and 6 after the
POR of §4.2 — hence the hard caps rather than an open-ended search.

Reproduce with:

```sh
cargo build --release --locked
for f in examples/corpus/*.mb examples/heldout/*.mb examples/goals/*.mb; do
    s=$(python3 -c 'import time;print(time.time())')
    target/release/milkybar scan "$f" --seed "0x$(printf '11%.0s' $(seq 32))" >/dev/null 2>&1
    python3 -c "import time;print('$f', round((time.time()-$s)*1000))"
done
```

### 8.2 Budgets this design accepts

- **Theories, no interleaving: ≤ 1.2× today's total** on corpus + heldout +
  goals (74.0 s → at most 89 s). The new work is one generic fixpoint in place of
  three hard-coded rules plus extra echelons that are empty for group-only
  protocols.
- **Per-file ceiling of 30 s** at the default threat settings, which today's worst
  file (23.7 s) already approaches; a file crossing it reports `UNKNOWN` for
  undecided goals rather than running longer. This caps the worst case that CI
  can see.
- **`interleave` on: ≤ 20 s per protocol**, soft cap, `UNKNOWN` on expiry; and no
  more than 4,096 schedules after POR. CI exercises interleaving on a small
  dedicated set, not on the whole corpus, so the required jobs stay inside their
  current runtime.
- **A performance regression is a blocker for the milestone that caused it.**
  `scripts/check-corpus.sh` gains an optional `--time` mode printing the per-file
  table above, so a regression is visible in the job summary. As landed (M15.11),
  the mode is `scripts/check-engines.sh --time` instead, one harness rather than
  two (§7.2 *As landed*); it prints every run over these budgets and does not
  fail on one.

---

## 9. Milestones, mapped onto WS18 M6–M12

Each is one small PR (a few are a short series), with tests, from `main`. The
mapping column names the WS18 milestone each one must land with or after, so the
AST engine and the VM engine stay in step.

| # | Milestone | WS18 | Notes |
|---|---|---|---|
| M15.0 | **This design.** | M0 | No code. |
| M15.1 | **`Coeff` split** (§2.4 item 1): `Coeff` extracted from `Field`; `Poly`, `Mono`, `Echelon`, `Space` generic over it. | — | Pure refactor, no verdict change; `linalg_tests.rs` is the gate. |
| M15.2 | **`Theory` trait and the group theory** (§2.1): the trait, `Answer`, `Completeness`, and today's rules wrapped as `group.<curve>/1`, still the only implementation. | **M9** | WS18 decision 11 puts the trait and `Sym::App` at M9; this is that PR on the AST side. |
| M15.3a | **Hashes inside the fragment** (§3): a tagged `hash`/`hash_scalar` is an opaque atom the whitelist admits, so one hash no longer switches the derivation search off for the whole protocol. The two verdict rules that keyed off "the whitelist refused this protocol" — the `oracle.rs` attack finder and the `bind.rs` tag-binding HOLDS — key off `DerivState::covered()` instead. Every `hash_scalar` the attacker can compute joins the solver's span from the first slot at which the timed closure derives it, even when it is also a later wire, so the span still over-approximates the attacker now that hashes reach the search. A hash the closure does not derive stays out only when `GroupTheory::complete_for_target` accepts it, and a candidate that uses a computed hash cannot be replayed, so it is never confirmed and ends `UNKNOWN`, never `HOLDS`. | M9 | Landed. No verdict change on any of the 96 files; the search now reaches 13 goals it used to refuse outright. This is the structural half of audit finding H2. |
| M15.3b | **Free-hash deduction** (§3): `hash.free/1` and the saturation fixpoint, so an acceptance condition that hashes a *delivered* value can be decided instead of stopping. Per-goal fragments for the remaining protocol-wide clauses. | M9 | Acceptance: the two goals of §3 decided (corpus `replay_fs_verifier_nonce_ok`'s agreement, and heldout `q10`, whose change is a STOP for owner review); 0 false HOLDS. This is audit finding H2. Implemented in `freehash.rs`: both goals move `UNKNOWN` → `HOLDS`, matching ground truth, and no other verdict on the 96 files moves. A hash the timed closure derives only after the target session's last delivery no longer restricts the search; one derived only untimed (a leak, a session value) still does. A candidate that uses a fresh oracle answer is not replayed, so it ends `UNKNOWN`. |
| M15.4 | **Scheduler** (§4.1): explicit event schedule, sequential composition only. | M9 | Acceptance: byte-identical `RunData` and verdicts on all 96 files. |
| M15.5 | **Interleaving + POR** (§4.2–4.4) behind `threat { interleave; }`, off by default. | M9–M10 | Acceptance: the cross-session relay example; unreduced-vs-POR differential on small protocols. Landed: with `interleave`, corpus `interleaving_dual_confirmation` reports the splice of §4.4 (Bob's session 0 takes Alice's session 1 answers to its own challenge), confirmed on the VM; without it every report is byte-identical. |
| M15.6 | **Programmable-oracle mode and the `RosLinear` note** (§4.5–4.6), plus blind-Schnorr and MuSig examples. | M10 | Acceptance: both examples report `UNKNOWN` with the `RosLinear` relation printed, and no VIOLATED or HOLDS; the WS13.8 UNKNOWN stands. Needs decision 7 (new examples). |
| M15.7 | **Timed corruption and FS/PCS goals** (§5): `corrupt .. after step`, `leak .. after step` honoured, `forward after`, `healing after`. | M10 | Acceptance: a forward-secrecy example decided both ways; the knowledge-monotonicity property test. Landed (§5.4): `examples/timed/` decides forward secrecy both ways (`k_eph` HOLDS, `k_static` VIOLATED), healing both ways, and a timed `corrupt`; files without the new syntax report byte-identically. |
| M15.8 | **Symmetric theories** (20.a): `senc`, `aead`, `mac`, `kdf`, plus PSK bindings in `knows`. | M10 | Each with ProVerif cross-check rows. |
| M15.9 | **Signature and KEM theories** (20.a, WS20) and the probabilistic-equation rule (§6). | M10–M11 | `kem` arrives with its implicit-rejection equation or as `BestEffort`. Landed (§2.7): both KEM families with implicit rejection; `ecdsa_secp256k1` best-effort; ML-KEM decapsulation probabilistic; files without the new declarations report byte-identically. |
| M15.10 | **XOR theory over GF(2)** (20.b) and the Tamarin advisory job (§7.3). | M11 | Decision 4 and decision 8. Half landed: the Tamarin job is in (§7.3 *As landed*), the XOR theory is **blocked**. WS20 20.b has no design and no owner sign-off — part b (#213) excludes XOR in as many words — so the protocol language has no way to write an XOR, and a theory nothing can reach would be untestable. The GF(2) plumbing stays with it: `Coeff` (M15.1) already admits a GF(2) coefficient, proved by the `F2` of `linalg_tests.rs`, and promoting that type plus the per-`(TheoryId, Sort)` space of §2.4 belongs in the PR that gives XOR a surface. No verdict moves. |
| M15.11 | **Differential and gate** (§7.2): `scripts/check-engines.sh` rows for theories and schedules; `--time` mode; the gate run. | **M11–M12** | Shares WS18's harness; one gate, not two. Half landed (§7.2 *As landed*): the harness, its rows, `--time` and a CI job, with the schedule flip as the only candidate engine; the AST-against-VM column waits for the VM engine (WS18 M8–M11), and an XOR row for 20.b. No verdict moves. |
| M15.12 | **WS13.8 guard lifted per shape** (§4.7), one PR per shape. | M12 | Any heldout verdict change is a STOP. All three shapes landed (§4.7 *As landed*): aggregated nonces, summed responses and unblinding, each with no ROS precondition and under an exhaustive interleaved menu. No heldout or corpus verdict moves. |
| later | Pairings (20.c), weak secrets (20.d), hash-to-curve (20.e), persistent state (20.f), n-party loops (20.g). | after M12 | Each is its own design; 20.c also waits on W1. |

Nothing before M15.11 changes a default, so the AST engine remains the reference
while WS18 builds the VM engine, and the two meet at the same gate.

---

## 10. Owner decisions

The owner approved all 11 recommendations below on 2026-12-19, decision 9
included: a ROS finding is an `UNKNOWN` carrying a `RosLinear` note, never a
VIOLATED. Agents follow the recommendations unless told otherwise.

1. **Where this design lives.** Recommended: this file,
   `crates/milkybar-core/src/attack/README.md`, linked from the crate README.
   `attack/` is 16,188 lines across 28 files and the crate README is a
   user-facing language note; mixing them would bury both. Alternative: append a
   section to `crates/milkybar-core/README.md`.
2. **One `Theory` trait shared by both engines, defined in `milkybar-core`.**
   Recommended: yes, landing at WS18 M9 as decision 11 of #175 says, with the
   group theory as its only implementation at first. Alternative: define it in
   `milkybar-symvm` and leave the AST engine as is — rejected, because then the
   theories would have to be written twice and the differential harness could not
   compare them.
3. **`Answer::No` requires a declared completeness fragment.** Recommended: yes;
   a theory with no reviewed fragment can only find attacks. This is the single
   rule that keeps "0 false HOLDS" true as theories multiply. Cost: several
   protocols stay `UNKNOWN` until a fragment is proved and reviewed.
4. **XOR combined with group algebra.** Recommended: ship XOR as complete only
   when no group-sorted term reaches an XOR node, `BestEffort` otherwise. The
   combination result we would need for the mixed case is not one we are prepared
   to claim. Alternative: refuse mixed protocols outright (`UNSUPPORTED`), which
   is simpler to explain but loses attack-finding.
5. **Interleaving off by default, behind `threat { interleave; }`.**
   Recommended: off, for one release. Today's verdicts and the per-file budget
   stay as they are, and the interleaved model is opt-in while its POR is earning
   trust; `check` warns when a protocol's shape (WS13.8's shapes) would need it.
   Alternative: on by default once M15.5 lands, at an expected 10–50× cost on
   multi-session files.
6. **Signature strength.** Recommended: a signature theory declares completeness
   only for schemes marked strongly unforgeable with non-malleable encodings
   (Ed25519 with canonical-`s` checks, for example); everything else is
   `BestEffort`. Alternative: assume strong unforgeability everywhere, which
   would hide malleability attacks.
7. **New examples for the concurrent shapes.** M15.6 needs a blind Schnorr and a
   two-round MuSig example with hand-derived ground truth. Recommended: add them
   under a new `examples/concurrent/` with its own expectation file and check
   script, leaving `examples/corpus` and `examples/heldout` untouched (plan rule
   6). Alternative: add corpus rows, which needs explicit owner approval.
8. **A second external oracle (Tamarin).** Recommended: yes, advisory and
   non-required, pinned by version and hash like the ProVerif job, covering the
   interleaving and forward-secrecy sets only — those are exactly what ProVerif
   cannot express. Cost: one more CI workflow and a second translator.
   Alternative: extend ProVerif coverage only, and accept no external check on
   interleaving.
9. **How a ROS finding is reported.** Recommended: `UNKNOWN` carrying a
   `RosLinear` note that prints the linear relation, never a VIOLATED. The
   engine can decide that the challenge is a form the attacker can span; it
   cannot decide that the attacker can force the challenge value the forgery
   needs, since that requires a Wagner-style hash search outside the symbolic
   model. Calling it a VIOLATED would risk a false VIOLATED, which plan rule 2
   forbids. The cost is that a real and publishable attack class is reported as
   a signal rather than a demonstration. Alternative: a fourth verdict beside
   HOLDS/VIOLATED/UNKNOWN for "structurally vulnerable, not demonstrated", which
   is clearer but changes every exit code, script and certificate.
10. **Probabilistic equations.** Recommended: any verdict whose reasoning
    traverses one is `UNKNOWN` (§6). Alternative: a `--assume-no-failure` flag;
    not recommended, since it is a false-HOLDS switch.
11. **Performance budgets** (§8.2): ≤ 1.2× today's total without interleaving, a
    30 s per-protocol ceiling, 20 s and 4,096 schedules with `interleave`.
    Recommended as stated, measured by `check-corpus.sh --time` in CI alongside
    WS18 decision 8's 1.5× gate.

---

## 11. Corpus blockers (close-out §1.7)

Status on `origin/main` at ed61a7d5, built with the one-line build fix of #285:
`scripts/check-corpus.sh --soundness-only` reports 0 false HOLDS, 0 false
VIOLATED, 0 not reproduced and **13 advisory mismatches**. Heldout is 34 of 34
agree, 0 open. This section maps each advisory to its blocker and records the
decision for each blocker. It supersedes the status column of §3's table; file
and line references in this section are at ed61a7d5.

### 11.1 What changed since the close-out plan's §2

- **WS15 M15.3b (#211)** settled `replay_fs_verifier_nonce_ok` agreement and
  heldout q10 with the free-hash rule (`hash.free/1`). Advisories went from 14
  to 13, and heldout from 33 agree and 1 open to 34 agree.
- **WS15 M15.4–M15.9** (#230, #236, #245, #249, #257, #262) are merged and
  decide none of the remaining 13. M15.10–M15.12 (#265, #275, #282) are open;
  they touch Tamarin, the engine harness and the concurrency guard, not these
  goals.
- **WS8 P1 PR2 is not merged and has no PR.** The certificate it wires in
  (PR1, #191) is on main and is report-only.
- **WS8 P2 and P3 landed as #98 (special soundness) and #100 and #107
  (quotients).** P3 leaves no corpus or heldout goal blocked:
  `ratio_composite_divisor` is VIOLATED, as ground truth says, and the corpus's
  other product goals (`product_row_single`, `product_rows_unknown_factor`,
  `prod3_leak`) have ground truth UNKNOWN. P2 left
  exactly one goal, `or_proof`, and its ground truth is **VIOLATED**, not HOLDS
  (§11.3).

### 11.2 The 13 advisories

| # | Goal (all in `examples/corpus/`) | Truth | Engine | Blocker |
|---:|---|---|---|---|
| 1–4 | `dh_mac_hash` secrecy `Alice.K_a`, `Bob.K_b`, `Alice.S_a`, `Bob.S_b` | HOLDS | UNKNOWN | WS8 P1: cross-wire delivery coverage |
| 5–8 | `kex_static_auth_fix_ok` secrecy `Alice.K_a`, `Bob.K_b`, `Alice.S_a`, `Bob.S_b` | HOLDS | UNKNOWN | WS8 P1 |
| 9 | `key_confusion_unknown_key_share` secrecy `Alice.K_a` | HOLDS | UNKNOWN | WS8 P1 |
| 10 | `or_proof` soundness `Verifier accepts => knows Prover.x1` | VIOLATED | UNKNOWN | WS8 P2 |
| 11 | `replay_fs_verifier_nonce_ok` secrecy `Prover.x` | HOLDS | UNKNOWN | product-closure budget |
| 12 | `pedersen_opening` agreement `Bob accepts with Alice on {C, x, r}` | HOLDS | UNKNOWN | multiple generators |
| 13 | `multiple_generators_distinct` agreement `Bob accepts with Alice on {X}` | HOLDS | UNKNOWN | verify assert that is not an equality |

No heldout goal is blocked by any of them. Outside the corpus, the same
blockers leave `examples/docs/dh_mac_hash.mb` (4 goals, WS8 P1) and
`examples/docs/pedersen_opening.mb` (1 goal, multiple generators) at UNKNOWN.

### 11.3 Per blocker

**WS8 P1: cross-wire delivery coverage (9 goals).**
- *Root cause.* The menu changes one wire at a time, so
  `coverage.rs:385 secrecy_coverage_gap` refuses a secrecy HOLDS whenever a
  binding multiplies a delivered value by one the attacker cannot compute.
  In all nine goals that product is `ea * EB` inside
  `S_a = hash_scalar("session-key", ea * EB, K_a)` (for
  `key_confusion_unknown_key_share`, `b * A` inside `K_b`), so it reaches the
  attacker only through a hash. The gap is syntactic, so it fires even though
  no choice of deliveries could help.
- *The fix exists.* `shield.rs:136 certify` proves conditions S0–S4 over the
  generic run, where every delivery is a marker, and
  `shield_tests.rs:39 hashed_session_keys_are_certified` shows that all nine
  goals certify. The negative tests in the same file refuse a key over a
  delivered point (S4), a label shared with an oracle hash (S2), and an
  adaptive delivery that cancels a mask (S1). Nothing outside the tests calls
  `certify` yet.
- *Options.*
  - (a) PR2 as planned: in `driver.rs attack_in`, accept a secrecy HOLDS when
    `certify` returns `Ok`, at the same point where `masked[i]` already
    overrides `secrecy_coverage_gap` (`driver.rs:1324`). That is about 20
    lines plus a test per corpus file. *Soundness risk:* low to medium. The
    argument is written out in the module header, but this would be the first
    HOLDS that rests on it.
  - (b) Leave the 9 goals UNKNOWN.
- *Recommendation:* **fix now, with (a), as its own PR (WS8 P1 PR2).** That PR
  changes 9 corpus verdicts from UNKNOWN to HOLDS, must list each one with its
  S0–S4 argument, and must show heldout unchanged. It is not bundled here for
  two reasons: it is a separately planned milestone with the largest verdict
  change of the close-out, and `driver.rs` has one writer at a time (#282 is
  open on it).
- *Done (WS8 P1 PR2).* `driver.rs` now computes `shielded[i]` from `certify`
  for each secrecy goal the cross-wire gap would leave UNKNOWN (sequential
  runs, no primitive, no timed grant) and accepts HOLDS when it is `Ok`. All 9
  goals move from UNKNOWN to HOLDS, as does the same shape in
  `examples/docs/dh_mac_hash.mb`; heldout is unchanged. Near misses that
  `certify` refuses (S1, S2) stay UNKNOWN
  (`shield_tests.rs refused_near_misses_stay_unknown`).

**WS8 P2: `or_proof` soundness (1 goal; truth VIOLATED).**
- *Correction to the plan.* §2 of the close-out plan lists this goal under
  "soundness for or_proof" as if it should reach HOLDS. The ground truth file
  says **VIOLATED**. A prover who knows `x0` alone can simulate branch 1, so
  "accepts ⇒ knows `x1`" is false. The comment at the top of `or_proof.mb`
  still says "expected engine verdict ... HOLDS (limit)". That comment is
  stale, and a HOLDS here would be a P0 false HOLDS.
- *Root cause of the UNKNOWN.* `special.rs:220 special_soundness` correctly
  declines: its rule needs every assert to multiply its statement by the same
  challenge, and `or_proof` uses `c0` and `c - c0`. The rewind fallback then
  stops at `soundness.rs:722 two_session_facts` ("the attacker-programmed
  session is not accepted"). Reaching VIOLATED needs a forger that knows `x0`,
  but `x0` belongs to `Other`, who is not corrupted, and
  `soundness.rs:804 forge_soundness` runs only when the soundness gate fails.
  So the engine's attacker cannot realise the counterexample under the
  declared threat model.
- *Options.*
  - (a) Keep UNKNOWN. This is correct and fail closed.
  - (b) Let a soundness forger use secrets of roles that the threat model
    corrupts (`corrupt Other`), and add an OR-simulation forger. That needs a
    threat-model decision and a corpus variant with `corrupt Other`, and it
    takes about a week.
  - (c) Disjunctive soundness goals (`knows A.x or B.y`): a language change.
- *Recommendation:* **defer, with UNKNOWN documented here.** Whether (b) or
  (c) is wanted is an owner decision. The invariant to keep: no change to
  `special_soundness` may make this goal HOLDS.

**Product-closure budget (`replay_fs_verifier_nonce_ok` secrecy, 1 goal).**
- *Root cause.* Two sessions observe more than 14 scalar rows, so
  `know.rs:91 push_products` stops at `budget.rs:52 MAX_PRODUCT_SINGLES` and
  the driver reports UNKNOWN (`driver.rs:1260`). Raising the cap alone would
  not help: past the cap, `goals.rs:231 affine_gap` still refuses, because the
  response `s = k + c*x` is degree 2 in values the attacker cannot compute.
- *What settles it.* The masking proof, `delivery.rs:174 masked`. Every
  observed scalar carries a fresh draw of its own (`k` in `s`, the
  verifier's `n`), and its field argument covers every product and quotient
  the attacker can form. So it does not need the closure at all. The driver
  already uses it to override the cross-wire gap, but it checked the
  closure's cut and affine gap first.
- *Options.*
  - (a) Consult `masked` before the cut and the affine gap, only for protocols
    without a `mac`/`kdf`/`aead`/`sig`/`kem`/`psk` declaration. The proof's
    field argument knows only group and hash terms, and a decryptable
    ciphertext would be an observation it does not see. *Soundness risk:* low,
    because the proof is unchanged and is only consulted in more places.
  - (b) Raise `MAX_PRODUCT_SINGLES`: slower, and not sufficient, as above.
- *Recommendation:* **fixed now with (a)**, in #292. Across every
  file in `examples/` it changes exactly this goal, from UNKNOWN to HOLDS, and
  no heldout goal. Tests: the corpus goal settles, a cut closure without the
  masked shape stays UNKNOWN, and the same protocol with a primitive declared
  stays UNKNOWN.

**Multiple generators (`pedersen_opening` agreement, 1 goal).**
- *Root cause.* `fragment.rs:169 in_fragment` refuses any protocol with more
  than one `group` line, via `sim.rs:335 derived_terms_allowed`. The same
  predicate turns off derived terms in `search.rs:440` and `sim.rs:791`. Its
  message ("not distinguished by the single-basepoint symbolic model") is out
  of date. Each declared generator is now its own atom with a distinct
  concrete point (`sim.rs:405`, `runtime.rs:240`), a generic marker for a
  point gets one coefficient per generator (`eval.rs:347 generic_marker`),
  and `special_soundness` already treats generators as
  discrete-log-independent. The comments in `pedersen_opening.mb` and
  `examples/docs/pedersen_opening.mb` describe the old aliasing.
- *What would settle it.* With `G` and `H` independent atoms, Bob's condition
  `C == x'*G + r'*H` has only the honest solution, so the derivation search
  would report HOLDS.
- *Options.*
  - (a) Lift the gate for the agreement derivation search only. Keep
    constant deliveries and secrecy as they are. *Soundness risk:* medium.
    Every point-to-scalar step has to be audited for a silent basepoint
    fallback: `Ctx::point_of_scalar` and `offset_generator` use `gen0`, and
    the menu's chosen points are `z*G0` only. #193's false HOLDS came from an
    unaudited shape like these. This needs two-generator cases in the
    false-HOLDS generator (#199) and the existing guard
    `deriv_tests.rs` "pedersen_opening agreement must not become a false
    VIOLATED". About 2–3 days.
  - (b) Keep UNKNOWN.
- *Recommendation:* **defer, with UNKNOWN documented here**, to a WS8
  follow-up PR that does (a) together with the generator cases. This is not
  an owner decision. It is engineering work that is not small enough to be
  "clearly sound" in a close-out PR.
- *Done, narrowed (WS8 follow-up).* The audit of every `gen0` use found
  these places that silently assume one anchor generator:
  - `strip_gen0` returns a point over `H` alone unchanged, as if it were a
    scalar;
  - the point span in `know.rs ensure_points` multiplies scalar rows into
    `G0` only, so a hash of `x*H` with `x` known looks underivable, and the
    search's computable-hash items would then under-approximate the attacker;
  - derived point terms (`DAtom::Gen`), `point_of_scalar`, `offset_generator`
    and the menu's chosen points use `G0`.

  So `in_fragment` no longer refuses several generators, but the derivation
  search then runs only on the shape where none of those places matters:
  every delivery to the verifier is a scalar, no point item enters a span,
  and no hash, `inv` or primitive is computed. Each point assert splits into
  one scalar assert per generator (`algebra.rs split_generators`). That split
  is exact because hashed-to-curve generators (`term.rs generator`) have no
  known discrete-log relation, the same assumption `special_soundness`
  makes. Anything else stops the search, and the goal stays UNKNOWN as
  before. The sim gate now refuses only derived *point* terms, so a scalar
  forgery the search finds can be replayed and confirmed. Secrecy constant
  deliveries and the soundness forger keep their gates.

  Result: `pedersen_opening` agreement (corpus and `examples/docs`) goes from
  UNKNOWN to HOLDS. The false-HOLDS generator gains a `two_generator_forge`
  shape: forgeable two-generator equations, including one whose `H` terms
  cancel and one against `Q = q*H`. These must never be HOLDS.

**A verify assert that is not an equality (`multiple_generators_distinct`
agreement, 1 goal).**
- *Root cause.* `fragment.rs:202`/`:345` refuse any `verify` assert that is
  not `==`, and `search.rs:491` stops the best-effort search. The driver then
  refuses a menu-only HOLDS for agreement (`driver.rs:1305`). This protocol
  is also out of the fragment for two other reasons: a step-level assert and
  two generators. However, **it sends no message at all**. `X` reaches Bob
  through `knows`, an authenticated channel, so the attacker has no delivery
  to choose. The menu's single configuration is therefore every attacker
  strategy, exactly as on a passive network, which the driver already exempts.
- *Options.*
  - (a) Extend the passive exemption to protocols with no send slots
    (`total_slots == 0`). *Soundness risk:* low. It is the existing passive
    argument applied unchanged; the interleave downgrade still applies.
  - (b) The general fix: drop `!=` asserts from the acceptance condition the
    derivation search solves. That over-approximates acceptance, so a HOLDS
    stays sound, and a VIOLATED is still confirmed by a concrete run that
    evaluates every assert. It decides no corpus goal today:
    `key_confusion_unknown_key_share` agreement is already VIOLATED. It would
    turn the `a_non_equality_assert_is_out_of_fragment` test from UNKNOWN into
    the VIOLATED its truth names.
- *Recommendation:* **fixed now with (a)**, in #292. Across
  `examples/` it changes only this goal, from UNKNOWN to HOLDS. Do **(b)
  later**, as a WS8 follow-up with its own tests. It is not urgent, since no
  corpus or heldout goal waits on it.

### 11.4 Summary

| Blocker | Goals | Recommendation | Owner decision? |
|---|---:|---|---|
| WS8 P1: cross-wire coverage | 9 | Fix now: WS8 P1 PR2 wires `shield::certify` into `driver.rs`. 9 UNKNOWN → HOLDS | No; the lead schedules it after #282 |
| WS8 P2: `or_proof` (truth VIOLATED) | 1 | Defer; UNKNOWN is correct and must never become HOLDS | **Yes**: whether a soundness forger may use a corrupted role's secret, or whether disjunctive goals are wanted; also correct the stale comment in `or_proof.mb` |
| WS8 P3: rational derivations | 0 | Done (#100, #107) | No |
| Product-closure budget | 1 | Fixed in #292: masking consulted before the cut, without primitives | No |
| Multiple generators | 1 | Defer to a WS8 follow-up: lift `derived_terms_allowed` for the agreement search, with two-generator false-HOLDS cases | No |
| Verify assert that is not an equality | 1 | Fixed in #292 for the corpus goal (protocol without messages); the general `!=` over-approximation deferred | No |

With #292, the corpus has 11 advisories. With WS8 P1 PR2 as well,
2 remain: `or_proof` (an owner decision) and `pedersen_opening` (the WS8
follow-up).

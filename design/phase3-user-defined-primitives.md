# Part B — Later stages: DESIGN SKETCHES, NOT APPROVED FOR IMPLEMENTATION

**Status: DESIGN SKETCH ONLY — NOT APPROVED FOR IMPLEMENTATION.**
Stage S1 (call-by-value `fn` expansion and the `hash_scalar` oracle-programming
fix) is specified separately and completely in
[phase3-partA-s1-call-by-value-fn.md](phase3-partA-s1-call-by-value-fn.md).
Nothing in this part is approved, no stage here may be implemented, and **no claim
in this part is a soundness claim**. A reviewer is asked to judge Part B only on
one question: *does this sketch make an unsound commitment?* The answer is
intended to be no, because every soundness-critical item is either (i) listed
under that stage's **Unresolved** heading, or (ii) inherited from Part A and used
only as far as Part A's approved text goes.

Each later stage has an **entry condition** of the form: *every item in its
Unresolved list is closed by a stage design amendment and independently reviewed;
the amendment passes the project's adversarial gate before implementation.* Until
then the stage is prose about what we might build, not a commitment about what is
sound.

Baseline verified against `main` at `4fb5065` (`runtime.rs`, `attack.rs`,
`analyzer.rs`, `parser.rs`, `ast.rs`, `lexer.rs`, `token.rs`, CLI `main.rs`).

---

## B0. The overall idea (non-normative)

The owner wants a user to define a scheme from primitives Milkybar does not ship:
a new MAC, signature, AEAD, KDF, accumulator, VRF, a toy primitive for a paper —
and eventually to write Keccak-256 in Milkybar and use it as a hash. The sketch
keeps the shape explored in earlier rounds:

| form (beyond Part A) | body | intended consumers | status |
|---|---|---|---|
| helper `fn` | statements, no `model` | only inside interpreted bodies | sketch, S2 |
| modelled `fn` | statements + `model` clause | any expression; concrete interpreter for values, declared model for symbols | sketch, S2 |
| `primitive` | `symbol` + `equation` + `property` | any expression; no implementation; abstract only | sketch, S3/S4 |
| `native` / `builtin` | Rust with symbolic hook | stdlib only | sketch, S5 |
| `use` library files | file inclusion | all | sketch, S6 |

The proposed **stage gate** for any later stage that implements something new:
a protocol that uses any construct introduced by that stage must pass `milkybar
check` (no Error diagnostics) before `milkybar attack` may print `HOLDS` (Part A
A6 shows the scoped mechanism for `fn`; each later construct must be added to the
"uses a gated construct" set in the same change that implements it, and existing
examples that use no new construct must be byte-identical). This is a draft
process rule, not an implemented guarantee.

---

## S2 — Interpreted bodies, bits-and-bytes sublanguage, model clause, Keccak

**Status: DESIGN SKETCH, NOT APPROVED FOR IMPLEMENTATION.**

### S2 sketch (proposal only)

- **Three function forms**, distinguished as follows: a `fn` with a `model`
  clause is *modelled* (callable from any expression, interpreted concretely, and
  symbolically represented by its model); a `fn` without `model` whose body uses
  only Part A's expression grammar is Part A's macro; any other body (statements,
  `let mut`, `for`, arrays, `u64`, bit ops, body-only builtins) is a *helper*,
  interpreted and callable only from other interpreted bodies (reference in a
  role/step/verify expression is an error). Helpers and modelled bodies are pure:
  no `random`, no ambient identifiers; hence deterministic by construction.
- **Body-only sublanguage** sized to Keccak-f[1600]: `u8`/`u32`/`u64` with
  wrapping arithmetic, `^ & | ~`, `rotl`/`rotr`/shifts (amount bounds to be
  specified), fixed-size arrays `T[N]`, `for i in 0..N` with runtime `u64` bounds
  charged to an interpreter budget `MAX_INTERP_OPS`, `if` on public/runtime
  conditions, `Bytes` primitives (`len->u64`, `byte_at`, `set_byte`, `slice`,
  `concat`, `repeat`, `from_hex`, `bytes`), `to_u64_le`/`from_u64_le`, and an
  explicit `frame(args...)` encoding (a new encoding: per argument, type-tag
  byte, 8-byte little-endian length, bytes — explicitly *not* the existing
  private encoding of `hash_values`, which keeps `b"milkybar-v1"`, counter and
  4-byte tag length and is not derived from `frame`). Note: **data-dependent loop
  bounds are permitted in interpreted bodies** (the earlier "no data-dependent
  loop bounds" non-goal is withdrawn); cost/termination are bounded only by the
  interpreter budget, which must be designed.
- **Confinement.** These operators and types exist only in interpreted bodies;
  no new operator enters a role/step/verify expression. Consequently the labelled
  language's existing algebra is untouched, and there is no labelled bit
  operation to analyse. Whether this confinement is enough to make escaping a
  secret through a modelled fn safe is **not** asserted here (see U2.x).
- **Model clause** (closed set, draft): `random_oracle(output_bits = n)`,
  `one_way`, `collision_resistant(output_bits = n)`, `output_bytes = n` (mandatory
  for a `Bytes`-returning modelled fn). Bodies are never unfolded symbolically:
  `Sym` (`attack.rs:87`) is `Scalar(Poly) | Point(Poly) | Bytes(usize) | Bool |
  Str` over the scalar field, with no bitvectors or words, so a symbolic Keccak
  is inexpressible, not slow. The symbolic meaning of a modelled fn is its model
  clause; this must be printed on every report that relies on it, with a
  `--strict` mode that refuses to conclude on a user declaration (mechanism is a
  sketch; the assumption-listing/`--strict` design has not been reviewed).
- **Proposed concrete checks** (ideas only): non-vacuous mandatory test vectors
  (the tested side must be a direct call of the fn applied to constant arguments,
  the expected side a constant expression with no call to the fn, at least one
  vector; `assert true` and `len(f(...)) == 32` rejected; `test` blocks skipped
  during normal evaluation and forbidden from referencing parameters);
  exact declared `output_bytes` checked at every call; a per-invocation observed
  collision table for `collision_resistant`/`random_oracle` keyed by structured
  argument `Value`s (not raw concatenated bytes); static `output_bits` bounds.
  Draft threshold wording: error for `output_bits < 128`; the `< 256` warning
  applies **only to `Bytes`-returning** oracles; a `Scalar` return caps at 252 and
  must not warn at 252 (the earlier draft warned on every legal Scalar oracle,
  including the stdlib `HashScalar`; that wording is withdrawn).
- **Conversions** (proposal needing U2.2): `frame`, `encode(Scalar)->Bytes` (32 LE),
  `compress(Point)->Bytes` (32 compressed, injective), `try_reduce(Bytes)->Scalar`
  (LE integer mod ℓ), `from_hex`, `bytes`; no `Scalar->Point`, no `decompress`.
  Whether each is treated as a reversible constructor, forward-only, or
  restricted at the type level is open (U2.2 and U3.x).
- **Keccak target** (illustrative; not a deliverable of S2 without U2.1–U2.5
  closed): a library file defining `keccak256(msg: Bytes) -> Bytes` with
  `model random_oracle(output_bits = 256), collision_resistant(output_bits = 256),
  output_bytes = 32`, test vectors for empty, `"abc"`, 135 and 136 `"a"` bytes
  (digests computed by an independent Keccak-256 implementation that reproduces
  the two published vectors), then a Fiat-Shamir Schnorr protocol using
  `try_reduce(keccak256(frame(X, R)))`. The three outcome expectations in earlier
  drafts (soundness HOLDS, extractor recovers `x`, agreement HOLDS) are **not**
  claims of this part; they depend on U2.1–U2.5. The weak-Fiat-Shamir note
  (omitting `X` still reports HOLDS) remains a documented baseline limitation.

### S2 prerequisites

- Part A approved, implemented and passing its gate.
- Every item below closed and independently reviewed.

### S2 Unresolved soundness problems (must be closed before implementation)

- **U2.1 (from B2-R2, second half) — oracle programming for Bytes-valued modelled
  oracles.** Part A §A5 specifies and argues the programming rule only for
  `hash_scalar`. Extending it to a modelled `random_oracle` that returns `Bytes`
  and is composed with `try_reduce` (or any other expression) raises questions
  the sketch does not answer: what "depends on a fork-reused nonce" means for
  modelled-call argument symbols in the presence of interned atoms whose deps
  point at nonces; whether the per-session table key should be symbolic argument
  symbols or concrete argument bytes; how the table interacts with verifier and
  assert evaluations that call the interpreted body directly; and whether a
  programmed Bytes value can be replayed consistently through a conversion. No
  rule is asserted. The earlier claim that moving programming to the oracle call
  "composes automatically" is withdrawn.
- **U2.2 (from B3-R2) — `try_reduce` is not forward-only on arbitrary inputs.**
  `try_reduce(encode(x))` is identically `x`; `try_reduce(frame(x))` is
  `(8193 + 2^72·x) mod ℓ`, invertible in one field multiplication and would even
  pass the earlier "rooted in `frame(...)`" lint; `try_reduce(compress(P))` leaves
  only a few preimages; `try_reduce(random(Bytes))` leaves only `b mod ℓ`. The
  earlier conversion table declaring `try_reduce` forward-only, and the
  contradictory `32 ≤ len ≤ 64` zero-padded versus "error outside 32..64"
  wording, are both withdrawn. Candidate directions (unproven, unreviewed):
  restrict challenge reduction to a direct call of a modelled one-way /
  random-oracle fn, or define and prove explicit deduction rules for every
  constructor it may receive. Until closed, no `try_reduce` soundness claim is
  made.
- **U2.3 (advisory) — partiality and active-attacker options.** S2 introduces
  builtins that can be partial (`byte_at`, `slice`, `try_reduce`, `to_u64_le`,
  division, rotation amounts, array indices) while `Opt::Identity` on `Bytes`
  delivers an empty `Vec::new()` (`attack.rs:931`) and a failure inside a role
  currently returns `Ev::Fatal` from `simulate` and kills the whole attack run
  (`attack.rs:1352`). A candidate is a role-local `Ev::Stuck` that aborts only
  that role/session and downgrades dependent goals to `UNKNOWN`; it must be
  designed together with the interpreter in S2 (the earlier draft staged it in
  S3), including what `Chosen`/`Offset` do to `Bytes`/`Point` values, and
  reviewed. Not designed here.
- **U2.4 — lengths and shapes.** The proposal that `len`/`slice`/`repeat`/`byte_at`
  exist only inside unlabelled interpreted bodies and that a `Bytes`-returning
  modelled fn has a mandatory constant `output_bytes` is a constraint idea, not a
  proven closure of length or shape channels; in particular the interaction with
  native/primitive results (S3/S5) and with bodies whose output width could
  depend on a secret argument is unresolved. No "lengths are public" claim is
  made.
- **U2.5 — sublanguage and model details from the review advisories.** All are
  unresolved design questions: whether `let` type annotations are optional
  (§8.1 of the earlier draft contradicted its own grammar); the lexer does not yet
  lex `\xHH` string escapes; array indexing syntax and out-of-range semantics;
  bounds for rotates/shifts; how helpers, macros and modelled fns call each other
  and which positions each is allowed in; the `String` vs `Str` spelling; whether
  `Sym`/`Poly` gain `Hash`/`Ord` or use canonical encodings; whether the collision
  table key is the structured argument tuple; how the interpreter's cost and
  memoisation behave on a 24-round permutation; and the assumption-printing /
  `--strict` design.
- **U2.6 — Keccak itself.** The sketch library file is not asserted to be
  implementable against a reviewed grammar until U2.1–U2.5 are closed; the
  digests for lengths 0 and 3 are published vectors, and the 135/136-byte digests
  were computed with an independent implementation of the specification (the
  earlier comment in the draft misplacing the `0x01` pad byte of a 136-byte
  message in block 1 is corrected: a full first block means `0x01` is byte 0 of
  block 2 and `0x80` byte 135 of block 2).

### S2 entry condition

Part A approved and implemented; U2.1–U2.6 each closed by an S2 design amendment
and independently reviewed; the scoped `check`-error gate of B0 extended to every
S2 construct.

---

## S3 — Abstract `primitive` symbols, properties, symbolic-only attack mode

**Status: DESIGN SKETCH, NOT APPROVED FOR IMPLEMENTATION.**

### S3 sketch (proposal only)

- `primitive Name { symbol f(x: T, …) -> T; property …; }` with a closed property
  set: `one_way(s)`, `collision_resistant(s, output_bits = n)`,
  `keyed_prf(s, key = i)`, `unforgeable(s, key = i)`,
  `invertible_with(s, arg = i)`; unknown/omitted properties rejected; no body, no
  implementation. `equations` belong to S4 and would be rejected at parse until
  S4 is approved.
- `milkybar run` refuses a protocol that calls an abstract symbol (a synthesised
  reference implementation is not proposed: it would print authoritative values
  for a function nobody implemented).
- **Proposed analyzer flow idea**: a symbol with a hiding property would produce a
  maskable flow mirroring `flow_hash` (`analyzer.rs:1479`) and its invariants —
  public-only arguments give a `Public` result; otherwise `base = Secret` (never
  `Public`, because Branch 1 `is_public()` at `analyzer.rs:1753-1754` precedes
  Branch 3 and would skip nonce consumption), with the existing `NonceState`
  machine unchanged. Baseline facts that the later wording must respect, verified
  against the code: `has_unblinded_secret_hash` is set only when a payload has a
  secret term (`analyzer.rs:1611`); the existing send outcome is a Branch 5
  warning plus the error "secret `v` cannot be sent without `reveal`"
  (`analyzer.rs:1958-1968`), not a separate unblinded-hash error; a call whose
  arguments are all public is `Public`. A "transparent join" rule for
  non-hiding symbols is a sketch.
- **Proposed attack idea**: `Dual.val`/`Atom.val` would become
  `Option<Value>`, with concrete values absent for terms depending on an abstract
  symbol; all value-dependent sites would get explicit `None` rules and any
  undecided acceptance/agreement/comparison would yield `UNKNOWN` rather than
  `HOLDS`. This is not designed (U3.1, U3.2).

### S3 prerequisites

Part A and S2 approved and implemented; U3.1–U3.5 closed and independently
reviewed.

### S3 Unresolved soundness problems (must be closed before implementation)

- **U3.1 (from B1-R2; round-1 B4 remains open) — `Know::reduce` cannot divide by
  a known abstract scalar.** The earlier draft's rule — "do not substitute a
  known `val = None` scalar atom; add its polynomial to the scalar span as a
  generator" — is false. `Space` (`attack.rs:324-359`, `:436-469`) is an
  F_ℓ-linear span over monomials, not a field of fractions: with
  `y = k + f(a)·x`, `f(a)` known (via `deps = [a]`) and `k` leaked, `x` is
  recovered by multiplying by `f(a)^{-1}`, but the monomial `a_x` never enters
  the span after leaving `a_f·a_x` unreduced, so the engine reports a false
  `secrecy HOLDS`. Candidate directions (none designed or proven): treat known
  abstract scalars as invertible units; track a field of fractions; or restrict
  abstract scalar-valued symbols so they cannot enter field arithmetic. The
  S3 entry condition requires a written, independently reviewed resolution.
- **U3.2 (advisory) — `val = None` is broader than five sites.**
  `attack.rs` also assumes a concrete `Value` in `eval` for `Neg` (`:164`),
  binary operators (`:177`), `inv` (`:228`), `hash`/`hash_scalar` (`:242-247`),
  `Know::add`/`rebuild` (which store `Scalar`/`RistrettoPoint`, not `Option`), and
  when a modelled fn body/collision table receives an abstract term. Also open:
  `Opt::Offset` must produce `p + 1` on abstract `Sym::Scalar(p)`/`Point(p)` to
  preserve malleability witness structure (not a fresh atom as the earlier draft
  said); `!=` on identical normal forms must be false; treating all distinct
  abstract normal forms as undecided means active-network agreement goals with
  abstract values may never conclude `HOLDS`; and what an `ATTACK` means when
  there is no concrete confirmation ("symbolic only" is a label, not a check).
  The S3 requirement to enumerate and rule every site is unresolved.
- **U3.3 (from B4-R2) — key-blinder state machine and identity.**
  The earlier `Fresh → Committed` key-blinder design has at least three holes:
  (i) no `Revealed` state, so revealing `k` before using it as a key leaves it
  `Fresh` and a later key-masked send passes; (ii) `Committed` is per binding,
  while `Flow` has no `secret_deps` set analogous to `all_nonce_deps()` checked
  at (`analyzer.rs:1974-2040`), so `let k_alias = k + 0;` (or `encode(k)`) and
  revealing `k_alias` leaks the key untracked; (iii) the claim that a key blinder
  "does not mask its own argument" contradicts `mac(k, public_msg)` where `k` is
  the only secret argument, and simultaneous nonce+key blinders
  (`seal(k, n, m)`) need both state transitions and defined reveal semantics.
  The Part A `Let` alias mechanism (Part A §A3.2 `direct_binders`) preserves
  nonce binder identity through macros; how a future key blinder is tracked
  through aliases and `Let` wrappers is not designed. **No key-blinder design is
  approved.** Until a reviewed amendment closes this, an S3 implementation must
  not claim key-blinders: a hiding call needs a fresh nonce blinder or explicit
  `reveal`.
- **U3.4 — analyzer flow rules and baseline wording.** The "hiding vs transparent"
  flow rules of the earlier draft are an unapproved proposal. The corrected
  baseline statements are in the S3 sketch above; any future rule must mirror
  `flow_hash` (`analyzer.rs:1479`) and its send-branch invariants exactly, and a
  transparent-join rule that clears affine into residue must be reviewed rather
  than assumed conservative. Whether `invertible_with` reveals an argument in the
  analyzer (it forces a transparent join in the draft) is open with U4.x.
- **U3.5 — gating and lints.** The proposal that a `keyed_prf`/`unforgeable` key
  argument which is public or a literal at any call site is an error, and that
  protocols using abstract primitives cannot print `HOLDS` when `check` reports
  an error, is a lint/process idea; its interaction with the S2 gate and with
  `attack`'s library entry point (`attack.rs:1196` does not invoke the analyzer)
  must be designed and reviewed.

### S3 entry condition

Part A and S2 approved and implemented; U3.1–U3.5 each closed by an S3 design
amendment (in particular a replaced `val = None` semantics with the concrete
partition of all sites, a replaced key-blinder design or its withdrawal) and
independently reviewed.

---

## S4 — Equations, normalisation, destructor synthesis, exposure check

**Status: DESIGN SKETCH, NOT APPROVED FOR IMPLEMENTATION.**

### S4 sketch (proposal only)

- `equation lhs = rhs;` oriented left-to-right term rewrite rules over the
  primitive's symbols and variables only — no `+`, `*`, `1` or builtins (so
  `x * inv(x) = 1` is not expressible; `inv` stays native in S5). Terms are applied
  to symbolic normal forms; rules never let the attacker *produce* the left side
  from the right.
- Candidate declaration checks: `vars(r) ⊆ vars(l)`; `l` not a variable; all
  symbols in the primitive; a termination candidate measure `occ_l(x) ≥ occ_r(x)`
  and `|l| > |r|` (this was judged a solid improvement in round 1 because it is
  substitution-stable; its proof has not yet been written in the document); an
  anchor requirement for destructor rules (a non-variable LHS argument subterm
  containing all variables); bounded critical-pair joinability.
- Candidate attack rule: **anchored pattern-matching synthesis** — for each known
  term `T` whose head matches the rule's anchor, match the anchor, instantiate the
  LHS head's arguments, require each instantiated argument derivable (known term,
  span, constructor of derivable arguments, reversible unpack,
  `invertible_with`), and then add the instantiated right side. This was called
  a solid improvement in round 1; it is still a sketch, not a reviewed algorithm,
  and its budgets (match attempts, normalisation node/step caps) are not yet tied
  to a soundness statement.
- Candidate `invertible_with(sym, arg = i)`: a known atom of `sym` makes argument
  `i`'s term known; contradiction error if combined with a hiding property.
  Not designed into the attack engine yet (U4.3).

### S4 prerequisites

S3 approved and implemented for the symbol/property layer; U4.1–U4.4 closed and
independently reviewed.

### S4 Unresolved soundness problems (must be closed before implementation)

- **U4.1 (from B5-R2, and the Capy-round-4 unary-rule correction) — the
  equation/visibility exposure check is broken in several directions.** The
  earlier bullet "if `n = 1` (a unary destructor) the exposure is unconditional:
  error if `g` hides" is wrong for its own examples: in `unseal(seal(m)) = m` and
  `peek(commit(r,m)) = m` the head `g` is `unseal`/`peek` (no hiding property)
  and the hidden symbol is *inside* the sole argument, so implemented literally
  the check accepts both. The draft's replacement candidate — a unary destructor
  exposes `v` when `v` occurs in its argument at or inside a hidden position of
  any symbol reached through transparent symbols — is **not sufficient either**:
  a two-argument destructor with a duplicated or derivable co-argument defeats the
  "co-argument variables occur in the matched term only inside hidden positions"
  test (`peek(commit(r,m), commit(r,m)) = m`, or
  `peek(wrap(commit(r,m)), commit(r,m)) = m` with a transparent `wrap`), because
  the question that matters is whether the co-argument is *constructible from the
  matched term*, not only where its variables occur. No sound static check has
  been written; the earlier §7.3 rule and its claimed B6 catch are withdrawn.
- **U4.2 (from B5-R2) — confluence.** The rule "`0 critical pairs if disjoint
  heads`" is false without a cross-rule constructor discipline: with
  `f(g(c(x,y))) = x` and `g(c(x,y)) = y`, the heads are disjoint yet
  `f(g(c(secret_x, pub_y)))` reduces to `pub_y` or `secret_x` depending on
  whether the innermost or outermost rewrite is taken, so verdicts depend on
  reduction order. A candidate discipline (no LHS-head symbol of any rule may
  appear in a proper subterm of any LHS) must be stated, proven to give confluence
  together with the termination measure (Newman's lemma), and reviewed; the
  termination proof itself is still to be written.
- **U4.3 — synthesis, budgets, and `invertible_with`.** Anchored matching has not
  been proved to find every derivable destructor application (it depends on how
  constructible terms are interned, how span-derivable combinations such as
  `seal(k1+k2, m)` produce a matchable symbolic term, and when reversible
  constructors unpack). A budget cut must produce `UNKNOWN`, never `HOLDS`, but
  which budget (match attempts versus terms examined) is counted is open
  (round-3 raised that `MAX_SYNTH_TERMS` counted added terms while the cost was
  tuple examinations). `invertible_with`'s propagation into `Know` and its
  interaction with `one_way`/`collision_resistant` are a direction only.
- **U4.4 — out-of-fragment constructs.** Field-level equations, commutativity /
  associativity or AC matching modulo the field, `homomorphic` properties,
  pairing/bilinear relations, side conditions, non-syntactic matching, and
  inequalities are all out of scope of this sketch. The boundary itself is not
  reviewed, and a diagnostic listing the rejected construct is required.
- **U4.5 — interaction with S2/S3.** Equations are only meaningful once
  `val = None` (S3) and the model tier (S2) are sound; a rule that reveals an
  input of an abstract symbol must compose with the revised `Know` closure and
  with `try_reduce` (U2.2). Until those are approved, S4 cannot be assessed.

### S4 entry condition

S2 and S3 approved and implemented; U4.1–U4.5 each closed by an S4 design
amendment and independently reviewed. No equation syntax is to be accepted at
parse before that; `equation` must be a parse error naming S4-unapproved until
then.

---

## S5 — `native` stdlib re-expression and S6 — library files

**Status: DESIGN SKETCH, NOT APPROVED FOR IMPLEMENTATION.**

### S5 sketch (proposal only)

- A `native` primitive is a stdlib entry with both a concrete implementation and a
  Rust symbolic hook (the user tier keeps `fn` and `primitive`; no user Rust).
  Candidate stdlib entries: `Hash` (`one_way`, `collision_resistant` at 256 bits;
  keeps `hash_values`' existing private encoding, is **not** desugared via
  `frame`, variadic arity is native), `HashScalar` (`one_way` plus whatever S2/S3
  oracle designation is approved — since the baseline uses it as a random oracle
  for rewinding, its symbolic treatment depends on the Part A rule and on U2.1),
  and `Inv` (kept as a native with a Rust symbolic hook and **no user-level term
  equation**: `x * inv(x) = 1` is not a term rule, has an unjoinable critical
  pair without commutativity of `*`, and does not match expanded `Poly` forms
  without AC rewriting; its cancellation behaviour is explicitly out of scope).
- The differential gate is an idea, not a proof: before the hard-coded dispatch
  is removed, identical `check` diagnostics, identical `attack` verdicts plus
  summaries, and identical `run` output on every `examples/` file. `hash_values`
  remains the single concrete implementation because `attack.rs` computes
  concrete values through it.
- A `builtin` declaration for a modelled fn that names a shipped implementation is
  mentioned only as an idea: earlier drafts proposed automatic substitution of a
  native implementation when test vectors matched; that is withdrawn, because
  asserts are evaluated on concrete `Dual.val` and agreement compares concrete
  values, so substitution can change findings. Whether an explicit `builtin`
  declaration should exist at all is open (U5.1).

### S5 prerequisites

S2 approved and implemented for the model/dispatch shape; U5.1–U5.2 closed and
independently reviewed.

### S5 Unresolved / open items

- **U5.1** — `native` symbolic hooks make claims (e.g. `HashScalar` as a random
  oracle, `Inv`'s symbolic opacity) that are exactly the S2/S3 assumptions; no
  hook may be added until those stages' assumption and oracle rules are approved,
  and whether a `builtin` declaration exists is undecided.
- **U5.2** — the differential gate is necessary but not sufficient: it shows no
  regression on existing examples, not that the re-expressed stdlib model is
  sound for new user protocols using the new tiers. The new-protocol test matrix
  has not been written.

### S6 sketch (proposal only)

- Library files via `use "path"` (relative to the importing file; no remote
  fetch; cycles rejected; import collisions rejected). A path-based `use` has no
  pinning in v1, so a swapped library keeps the same model line; a candidate
  mitigation is printing a library content hash (first 8 hex of SHA-256) on every
  assumption line for a library-defined declaration, so a report names the exact
  revision. That mitigation and its collision/TOCTOU properties are unproven;
  import semantics (qualified vs unqualified names, file-level vs protocol-level
  `use`, visibility of `fn`s across files, and how the Part A `fn` expansion
  interacts with libraries) are not designed.

### S6 prerequisites

S2 approved and implemented; the import design and content-hash proposal
(U6.1) closed by a design amendment and independently reviewed.

### S6 Unresolved / open items

- **U6.1** — path resolution, cycle handling, name collision rules, cross-file
  expansion of Part A macros (must preserve call-by-value and the node/depth
  budgets), whether a `use`'d file may declare protocols or only definitions, and
  the trust/pinning story (open question to the owner). None designed.

---

## B1. Stage entry conditions (summary)

| stage | status | prerequisites / entry condition |
|---|---|---|
| **S1 / Part A** | proposed for implementation (separate file) | independent APPROVE of Part A; implementation gate in Part A §A7 |
| **S2** model tier, bits-and-bytes, Keccak | design sketch, not approved | Part A implemented; U2.1–U2.6 closed by a reviewed S2 amendment; gate extended to S2 constructs |
| **S3** abstract primitives, properties | design sketch, not approved | S2 approved; U3.1–U3.5 closed by a reviewed S3 amendment |
| **S4** equations, synthesis, exposure | design sketch, not approved | S3 (and S2) approved; U4.1–U4.5 closed by a reviewed S4 amendment; `equation` rejected at parse until then |
| **S5** native stdlib re-expression | design sketch, not approved | S2 approved; U5.1–U5.2 closed |
| **S6** library files | design sketch, not approved | S2 approved; import design and U6.1 closed |

No stage starts from a claim in Part B; each starts only from an approved amendment.

---

## B2. Non-goals (draft)

- Any of the new operators/types in role, step or verify expressions; any new
  labelled operator at all.
- Floats, `i128`, generics, traits, user-defined sorts, mutable references,
  `while`, recursion outside a checked call graph. (Data-dependent loop bounds are
  *not* a non-goal: interpreted loops have runtime bounds and are bounded only by
  the interpreter budget — see U2.3/U2.5.)
- A new curve, a second group, pairings or bilinear maps.
- User Rust at runtime: `native`/`builtin` are stdlib-only.
- Computational-security reasoning: no security-level estimates, no guessing
  model, no unification/AC equations, no side conditions.
- `homomorphic` and field-level (`+`, `*`, `inv`) equations.
- Automatic native substitution of an implementation for a body by vector match
  (withdrawn; see S5).
- Length hiding is not claimed: any padding leaks length; the role of `len` and
  `output_bytes` is subject to U2.4.

---

## B3. Open questions for the owner (5, each with a recommendation)

1. **Should `one_way` be the default for an abstract symbol?** Transparent-by-
   default is safer and noisier; *recommend transparent-by-default*, to be
   settled with the S3 amendment (U3.x).
2. **Should a verdict resting on a user declaration read `HOLDS (assuming …)` with
   an assumption list, a distinct marker, or `UNKNOWN`?** *Recommend the first
   plus `--strict`*, with `--strict` in CI on the stdlib, but the mechanism
   (assumption list, `--strict`) is only a sketch until S2 is approved.
3. **Should an abstract `primitive` make `run` refuse, or synthesise a reference
   implementation?** *Recommend refusing*: synthesised output for a function that
   does not exist is worse than an error.
4. **Is an unqualified `use "lib/keccak.mb"` acceptable without pinning?**
   *Recommend `use` plus a content hash printed on each assumption line*, subject
   to the pinning design in U6.1.
5. **May `homomorphic` and field-level equations stay out of this phase?** They
   need a second formal level in `Poly` (the engine has one, the point machinery
   `Poly * G`). *Recommend yes: exclude them from S3/S4*, document `*G` + `fn` as
   the workaround, and reconsider only with a dedicated design.

---

## B4. Review status: round-2 findings and the Capy round-4 wording items

**Independent round-2 review of `a18a576` (B1-R2..B5-R2): all five accepted; no
fix is asserted here.** The earlier draft's "fixed" claims for the affected
features are withdrawn where the review showed the fix was not sound.

| finding (round 2) | verified | status in this revision |
|---|---|---|
| **B1-R2** `Know::reduce` with `val = None` cannot divide by a known abstract scalar — false secrecy `HOLDS` | confirmed: `Space` (`attack.rs:324-359`) is an F_ℓ-linear span over monomials, `reduce` (`:416-434`) leaves known abstract scalars unreduced, and no assert/agreement/budget is undecided so no `UNKNOWN` fires | the "add the atom as a span generator" fix is **withdrawn**; listed as **U3.1 (S3 unresolved)**; S3 entry requires a written, independently reviewed resolution; no soundness claim is made |
| **B2-R2** memoised oracle programming inconsistent with `longterm`/non-Prover queries and reprogramming commitment-independent queries | confirmed: `attack.rs:248-250` returns a fresh scalar every call; `program_oracle` is false in `longterm` (`:700-744`) and true only for rewound-role bindings in session `s > 0` (`:766-778`); `random_cache` at `:750-783` | the **`hash_scalar` half is specified as a complete, submit-for-approval fix in Part A §A5** (per-session memoised table, frozen `longterm` answers, `free_atoms` closure through `deps`, programming only if `free_atoms(args)` meets `fork_nonces`; four adversarial protocols in Part A §A7). The **modelled Bytes-oracle extension (S2) is not asserted** and is listed as **U2.1**; any earlier "composes automatically" wording is withdrawn |
| **B3-R2** `try_reduce` declared forward-only hides invertible encodings (`frame(x)`, `encode(x)`) | confirmed: `try_reduce(encode(x)) = x`; `try_reduce(frame(x)) = (8193 + 2^72·x) mod ℓ`, invertible in one multiplication | the forward-only claim, the L7 "rooted in `frame`" lint and the contradictory `32..64` zero-padded wording are **withdrawn**; listed as **U2.2 (S2 unresolved)**; no conversion soundness claim in this part |
| **B4-R2** key-blinder state machine and `Let`/binding identity allow silent key leaks in `check` | confirmed: no `Revealed` state; `Committed` is per binding while `Flow` has no `secret_deps` (cf. `all_nonce_deps()` check at `analyzer.rs:1974-2040`), so `k_alias = k + 0` bypasses; `Let` wrappers create a binder-identity question for key blinders | **`Let` binder identity is solved for Part A's nonce blinders** by Part A §A3.2 `direct_binders` alias resolution plus tests for macros passing nonces into `hash`. Key blinders are **not** designed: the `Fresh→Committed` scheme is withdrawn and the three holes are listed as **U3.3 (S3 unresolved)**; until closed, S3 must not claim key blinders |
| **B5-R2** equation/visibility check admits unary and duplicate-co-argument keyless inverses; "0 pairs if disjoint heads" breaks confluence | confirmed: unary rule "error if `g` hides" misses `unseal(seal(m))`, `peek(commit(r,m))`; `peek(commit(r,m), commit(r,m)) = m` passes; `f(g(c(x,y))) = x`, `g(c(x,y)) = y` give order-dependent reducts despite disjoint heads | the §7.3 rule and the "disjoint heads ⇒ 0 pairs" wording are **withdrawn**; the unary correction is folded into **U4.1** and the confluence/constructor-discipline gap into **U4.2** (S4 unresolved). No equation check is asserted; S4 entry requires resolved, independently reviewed amendment; `equation` stays a parse error until then |

**Capy round-4 wording fixes (from the automated review of `a18a576`), all folded
as requested:**

1. *Unary destructor exposure rule*: the old "error if `g` hides" text is
   withdrawn; the corrected candidate ("occurs at or inside a hidden position
   reachable through transparent symbols from the sole argument") and its
   remaining duplicate-co-argument hole are stated openly in **U4.1**, not
   asserted sound.
2. *`try_reduce` length wording*: both the zero-padded `32 ≤ len ≤ 64` table row
   and the "error outside 32..64" paragraph are withdrawn in **U2.2**; no length
   rule is asserted until the restriction is designed.
3. *"Data-dependent loop bounds"*: removed from the non-goals; interpreted loops
   have runtime bounds bounded only by the interpreter budget, which must be
   designed and reviewed (**U2.3/U2.5**, B2 non-goals).
4. *`output_bits < 256` warning for Scalar oracles*: draft threshold wording is
   corrected so the `< 256` warning applies only to `Bytes`-returning oracles; a
   `Scalar` return caps at 252 and does not warn at 252 (**S2 sketch, U2.5**).
5. *§5.3 unblinded-hash baseline sentence*: corrected facts stated in the S3
   sketch and **U3.4** — `has_unblinded_secret_hash` is set only when a payload
   has a secret term (`analyzer.rs:1611`), and the send outcome is the Branch 5
   warning plus "cannot be sent without `reveal`" (`analyzer.rs:1958-1968`), not
   a separate error; public-argument oracle calls are `Public`.

**Also carried as sketch, not approved** (from rounds 1 and 3, still useful):
interpreted-body confinement and mandatory `output_bytes` (S2, subject to
U2.1–U2.5); anchored synthesis, substitution-stable termination candidate
`occ_l ≥ occ_r` and `|l| > |r|`, materialising the public `frame` encoding
distinct from `hash_values`, assumption printing/`--strict`, non-vacuous vectors,
observed-collision table, the scoped `check` gate, and the 135/136-byte Keccak
digests (S2/S4, subject to the unresolved items above).

# Phase 1 — Analyzer Design: Ty + SecLabel

Date: 2026-12-16 (v3 — revised after agy Gate 1 attempt-2 rejection 2026-12-16; full rejection saved at `design/gate1-attempt2-rejection-2026-12-16.txt`).
Status: RE-SUBMITTED FOR ADJUDICATION (attempt 3).

## Scope
Static analysis of the v1 .mb grammar (`SPEC.md`). Three passes, collecting all
diagnostics with exact spans. Poison sentinels are propagated so downstream passes never
double-report an already-errored subexpression.

- Pass 1: Role & Knowledge Checker (global/role scopes, knows, binding metadata, NonceId allocation)
- Pass 2: Strict Algebraic Type Checker (local inference)
- Pass 3: Security Flow & Affine Nonce Hygiene Checker

No pass aborts another on error. Errors from earlier passes are still reported alongside
later-pass diagnostics, but later passes suppress cascades on subexpressions whose leaves
failed earlier passes (poison propagation).

## 1. Global Well-Formedness & Namespace Rules

- **Curves**: v1 allowlist is exactly `{ Ristretto255 }`. Any other curve name is a Pass 1 error.
- **Multiple groups are supported**: `group G = Ristretto255; group H = Ristretto255;` is
  valid provided group names are unique. Each group declaration is a fresh, independent
  generator symbol `Symbol::GroupGenerator(GroupId)`. The v1 cryptographic trust model
  explicitly assumes no known discrete-log relations between declared generators.
- **Uniqueness scope**:
  - **Global uniqueness**: group names, role names, and step names must all be distinct
    (no shared names), and no name may collide with reserved identifiers.
  - **Per-role uniqueness**: within each `RoleScope(role)`, all bindings (owned role-level,
    owned step-level, knows imports, received bindings) must have distinct names by name
    (with the sole exception of idempotent re-sends of the identical
    `(sender_role_id, source_binding_id)` — A-3). No binding may shadow a declared group
    generator or reserved identifier.
  - **Distinct roles MAY declare identically named bindings** (e.g. `Alice.k` and `Bob.k`,
    `Alice.sk` and `Bob.sk`). Every binding is keyed internally by `(RoleId, BindingId)`;
    every nonce is keyed by a unique `NonceId` (B-6/R-4).
- **Reserved identifiers** (any kind — binding/role/group): `Scalar`, `Point`, `Bytes`,
  `Bool`, `String`, `random`, `hash`, `hash_scalar`, `inv`, `Ristretto255`. These names
  are banned from bindings, role names, and group names. (B-10, B-12)
- **Group generators** (e.g. `G`) are declared global values: `Ty::Point`,
  `SecLabel::Public`, `Symbol::GroupGenerator(GroupId)`. A binding, step binding,
  `knows`, RoleBlock, or SendStmt that declares or shadows a name equal to a group
  generator is a Pass 1 error. Sending a global group generator is a Pass 1 error.
  (B-7)

## 2. Ty (static type)
```
Ty := Scalar | Point | Bytes | Bool | String | Error   // Error = poison sentinel
```
- Int literal      -> Scalar
- String literal   -> String
- true / false     -> Bool
- `Scalar`, `Point`, `Bytes`, `Bool` as type annotations in bindings.
  `String` is NOT a valid type annotation in v1 (hash-tag literal only — SPEC.md lists
  only Scalar, Point, Bytes, Bool; String is reserved for hash-tag literals). `String`
  in `SendStmt` is a Pass 2 error. (A-2)
- `String` values may appear only as the literal tag argument inside `hash`/`hash_scalar`
  calls. `String` is NOT sendable: any `SendStmt` containing a `String`-typed variable
  is a Pass 2 error (A-2, R-4/R-3). (A-2)

Reserved type names must not be used as value identifiers (Section 1).

Operator/builtin matrix (v1):
- Scalar + - *  unary -     : Scalar -> Scalar
- Point + -      unary -     : Point -> Point
- Scalar * Point / Point * Scalar -> Point
- T == T / T != T -> Bool (same-type only: Scalar, Point, Bytes, Bool; `String == String`
  is rejected — String is not comparable in v1). (A-2)
- random(Scalar) -> Scalar ; random(Bytes) -> Bytes (callee must be literally `random`;
  Pass 1 validates arity 1 and argument literally `ExprKind::Ident("Scalar" | "Bytes")`
  WITHOUT looking up "Scalar"/"Bytes" in RoleScope — B-12). Any other argument shape
  (`random(x)`, `random(42)`, `random(Point)`, arbitrary expressions) is a Pass 1/2 error. (B-10)
  Fresh random Scalar values are created only by `random(Scalar)`; literal ints and
  `hash_scalar` also produce `Ty::Scalar`.
- hash(tag: String, args...) -> Bytes :
  - Arity >= 2 (`tag` + at least one payload arg). `hash("tag")` (zero payload args) is an error. (B-12)
  - Tag must be a non-empty string literal (not an expression). (B-12)
  - Payload args: each of type Scalar | Point | Bytes (Bool/String rejected). (A-2, B-12)
- hash_scalar(tag: String, args...) -> Scalar : same rules as `hash`. (A-2)
- inv(s: Scalar) -> Scalar. Literal `inv(0)` / `inv(-0)` is a Pass 2 error (A-6).
- `assert expr;` requires `expr` to type-check as `Ty::Bool` in all three positions
  (LocalStmt::Assert, local verify Role, global verify). (B-12)

Type annotations (`secret x: Scalar = ...`) must equal the inferred type of the
expression. A binding's annotation that doesn't match is a Pass 2 error. (A-6)

## 3. SecLabel (information-flow & nonce hygiene)

### 3.1 Representation
A concrete expression or binding evaluates to a **Flow**:
```
Flow := {
  ty: Ty,                                // Error = poison sentinel
  base: BaseLabel,                       // Public | Secret | Nonce | Error
  affine: BTreeMap<NonceId, i64>,        // top-level additive coefficient per nonce
                                        // (zero-net and overflowed keys are dropped
                                        //  from `affine` and moved into
                                        //  residue_nonce_deps instead)
  residue_nonce_deps: BTreeSet<NonceId>, // every NonceId appearing in any NON-affine
                                        // position (inside secret bindings, *, inv,
                                        // hash, ==, !=, or dropped/overflowed affine
                                        // terms)
  hash_blinding: BTreeSet<NonceId>,      // NonceIds direct-blinded by a hash/hash_scalar
                                        // (empty EXCEPT on a direct hash/hash_scalar
                                        //  expression — see 3.3)
  has_secret_term: bool,                 // true iff this expression contains a genuine Secret
                                        // term (secret binding, or subexpression
                                        // inheriting has_secret_term == true — EXCEPT
                                        // across the s*G / G*s DLog carve-out)
  has_unblinded_secret_hash: bool,       // this expr contains a hash of Secret args
                                        // with NO direct-nonce arg
}
BaseLabel := Public | Secret | Nonce | Error
```
Definitions:
```
all_nonce_deps(Flow) = keys(affine) ∪ hash_blinding ∪ residue_nonce_deps
```

A raw `nonce` binding's Flow is `affine = {id: 1}`, `residue_nonce_deps = {}`,
`hash_blinding = {}`, `base = Nonce`, `has_secret_term = false`.

`Masked` is a *derived* presentation state (NOT an ordinary lattice label). An
expression is **Affine-Masked** iff:
- `affine` has exactly one entry `(id, c)` with `c ∈ {+1, -1}`, AND
- `id ∉ residue_nonce_deps`, AND
- `hash_blinding.is_empty()`, AND
- `has_secret_term == true`, AND
- `base != Error`

An expression is **Hash-Masked** iff:
- `!hash_blinding.is_empty()`, AND
- `affine.is_empty()`, AND
- `has_secret_term == true`, AND
- `base != Error`

SendStmt accepts an expression as **Public or Masked**:
- Public: base = Public AND affine empty AND hash_blinding empty AND residue empty
  AND has_secret_term = false.
- Masked: Affine-Masked or Hash-Masked (above).

`Masked` is NEVER a computed join-lattice state — any operator over a nonce or a
Masked/affine value clears the affine form (Section 3.3).

### 3.2 Binding kinds and their flows

- `secret x = expr` -> x: affine={} (absorption), base=Secret, residue_nonce_deps =
  `expr.all_nonce_deps()` (NOT moved into affine), hash_blinding={}, has_secret_term = true,
  has_unblinded_secret_hash = expr's flag. BindingKind::Secret.
- `public x = expr` -> x: base=Public. **Requires** `expr`'s flow to be strictly
  Public-compatible: base=Public AND affine empty AND hash_blinding empty AND
  residue empty AND has_secret_term=false AND has_unblinded_secret_hash=false.
  Any nonce-containing or secret-containing RHS is a Pass 3 error. (B-3)
  `public` is NEVER a consumption site. BindingKind::Public.
- `nonce k = expr` -> k: base=Nonce, affine={new_id: 1}, residue={}, hash_blinding={},
  has_secret_term=false. Syntactically, `expr` MUST be a direct call
  `random(Scalar)` or `random(Bytes)` — no variables, no arithmetic, no hashes, no
  Point/Bool. Any other RHS is a Pass 1/2 error. A fresh unforgeable `NonceId` is
  allocated per binding site. (B-1) BindingKind::Nonce.
- `let x = expr` -> x: inherits expr's Flow EXACTLY. Rebinding an existing persistent
  name in scope is an error. BindingKind::Let.
- `random(Scalar)` / `random(Bytes)` appearing directly as a binding's RHS: the binding
  KIND assigns the label:
  - `secret x = random(T)` -> Secret
  - `nonce k = random(T)` -> Nonce (direct-call only)
  - `public c = random(T)` -> Public
  - `let c = random(T)` -> Public
- Bare `random(...)` anywhere else (inside compound expressions, asserts, verify blocks,
  sends, anywhere) is a Pass 1/2 error. (B-10, A-5)

### 3.3 Expression taint rules

- **Literals** (Int/String/Bool): ty per literal, base=Public, affine={}, residue={},
  hash_blinding={}, has_secret_term=false, has_unblinded_secret_hash=false.
- **Ident(v)**: flow = binding's stored flow. Ident on a Nonce binding:
  base=Nonce, affine={id: 1}, residue={}, hash_blinding={}, has_secret_term=false,
  has_unblinded_secret_hash=false.
- **Qualified(A.v)**: allowed ONLY in global `verify` blocks. Flow = synthetic binding with
  the stored flow of `A.v`, resolved against the target role's FINAL post-step scope (not
  Pass 1b binding time) (B-9).
- **Unary -(e)**: ty=τ(e). affine = {id: -c for (id, c) in e.affine} (NEGATE every
  coefficient with checked negation; on overflow the key is removed from affine and
  inserted into residue_nonce_deps). residue = e.residue_nonce_deps (UNCHANGED).
  hash_blinding = {} (every operator kills hash-masking).
  base = e.base (unchanged). has_secret_term = e.has_secret_term (unchanged).
  has_unblinded_secret_hash = e.has_unblinded_secret_hash (unchanged).
- **Binary +**:
  - affine = left.affine ⊕ right.affine (per-key `checked_add` of i64s); zero-net keys
    DROPPED from affine and inserted into residue_nonce_deps; overflow keys REMOVED from
    affine and inserted into residue_nonce_deps.
  - residue = left.residue_nonce_deps ∪ right.residue_nonce_deps ∪ dropped/overflowed keys.
  - hash_blinding = {} (every operator kills hash-masking).
  - base = join_base(left.base, right.base).
  - has_secret_term = left.has_secret_term || right.has_secret_term.
  - has_unblinded_secret_hash = left || right.
- **Binary -**:
  - affine = left.affine ⊕ (-right.affine): on keys present in BOTH sides,
    `left_coeff.checked_sub(right_coeff)`; on keys present in the right only,
    `right_coeff.checked_neg()`; on keys present in the left only, unchanged. Zero-net and
    overflowed (`None`) keys are removed from affine and inserted into residue_nonce_deps.
  - residue = left.residue_nonce_deps ∪ right.residue_nonce_deps ∪ dropped/overflowed keys.
  - hash_blinding = {}.
  - base = join_base(left.base, right.base).
  - has_secret_term = left || right.
  - has_unblinded_secret_hash = left || right.
- **Binary ***:
  - Scalar × Scalar: affine = {} (any multiplication kills affine — B-4); residue =
    left.residue_nonce_deps ∪ right.residue_nonce_deps ∪ keys(left.affine) ∪ keys(right.affine)
    (every nonce anywhere on either side lands in residue — so `0 * k` (affine={}), `2 * k`
    (affine={}), `k * x` (affine={}) all kill nonce structure); hash_blinding = {};
    base = join_base(left.base, right.base);
    has_secret_term = left || right; has_unblinded_secret_hash = left || right.
  - Scalar × Point / Point × Scalar:
    - **Generator carve-out**: if the Point operand is a declared
      `Symbol::GroupGenerator` symbol (symbol identity, NOT string match — B-7), then
      the result is **Public**: base = Public, affine = {}, residue = {}, hash_blinding = {},
      has_secret_term = false, has_unblinded_secret_hash = false. CLEARED nonce_deps
      — `R = k*G` must NOT spend nonce k. Symmetric for `Point * Scalar`. (B-7)
    - **Non-generator Scalar × Point / Point × Scalar**: affine = {} (kills affine);
      residue = left.residue ∪ right.residue ∪ keys(left.affine) ∪ keys(right.affine);
      hash_blinding = {}; base = join_base(left.base, right.base);
      has_secret_term = left.has_secret_term || right.has_secret_term;
      has_unblinded_secret_hash = left || right.
      `1 * (a * B)`: join(Public, Secret) = Secret ✓ — no DH-secret laundering. (B-7)
  - Point × Point → type error.
- **Binary == / !=**: ty = Bool; affine = {} (any comparison kills affine);
  residue = left.residue_nonce_deps ∪ right.residue_nonce_deps ∪ keys(left.affine) ∪ keys(right.affine);
  hash_blinding = {}; base = join_base(left.base, right.base) — noninterference:
  Public == Public → Public; any secret/nonce/masked operand → Secret; nonce_deps = union.
  has_secret_term = left.has_secret_term || right.has_secret_term;
  has_unblinded_secret_hash = left || right. (B-8) The result Bool is never an implicit
  send; asserts accept Bool of ANY label (Section 3.5).
- **Call(`inv`, e)**: ty = Scalar; affine = {} (inv kills affine — B-6); residue =
  e.residue_nonce_deps ∪ keys(e.affine) ∪ e.hash_blinding; hash_blinding = {};
  base = e.base (any Nonce upgraded to Secret); has_secret_term = e.has_secret_term;
  has_unblinded_secret_hash = e.has_unblinded_secret_hash.
  Static `inv(0)` or `inv(-0)` (literal int zero) → Pass 2 error. (A-6)
- **Call(`hash`/`hash_scalar`, tag, args...)**: Tag must be a non-empty string literal;
  arity ≥ 2 (tag + ≥ 1 payload); payload args typed Scalar | Point | Bytes. (B-12)
  Result ty = Bytes (hash) / Scalar (hash_scalar).
  Result Flow:
  - If **≥ 1** payload arg is a **direct unscaled Nonce binding** (an Ident whose stored
    binding is BindingKind::Nonce, NOT an arbitrary nonce-tainted expression — so
    `0 * blind` does NOT blind) whose `NonceId` is in state Unused, AND
    **≥ 1** payload arg has has_secret_term == true → **Hash-Masked**:
    - hash_blinding = set of those direct nonce binding NonceIds (all of them, not just
      the first — R-3);
    - affine = {};
    - residue = ⋃ payload args' all_nonce_deps() (INCLUDING the blinded NonceIds —
      so a later send of a NON-hash expression derived from this value still sees them);
    - base = Secret;
    - has_secret_term = true (the hash blinds a genuine secret by contract);
    - has_unblinded_secret_hash = false;
    - The value is Hash-Masked; at send time all blinded NonceIds transition
      Unused → HashBlinded (with the binding_id AND the committed_secrets list recorded).
  - Else (any base != Public, no qualifying direct-nonce arg): base = Secret if any
    payload arg is Secret-base or has nonce_deps, else Public;
    affine = {}; hash_blinding = {};
    residue = ⋃ payload args' all_nonce_deps();
    has_secret_term = any payload arg with has_secret_term == true;
    has_unblinded_secret_hash = any payload arg with has_secret_term == true
      (i.e., unblinded = hash with Secret args and NO valid direct-nonce blinding);
  - If **every** payload arg is base=Public and has no nonce_deps and affine = {} and
    has_secret_term = false → Public (has_unblinded_secret_hash = false).
- **Unknown call** → Pass 2 error.

`join_base` (commutative):
- `Error` with anything → `Error` (poison).
- `(Public, Public)` → `Public`.
- Any pair containing `Secret` or `Nonce` → `Secret`.

### 3.4 Flow of a Binding
- The binding's Flow is exactly the Flow of its RHS (with the binding-kind override in
  3.2). Persistence across steps: per role (Section 8).
- `let k2 = k;` where k is a Nonce binding is allowed ONLY as an aliasing of the same
  `NonceId` — the alias carries the SAME Flow (affine = {k_id: 1}), so consuming k2
  consumes k. BindingKind::Let with BindingKind::Nonce RHS is NOT allowed to introduce
  an independent nonce: `nonce k2 = k;` is a Pass 1/2 error (B-1). Nor may `secret`/`public`
  bindings aliased from nonces sneak in.
- `secret` binding absorbs the affine form (affine={}); secret bindings are never Masked.

### 3.5 Assertions
- `assert expr;` in LocalStmt::Assert, local `verify Role`, and global `verify`:
  - expr MUST type-check as `Ty::Bool`.
  - expr must NOT contain a `random(...)` call. (A-5)
  - assert accepts Bool of ANY security label (assertions do not transmit on the wire —
    diffie_hellman.mb `assert Alice.shared_a == Bob.shared_b;` is legal). (B-8)
  - Assert taint carries no special meaning — asserts never transmit.

## 4. Sending & Reveals

### 4.1 SendStmt rules
For each SendStmt `[reveal] A -> B : v1, v2, ... ;`:
1. A and B must be declared roles; A ≠ B; B must resolve to a declared role (two-phase —
   A-5). (A-5 — see Section 10)
2. All vars `vi` must be in A's scope (owned bindings + knows + received — Section 8).
3. All vars in one `SendStmt` must be distinct (B-6/A-6).
4. Receiver knowledge update (Section 4.4): for each `vi`, B must NOT already have a
   same-named binding — collision is a Pass 1 error — UNLESS B already received the
   identical symbol from the same sender with matching type (idempotent re-send — A-3).
   Pass 1 compares `(sender_role_id, source_binding_id)`, not types (Pass 1 carries no
   types).

5. Security check on each `vi`, dispatching **solely on `Flow`** (never on `BindingKind`):

   **(a) `flow.is_public()`** → Public send. No reveal needed. If `reveal` present →
   warning (redundant).

   **(b) `flow.is_masked()` (Affine-Masked or Hash-Masked)** → Masked send. `reveal` →
   warning (redundant), still sends, still consumes:
   - Affine-Masked: consume ALL NonceIds in `flow.affine` (exactly one), and ALL
     `flow.residue_nonce_deps`?? — NO: only the affine nonce `id` is consumed.
     Residue nonces are unrelated (they were already absorbed). Actually the affine
     nonce is the ONLY consumption: `Unused → LinearlyConsumed { binding_id }`.
     If already LinearlyConsumed (different binding), HashBlinded in a different
     commitment, or Revealed → Pass 3 error.
   - Hash-Masked: consume ALL NonceIds in `flow.hash_blinding`. Each `Unused →
     HashBlinded { binding_id, committed_secrets: [secrets hashed in that commitment] }`.
     If already LinearlyConsumed, or HashBlinded in a different binding, or Revealed →
     Pass 3 error. Re-sending the SAME binding is idempotent → no re-consumption (A-3).
   - Affine send requires `has_secret_term == true` and `id ∉ residue` (the affine-Masked
     predicate itself, Section 3.1). Raw `k` (affine {id: 1}, base=Nonce, has_secret_term=false)
     fails the predicate solely via `has_secret_term == false` and dispatches to Nonce case
     (c) — never through (b). (This closes the raw-nonce-exposure class — A-6.)
   - Hash send where the hash args contain no Secret term → impossible by the hash rule
     (Hash-Masked requires a Secret arg).

   **(c) `flow.base == Nonce`** (covers `let k2 = k`, `let k3 = -k`, aliasing — the
   Flow carries the NonceId) → Nonce send:
   - Non-revealed `A -> B : k;` → Pass 3 hard error (raw nonce never sent) — always.
   - `reveal A -> B : k;` → allowed iff k.state ∈ {Unused, HashBlinded, Revealed}
     (rejecting LinearlyConsumed) — passing multi-party commit-reveal (B-11, R-3).
     On reveal → k.state transition to Revealed (permanent) IF not already Revealed
     (idempotent).
   - If k was HashBlinded and the secrets hashed with k are never revealed in the
     protocol → emit warning (B-11).

   **(d) `flow.base == Secret`** (covers `secret x` and any non-Masked `let` binding
   with base == Secret, such as `let v = 2 * k;` or `let v = k + 0;` or `let v =
   hash(...)`) → Secret send:
   - Non-revealed `A -> B : v;` → Pass 3 hard error.
   - `reveal A -> B : v;` → allowed iff NO nonce_id in `flow.all_nonce_deps()` is in
     state Unused or LinearlyConsumed. If any such nonce is present → Pass 3 hard error
     (key-recovery-compounding).
   - HashBlinded/Revealed nonces present → allow (the nonce is already deliberately
     revealed as part of a commitment-opening; repeating that reveal later is idempotent).
   - If `flow.has_unblinded_secret_hash` is true → emit warning (A-2, at reveal site).

6. Receiver knowledge update (after security check succeeds): each sent `vi` — all four
   cases (Public/Masked/Secret/reveal/Nonce/reveal) — is inserted into B's persistent
   scope as Public. Sender A's own binding remains secrecy-correct (sender bindings are
   NOT declassified by `reveal` — A-3). The sender binding's own dispatch stays
   secrecy-correct.

### 4.2 Reveal declassification
`reveal` is the ONLY way a Secret is exposed. Public bindings need no reveal.
Reveal of a Public or Masked binding (without changing state) is a warning — the
expressive intent is redundant — and is permitted.

### 4.3 Nonce state machine
Each `NonceId` is tracked with:
```
NonceState := Unused
           | HashBlinded { binding_id, committed_secrets: Vec<BindingId> }
           | LinearlyConsumed { binding_id }
           | Revealed
```
- Unused → LinearlyConsumed: affine consumption at send of an affine-Masked Flow.
- Unused → HashBlinded: hash-blinding at send of a hash-Masked Flow.
- Unused/HashBlinded/Revealed → Revealed: direct reveal of the Nonce binding (idempotent
  if already Revealed).
- LinearlyConsumed → Revealed is NOT allowed (key-recovery — B-11).

### 4.4 Receiver collision enforcement (B-12)
Inserting a received variable `v` into receiver `B`'s scope fails if B already owns /
received / knows any binding with the same name `v`, with the two exceptions:
- B already received the identical symbol from the same sender with matching type via
  the same `(sender_role_id, source_binding_id)` — idempotent re-send — A-3.
- B already received the same symbol from the same sender via a different send — A-3
  (idempotent).
All other collisions (B owns `v`, B knows `v`, B received `v` from a different binding)
are Pass 1 errors.

### 4.5 Idempotence & declassification
- Re-sending the identical binding to an already-known receiver: permitted, no
  re-consumption (A-3).
- After `reveal A -> B : x;`, the sender's local `x` binding remains Secret (sender
  must re-reveal for a different receiver). (A-3)

## 5. Expression domain rules
- `assert` in verify blocks contains no `random()`. (A-5)
- `assert` in LocalStmt::Assert (inside a step's RoleBlock): expr must type-check as Bool.
- SendStmt vars in a same step (in declared order): receiver knowledge is updated
  immediately for subsequent items in the same step and later steps (A-5).
- Steps execute items in declared order (no reordering).

## 6. Scoping

- **Global scope**: protocol name, group generators (one symbol per group).
- **Role scope** (persistent): role-level bindings + step-local bindings + received
  bindings + knows imports. No step-to-step shadowing (rebind = error).
- **Step-local scope** does NOT exist in the v1 analysis — every binding created in a
  step persists for the owning role after the step ends (bad_nonce_reuse requires it).
- **Data persistence of receiver knowledge**: after `A -> B : v`, B knows `v` (Public
  semantics). Sender A's binding is NOT declassified by a reveal.
- **Global verify `verify { ... }`**: only Qualified `Role.var` references (no plain
  role-owned identifiers) + plain identifiers for global group generators (B-9).
  Every other plain identifier is a Pass 1 error.
- **Local verify `verify Role { ... }`**: RoleScope (owned + knows + received) **with
  global-groups fallback** (declared group generators are resolvable — e.g. `assert s * G == R + c * X;` in schnorr.mb); Qualified refs forbidden (B-9).
- **RoleBlock**: role must be declared; statements checked in that role's current
  point-in-step scope. Sends in the same step update receiver knowledge immediately for
  subsequent items in the same step and later steps.
- **SendStmt**: from/to roles must be declared; self-send prohibited.

### 6.1 Verify blocks
- Global verify: Qualified refs + group generator plain idents only.
- Local verify: role scope (owned + knows + received) **with global-groups fallback**; qualified refs forbidden.

### 6.2 Role-level bindings
- Role-level binding names must be unique within that role's scope (Section 1).
- Role-level bindings persist across all steps.

### 6.3 knows (two-phase Pass 1 processing)
1. Pass 1a: declare all roles (empty), register all role-level bindings (no knows yet).
2. Pass 1b: resolve `knows Owner.Var` statements:
   - Owner must be declared; Var must be declared by Owner.
   - Owner's Var must be syntactically `BindingKind::Public` (syntactic check, no Pass 3
     flow needed — A-5, R-4).
   - Self-knows (`knows A.x` inside role A) → Pass 1 error. (A-5)
   - Forward-knows (Verifier declared before Prover) → allowed; all roles known in Pass 1b.
   - Knows-collisions (same unqualified name imported by two different knowns, or colliding
     with the importing role's own bindings, or colliding with a global group generator)
     → Pass 1 error. (B-12)
   - A knows-imported binding is Public-as-Public.

## 7. Role Environment & Scope (final)

```
RoleScope(Role) = owned_bindings(Role) ∪ received_bindings(Role) ∪ knows_imports(Role)
```
- `v` in RoleBlock or step scope: look up in RoleScope with global-groups fallback.
- Global verify: global scope (group generators) + qualified references.
- Local verify: RoleScope **with global-groups fallback**.
- Qualified refs in global verify: check role exists and target var is in role's final
  post-step scope. (B-9)

## 8. Step & Role-Block

- RoleBlock: role must be declared; statements checked in that role's current
  point-in-step scope.
- SendStmt: declared `[reveal] A -> B : v1, v2, ... ;` with declared roles; self-send
  prohibited.
- Steps execute items in declared order.

## 9. Diagnostics

Errors (Pass 1/2/3): unknown identifiers, unknown roles, unknown callee, duplicate
declarations (group/role/step — global scope; group/role — reserved names; bindings —
per role), type mismatch, unbound verify scope, send in bad direction/role, unknown
curve, binding/name/shadowing/collision, nonce double-use, unmasked secret send,
reveal conditions, malformed group/role/step/verify relationships, bad type annotations,
bad hash arity/tag/payload shape, static `inv(0)`, reserved name shadowing,
qualified-ref-in-local-block, `random()` in compound/asserted/verify, `Ty::String` in
SendStmt or type annotation, send of a global group generator.

Warnings (Pass 3): dictionary-attack on unblinded hash (at send/reveal site — A-2),
low-entropy DLog secret advisory warning (A-2), redundant reveal (A-3).

Duplicate vars in one SendStmt is an ERROR. Diagnostics are sorted by span and severity
for deterministic output.

## 10. Guarantees & Non-Goals
Phase 1 proves: **static role-knowledge isolation, algebraic type safety, passive
confidentiality of `secret` bindings (assuming high-entropy `random` sources), and
single-use affine/hash nonce hygiene with cancellation detection.** It does NOT prove:
active/computational security, UC/ProVerif-style protocol soundness, Fiat-Shamir safety
(Phase 3 — A-1), side-channel absence, or correctness of the runtime/crypto (Phase 2).

The `x * G -> Public` DLog carve-out requires the secret to be of high entropy
(`random(Scalar)` from OsRng / WASM CSPRNG — Phase 2); low-entropy DLog secrets
(e.g. `secret bit = 1`) are a trusted-assumption hazard and are flagged with an advisory
warning (A-2).

## 11. Poison semantics (A-1)
- Any subexpression whose leaves failed Pass 1 (unknown identifier) or Pass 2 (type
  error) propagates `Ty::Error` / `BaseLabel::Error` silently.
- Pass 2/3 never emit cascades on error-poisoned subexpressions.
- Pass 1 errors are still collected and reported (only cascades are suppressed).

## 12. Binding Metadata
- Every binding records: `BindingKind`, `name`, `ty`, `base` (BaseLabel), `affine`
  (BTreeMap<NonceId, i64>), `residue_nonce_deps` (BTreeSet<NonceId>), `hash_blinding`
  (BTreeSet<NonceId>), `has_secret_term`, `has_unblinded_secret_hash`,
  `derived_from_random` (bool — whether the binding's RHS is a direct `random(Scalar)`
  or `random(Bytes)` call; used only to drive the low-entropy DLog advisory warning
  at the carve-out site).
- Every NonceId records: `NonceId`, `role_id`, `binding_name`, `state`, `binding_id`.
- `Symbol` identity for the generator carve-out distinguishes the declared
  `Symbol::GroupGenerator(GroupId)` from any other Point.

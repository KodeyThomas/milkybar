# Part A — Stage S1: call-by-value `fn` expansion and sound oracle programming

Status: **PROPOSED FOR IMPLEMENTATION** — this document is complete on its own,
makes no reference to any later stage, and is intended to be approved or rejected
as written. Reviewers should judge every claim here.

Baseline verified against `main` at `4fb5065`: `runtime.rs`, `attack.rs`,
`analyzer.rs`, `parser.rs`, `ast.rs`, `lexer.rs`, `token.rs`, CLI `main.rs`.
No implementation code is proposed here.

## A0. What S1 is, and what it is not

S1 adds two things and nothing else:

1. A **bare `fn`** declaration, a call-by-value macro over the *existing* protocol
   expression grammar (no new types, values, operators, builtins, or statements),
   expanded on the AST before analysis through one new internal expression node.
2. A **fix to oracle programming** in `attack.rs` for `hash_scalar`, the only
   random oracle in the language today, governed by the rule in A5. The fix is
   independent of macros but is part of S1 because macros are what make duplicate
   oracle calls easy to write.

Explicitly **not** in S1: `model` clauses, interpreted/statement bodies, `u64`,
bit operations, arrays, loops, conversions, `primitive` symbols, equations,
properties, `native` specs, `use`/library files, `random` inside a `fn` body,
any change to `hash_values` (`runtime.rs:427`) or to the existing `hash`,
`hash_scalar`, `inv` semantics, any change to `examples/` outputs.

The one CLI/behaviour change is scoped so that no existing example output moves
(A6).

---

## A1. Surface syntax and AST additions

```
fn tag_mac(key: Bytes, msg: Bytes) -> Bytes { hash("tagmac/v1", key, msg) }
```

- `fn` is a new top-level item, allowed among the items of `protocol { … }` (any
  position; declaration order is irrelevant because calls are resolved after the
  whole protocol is parsed). A library file is not introduced in S1.
- Syntax: `"fn" IDENT "(" (IDENT ":" tyname ("," IDENT ":" tyname)*)? ")" "->" tyname "{" expr "}"`
  where `tyname` is one of `Scalar`, `Point`, `Bytes`, `Bool`. `String` is not a
  parameter or return type (it is not a `Ty` value type, `analyzer.rs:60`);
  generators and builtins are not types.
- The body is **one expression** of the existing protocol expression grammar:
  `Int`, `Bool`, `String` literals, `Ident`, `Unary`/`Binary` (`+ - * == !=`),
  and `Call`. Legal callees in a body are: another declared `fn`, or the builtins
  `hash`, `hash_scalar`, `inv`. The callee `random` is rejected at definition
  (A2). `Qualified` (`Role.var`) is rejected at definition (arguments are how
  values enter a `fn`). No other grammar production is added.

AST (`ast.rs`), all new types local to the front end:

```
struct FnDecl { name: Ident, params: Vec<FnParam>, ret: TyName, body: Expr, span: Span }
struct FnParam { name: Ident, ty: TyName, span: Span }
enum TyName { Scalar, Point, Bytes, Bool }
Protocol.fns: Vec<FnDecl>

enum ExprKind {
    … existing variants unchanged …,
    Let { name: String, param_ty: TyName, value: Box<Expr>, body: Box<Expr>, span: Span },
    Check { ty: TyName, inner: Box<Expr>, span: Span },
}
```

`Let` and `Check` are **internal nodes with no surface syntax**: the parser never
produces them. `Let` means "evaluate `value` once, bind the fresh name, evaluate
`body`". `Check` is a type assertion with identity semantics, used to check the
declared return type at each call. Fresh names are `$0`, `$1`, …; the lexer's
identifier start is ASCII alphabetic or `_` (`lexer.rs:236`), so `$` cannot occur
in source and a fresh name can never capture or collide with a user identifier.
`token.rs` gains `Fn`; `lexer.rs` maps `"fn"` to it.

---

## A2. Definition checks and the expansion algorithm

### A2.1 Checks at definition (all errors, at the `fn` span unless noted)

1. `fn` name is not in `RESERVED_NAMES`, not another `fn`, not a role, step or
   generator name; `fn` names are added to the dynamic reserved set so bindings,
   `knows` and parameters cannot shadow them.
2. Parameter names are distinct, not reserved, not equal to a `fn` or generator
   name; each parameter type and the return type is a valid `tyname`.
3. **Free identifiers.** An `Ident` in the body that is not a parameter must be a
   group generator declared in the same protocol. Any other bare identifier is an
   error ("free identifier `x` in `fn` body; only parameters and generators are
   in scope"). In call position the callee must be a declared `fn` or one of
   `hash`, `hash_scalar`, `inv`; call-position `random`, or a call to a role,
   generator or unknown name, is an error. Calls to a `fn` may appear before its
   declaration: the call graph and free-identifier checks run after all items are
   parsed.
4. `random` may not appear anywhere in a body (directly or through a callee, by
   induction — `random` is not an allowed callee). Error: "`random` is a binding
   form; use it as the RHS of a `nonce`/`secret` binding, not inside an `fn`".
   Consequence: expansion can never introduce a `random(...)` call into a binding
   RHS, so the existing direct-RHS rule (`analyzer.rs:938` `validate_direct_random`)
   and `is_random_call` (`attack.rs:653`) need no change.
5. `Qualified` (`Role.var`) anywhere in a body is an error.
6. **Call graph acyclic.** Build the graph over declared `fn`s (edges to `fn`
   callees); a self-loop or cycle is an error naming the cycle (checked at
   definition by DFS).
7. Duplicate `fn` names are an error.

### A2.2 Expansion

`expand.rs` runs as a whole-AST transformation between parsing and every consumer
(`lib.rs` ordering: parse → expand → analyze / run / attack). For every
`ExprKind::Call` whose callee is a declared `fn` (builtin calls are left alone):

1. Expand each argument expression first, left to right.
2. Check arity: number of arguments equals number of parameters, else an error at
   the call span.
3. Allocate fresh names `$k … $k+n-1` for this call site.
4. Rename each parameter `p_i` to `$_{k+i}` in a copy of the body, then recursively
   expand calls inside that copy (nested calls introduce their own fresh names).
5. Produce, with `Check { ty: ret, … }` around it:

```
Check { ty: ret_ty,
  inner: Let { name: "$k", param_ty: p_0.ty, value: arg_0,
    body: Let { name: "$k+1", param_ty: p_1.ty, value: arg_1,
      body: … body_copy … } … } }
```

Properties, each pinned by a test in A7:

- **Each argument expression occurs exactly once in the expanded AST**, as the
  `value` of its own `Let`; the body copy contains only occurrences of the fresh
  `Let` names. A zero-parameter call has an empty `Let` chain: `Check` wraps the
  body copy directly. Evaluation is therefore call-by-value, left to right, and each
  argument (including a `hash_scalar` call or an `inv`) is evaluated once however
  many times its parameter appears in the body.
- An **unused parameter** still has its `Let`: the argument is evaluated (and
  type-checked) even if the body never reads it.
- **Hygiene**: renaming only touches the function's own parameter identifiers in
  its body; fresh names cannot be produced by the lexer; no capture is possible
  in either direction.
- **Bounds are incremental.** Expansion maintains a node counter and a call-depth
  counter. Every node the expansion constructs or copies increments the counter
  and aborts with an error as soon as it exceeds `MAX_EXPAND_NODES = 8192`
  ("`f` expands beyond 8192 nodes; factor the function"); nesting depth beyond
  `MAX_EXPAND_DEPTH = 32` aborts before recursing ("call nesting exceeds 32").
  A doubling chain of functions therefore fails after about 8193 nodes, not after
  `2^32`.
- **No partial expansion is observable**: an expansion error is a parse-stage
  error; no consumer ever sees an AST containing unexpanded `fn` calls or a
  half-expanded tree. After successful expansion, no `ExprKind::Call` has a `fn`
  callee, and `Protocol.fns` bodies are not consulted by any consumer (expansion
  can remove them from the working AST or mark them unvisited; consumers must
  ignore `protocol.fns`).

---

## A3. Static analysis (`analyzer.rs`)

### A3.1 `Let` and `Check` in the two expression analysers

`expr_flow` (role/local scope) and `expr_flow_global` (verify blocks, where
generators and `Qualified` are allowed in arguments) both gain the same two arms,
computed by one shared helper so they cannot diverge:

- `Check { ty, inner }`: compute `f = flow(inner)`; if `f.ty != ty_from(ty)` emit
  an error at the node span ("expected `{ty}`, found `{f.ty}`") and return poison;
  otherwise return `f` unchanged.
- `Let { name, param_ty, value, body }`:
  1. compute `fv = flow(value)` in the current scope; if poisoned, return poison;
  2. if `fv.ty != ty_from(param_ty)` emit an error at `value.span` ("expected
     `{param_ty}`, found `{fv.ty}`") and return poison;
  3. push an alias entry `name → (fv.clone(), direct_binders(value))` on a
     scoped stack in the analysis context;
  4. compute `fb = flow(body)` (identifier lookup consults the stack top-down
     before the role binding scope; `$` names cannot collide, so order is
     unambiguous);
  5. pop the entry and return `fb`.

Scoped stack discipline: the entry exists only while the body is analysed, so it
never leaks into later bindings, and an error inside the body still pops. Nested
`Let`s nest entries; a `$` name is unique per expansion so a lookup never
ambiguously matches two entries. The expanded program produces the same
diagnostics as if the argument expression were written at each parameter
occurrence, except that an argument containing an error is analysed once (so its
diagnostic is reported once), and runtime and attack evaluate the argument once
(A4).

Corollaries that give the existing invariants for free:

- The returned `Flow` is the body's flow with every parameter occurrence carrying
  a clone of the argument's flow. Affine coefficients over `NonceId`s, residue
  nonce deps, `has_secret_term`, `has_unblinded_secret_hash`, `hash_blinding`,
  `hash_committed_secrets`, `generator`, and `derived_from_random` all combine
  exactly as the existing operators combine them on the argument expressions. No
  new `NonceId`, binding or state is created by a `Let`.
- A nonce passed as an argument remains the *same* `NonceId` and the same
  `BindingKind::Nonce` binding. `f(k)` with body `k + 1` yields affine `{k: 1}`;
  body `k + k` yields `{k: 2}` (not affine-masked, so the existing send rule
  errors); body `hash("t", k)` has the argument's binder set `{k}` and is
  hash-masked exactly as `hash("t", k)` is today, consuming `k`'s `NonceState`
  once. Nonce reuse across two outputs, `inv(k)`, sending `k` bare, reveals, and
  the `NonceState` transitions are all handled by the untouched existing code,
  now fed the argument's flow/binder identity.

### A3.2 Direct binders through `Let` (replacing the direct-ident test)

The direct-nonce blinder rule in `flow_hash` (`analyzer.rs:1545`) and
`flow_hash_global` (`:2358`) currently tests whether an argument expression is
`ExprKind::Ident` naming a role-scope binding of kind `Nonce`. That test would see
`$0` and find no role binding, so macros could never pass a nonce to `hash`. It is
replaced by a recursive helper over the expanded AST:

```
direct_binders(expr) -> BTreeSet<BindingId>:
  Ident(name):   if name is on the Let alias stack → the stored binder set
                 else if name is a role binding in scope → { its BindingId }
                 else ∅
  Let { name, value, body }:  push alias(name → direct_binders(value)); r =
                              direct_binders(body); pop; return r
  Check { inner, .. }:        direct_binders(inner)
  anything else (Int, Bool, String, Unary, Binary, any Call): ∅
```

The existing rule then reads: an argument is a direct nonce binding iff
`direct_binders(arg) == { id }` and binding `id` has kind `Nonce`. Everything
else in `flow_hash` is unchanged. Consequences: a nonce survives any number of
macro wrappers and nested `Let`s; arithmetic (`k + 0`, `-k`) has empty binder set
and is not a direct nonce (as today, it is a residue, not a blinder); a macro
cannot launder a secret into a blinder because the helper only returns role
bindings, and the rest of `flow_hash`'s secret/self-blinding checks are
untouched.

### A3.3 Every other expression walker

Adding two `ExprKind` variants changes exhaustive matches at compile time; the
reviewer must check that the following non-exhaustive or predicate walkers are
updated (or proved vacuous) as stated:

- `expr_flow` / `expr_flow_global` — A3.1.
- `collect_secret_binding_ids` (used for `hash_committed_secrets`) — descend into
  `Let.value` and `Let.body`, ignoring unresolvable `$` idents (the real secret
  binding is named in `value`).
- `contains_random`, `contains_qualified` — traverse `Let.value` and `Let.body`
  (provably false at this point by A2.1(4)/(5), but the walkers must not have a
  catch-all that would make them lie if that invariant ever changed).
- `validate_direct_random` / `is_bare_random_call` — `Let`/`Check` around a
  `random` call cannot occur (A2.1(4)); the function returns "not a bare random
  call" for `Let`/`Check`. `compute_random_binding_flow` and `compute_nonce_flow`
  therefore reject any `fn`-call RHS containing randomness (there is none) exactly
  as they reject other non-random expressions today.
- `Analyzer` global assertions / `process_verifies`: use `expr_flow_global`, which
  now handles `Let`; a `fn` call in `verify` works with `Qualified` arguments
  because arguments are analysed in global scope before the `Let` body, exactly
  as a generator or `Role.var` operand is analysed today.

No analyzer rule outside these points changes; in particular `is_public`,
`is_affine_masked`, `is_hash_masked`, `join_base`, the send branches
(`analyzer.rs:1740-2100`), the `NonceState` machine, and `RESERVED_NAMES` usage are
untouched.

---

## A4. Runtime and attack-engine evaluation of `Let` and `Check`

Both evaluators are extended with the same two cases; neither changes any existing
case.

- **Runtime** (`runtime.rs` `eval`): `Let` evaluates `value` once in the current
  environment, checks the runtime type against `param_ty` via `Value::type_name`
  (so `run --unchecked` still rejects an ill-typed argument with a fatal
  diagnostic instead of binding a wrong value), saves any previous binding for the
  fresh `$` name (none can exist in source; still save/restore defensively),
  inserts the value, evaluates `body`, restores, and returns the body's value.
  `Check` evaluates `inner`, checks `type_name` against `ty` (fatal diagnostic on
  mismatch), and returns the value.
- **Attack engine** (`attack.rs` `Ctx::eval`): `Let` evaluates `value` once to a
  `Dual` (so a `hash_scalar` or `inv` inside an argument is evaluated and interned
  once), checks the sort of `Dual.sym` against `param_ty` (mismatch is `Ev::Fatal`,
  the existing ill-typed behaviour), inserts the `Dual` into a cloned small
  environment (the fresh `$` cannot clash), evaluates `body`, returns its `Dual`.
  `Check` evaluates `inner`, checks the sort, returns the `Dual`.

Because `Let` is in `ExprKind`, the exhaustive `match` in `Runtime::eval` and
`Ctx::eval` fails to compile until these arms exist; there is no catch-all path.

`is_random_call` is untouched and never sees a `Let` (`fn` bodies cannot contain
`random`; a `random` call is only ever the direct RHS of a binding).

---

## A5. Oracle programming: memoised, per-session, frozen, commitment-dependent

### A5.1 What the baseline does, and the two defects (verified)

`attack.rs:248-250`:

```
if to_scalar && self.program_oracle {
    return Ok(self.fresh_scalar(format!("programmed-oracle:{tag}"), true));
}
```

`ctx.program_oracle` is `false` during the shared `longterm` evaluation
(`attack.rs:700-744`) and in session 0; it is set `true` only while evaluating a
statement of the rewound role in session `s > 0` (`attack.rs:766-778`), and reset
to `false` for asserts and for all other roles. The rewound role's `random(...)`
bindings are cached in `random_cache` at session 0 (`attack.rs:750-783`) and
replayed unchanged in session 1.

Two defects follow, both producing a **false soundness `HOLDS`** on a broken
protocol:

1. **Not a function within a run.** Every `hash_scalar` evaluation in a rewound
   binding returns a fresh random scalar, with no memoisation. Two evaluations of
   the same query in one expression give `c1 ≠ c2`. A macro whose parameter is used
   twice (`fn zero(c) { c - c }`) or a directly duplicated `hash_scalar(...) -
   hash_scalar(...)` makes the prover answer `s = k + (c1 - c2)·x`; the extractor
   computes `(s1 - s0)/(c1 - c2) = x` and prints `HOLDS`, although the protocol
   prover actually sends `s = k` and anyone can forge.
2. **Inconsistent across the fork and reprogrammable when constant.**
   `longterm` answers a query with concrete hash atom `A` (`program_oracle =
   false`); session 1 re-evaluates the same query in a rewound binding and mints a
   fresh `B ≠ A`, giving two values for one input in one session. And session 1
   reprogrammes a query whose arguments depend on no session nonce at all (for
   example `hash_scalar("t", X)`), so a protocol whose challenge ignores the
   commitment gets a spurious fresh-challenge extractor and prints `HOLDS` even
   though anyone can compute `R = s·G − c·X`.

### A5.2 The S1 rule

All three changes live in `simulate` in `attack.rs` and apply to `hash_scalar`
calls only (`hash` returns `Bytes` and is never programmed in the baseline; its
interning is unchanged).

**Key.** For a `hash_scalar` call, `K = (tag, canonical(arg_syms))`. Two calls in a
run with the same tag and the same argument *symbols* are the same oracle query.
`Sym`/`Poly` do not implement `Hash`/`Ord` today (`Scalar` has no `Hash`); use a
canonical byte encoding of `Sym` (recursive; `Scalar::as_bytes()`,
`RistrettoPoint::compress().as_bytes()`, atom ids, with length tags) as the map
key, or add `Ord` on `Sym`/`Poly`/`Mono` with scalar comparison via bytes. This is
an implementation detail with one tested invariant: equal symbols ⇒ equal key,
unequal ⇒ unequal key.

**Free atoms.** `free_atoms(s)` is the least set of atom ids containing: for
`Sym::Scalar(Poly)`/`Sym::Point(Poly)`, every atom id in every monomial; for
`Sym::Bytes(id)`, `id`; and closed under an atom's recorded `deps`: if atom `a`
has `deps = Some(ds)`, add `free_atoms(d)` for each `d ∈ ds`. A nonce atom has no
deps, so `free_atoms(nonce) = {id(nonce)}`. A `hash("c", R)` Bytes atom therefore
carries the free atoms of `R` through its deps.

**Fork nonces.** `fork_nonces: BTreeSet<usize>` is populated at session 0, in the
rewound role's bindings, for every statement `random(...)` that is cached in
`random_cache` (`attack.rs:781-783`): insert the atom ids of the resulting `Dual`
(the monomial atom ids of a scalar point poly, or the Bytes atom id). These and
only these are the nonces replayed unchanged across the fork. Role-level
(`longterm`) randomness is not cached and is not in `fork_nonces`.

**Frozen pre-fork answers.** While the shared `longterm` is evaluated
(`program_oracle = false`, before the session loop), record each `hash_scalar`
answer in `frozen: Map<Key, Dual>`. (A repeated key in `longterm` is already
deterministic: the same concrete payload hashes to the same concrete value and
`intern` returns the same atom; assert the two duplicates are equal.)

**Per-session table.** Each session `s` owns `table: Map<Key, Dual>`, initialised
as a clone of `frozen`. Every `hash_scalar` evaluation in session `s`:

1. If `table[K]` exists, return it. (Memoisation: the oracle is a function within
   the session; this includes all roles, verifier blocks and asserts.)
2. Else if `program_oracle` is true and `s > 0` and
   `free_atoms(args) ∩ fork_nonces ≠ ∅`, create a fresh attacker scalar as today
   (`fresh_scalar(label, true)`), insert it at `table[K]`, return it.
3. Else compute `val = hash_values(true, tag, concrete_payload)` as today,
   `intern` as today (so equal symbolic calls share the global atom and concrete
   value across sessions), insert at `table[K]`, return the dual.

**Why this is the right rule (argument).** Within a run (A5.2(1)) the oracle is a
deterministic function of its query. Shared pre-fork values (A5.2 frozen) have the
same answer in both runs, so `h0 − query(same input)` is identically zero in both
sessions. The only queries whose answer may differ between the two runs are those
whose input depends on a nonce that the rewind holds fixed (`fork_nonces`), which
is exactly the Forking-Lemma rewind: same commitment `R`, two challenges `c0, c1`.
A query that depends on no fresh commitment is never reprogrammed, so an
accept-without-witness protocol cannot acquire a spurious fresh-challenge
extractor. This remains the baseline's special-soundness probe, now consistent
inside each run and across the fork; it is not a general proof of soundness, and
S1 does not claim to decide protocols outside the fragment the probe already
covers (the existing `schnorr_fiat_shamir.mb` and interactive examples are
unchanged, A7).

Note on the baseline's limitation that is *not* changed: `schnorr_fiat_shamir`
and any Fiat-Shamir protocol whose challenge omits the commitment's peer value
(weak Fiat-Shamir, e.g. `hash_scalar("t", R)` without `X`) still get `HOLDS`,
because the engine cannot express an attacker choosing `X`. That is the existing
documented limitation; A5 does not worsen it.

---

## A6. Scoped `HOLDS` gate for protocols that use `fn`

`attack::attack` computes the analyzer diagnostics (`analyzer::analyze(proto)`).
Let `n` be the number of `Severity::Error` diagnostics and let
`uses_s1 = !proto.fns.is_empty()`. When `uses_s1 && n > 0`:

- every final goal verdict that would be `Verdict::Holds(_)` is replaced by
  `Verdict::Unknown(format!("static analysis reports {n} error(s); a protocol using `fn` must pass `milkybar check` before a HOLDS can be claimed"))`;
- `Attack`/`Unknown`/`Unsupported`/`Vacuous` verdicts are left as computed;
- `AttackReport` carries `static_errors: usize`; the CLI prints the existing
  `note: the static analyzer reports {n} error(s)` line and exits nonzero
  (exit 1) when `static_errors > 0` for such a protocol.

When `!uses_s1` nothing changes: this keeps every existing example output intact,
including `examples/goals/bad_ecdh_leak.mb` whose `secrecy Alice.a HOLDS` is
printed over a check error by the baseline (verified against `examples/goals/expected.txt`:
the gate must not alter any line of that file). Test both sides of this condition.
This scoped form is the template any later construct must adopt before shipping:
a protocol that uses the construct cannot print `HOLDS` when `check` reports an
error.

---

## A7. Files, tests, adversary checklist, approval gate

### Files changed

`token.rs` (`Fn`); `ast.rs` (`FnDecl`/`FnParam`/`TyName`, `Protocol.fns`,
`ExprKind::Let`/`Check`); `lexer.rs` (`"fn"`); `parser.rs` (`parse_fn_decl`,
protocol item arm; no surface `Let`); new `expand.rs` (A2 checks + expansion);
`lib.rs` (ordering); `analyzer.rs` (A3 arms, alias stack, `direct_binders`,
walker updates); `runtime.rs` (A4 eval arms, runtime type checks); `attack.rs`
(A4 eval arms; A5 table/frozen/fork-nonces/commitment test; A6 gate);
`milkybar-cli/src/main.rs` (note/exit for A6). No change to `hash_values`.

### Required tests

1. **Call-by-value and duplication.** `fn zero(c: Scalar) -> Scalar { c - c }`
   and `fn sqdiff(c: Scalar) -> Scalar { c * c - c * c }`: an argument
   `hash_scalar(...)` or `inv(...)` is evaluated once (structural AST test: the
   argument appears once), and the result is identically zero at runtime and
   symbolically in the attack engine.
2. **Hygiene and capture.** A `fn` body referencing an unbound identifier is a
   definition error; a caller binding named like a parameter does not capture;
   nested calls with the same parameter names do not collide; `Qualified` in a
   body is rejected.
3. **Arity, types, return type.** Wrong arity error at call span; argument type
   mismatch reported by the analyzer even when the binding has no annotation
   (`secret x = f(true)` where `f` wants `Scalar`); return-type mismatch error;
   `run --unchecked` still reports the runtime type error from `Check`/`Let`.
4. **Definitions.** Recursion / mutual recursion error naming the cycle; `fn`
   named like a role or reserved name rejected; parameters shadowing generators
   rejected; `random` in a body (direct or through a callee) rejected.
5. **Expansion bounds.** A doubling chain hits `MAX_EXPAND_NODES` promptly (test
   asserts an error, not a hang, and that the reported node count is near 8192);
   deep nesting hits `MAX_EXPAND_DEPTH`.
6. **Labels through expansion.** `fn commit(c: Scalar) -> Bytes { hash("t", c) }`
   called with a nonce consumes that nonce (`HashBlinded`) and reusing it in a
   second commitment errors; called with a secret and no nonce it still takes the
   unblinded-secret-hash path (the existing warning plus the "cannot be sent
   without `reveal`" error); `fn wrap(x: Scalar) -> Scalar { x + 1 }` with a
   nonce produces affine coefficient 1 and can mask; `x + x` produces coefficient
   2 and errors at send; `fn leak(x) { x }` cannot launder a secret.
7. **Global verify.** A `fn` called in `verify` with a `Qualified` argument
   analyses through `expr_flow_global`; a `fn` called in `verify` that contains a
   local-only error still reports it.
8. **Oracle programming (the four adversarial protocols, expected verdicts).**
   - *Macro duplication*: `let s = k + zero(hash_scalar("t", X, R)) * x;` with
     `verify assert s*G == R` — session 0 and 1 give `s = k`; extractor cannot
     derive `x`; `soundness` is **ATTACK** "no extractor", not `HOLDS`.
   - *Direct duplicate call*: `let s = k + (hash_scalar("t", X, R) -
     hash_scalar("t", X, R)) * x;` — same answer twice; **ATTACK**.
   - *Longterm/fork consistency*: role Prover has `let h0 = hash_scalar("t", X);`
     and the step has `let c = h0 - hash_scalar("t", X); let s = k + c*x;` —
     session 1 table is seeded from `frozen`, both queries return the same dual,
     `c = 0`, `s = k`, **ATTACK**.
   - *Commitment-independent reprogramming*: prover uses
     `let c = hash_scalar("t", X); let s = k + c*x;` and verify checks
     `s*G == R + hash_scalar("t", X)*X` — `K` has no atom in `fork_nonces`, so it
     is not programmed; both sessions share the challenge; **ATTACK**.
   - *Positive control*: `examples/goals/schnorr_fiat_shamir.mb` — the session-1
     table returns the programmed challenge to the verify block as well, both
     sessions accept with the same commitment and distinct challenges, and the
     output is the existing `HOLDS` with `linear combination of {s, s}`.
   - *Unit tests*: same key twice returns the identical `Dual`; a longterm query
     equals the session-1 query's dual; `free_atoms` follows `deps` through a
     `hash("c", R)` wrapper to the nonce id; an atom not in `fork_nonces` never
     programs.
9. **No regression.** Full `examples/goals/*.mb` attack output equals
   `examples/goals/expected.txt` line for line (in particular `bad_ecdh_leak`
   keeps its `HOLDS`), and `milkybar check` on every `examples/` file matches its
   current exit status and first line.
10. **Scoped gate.** A protocol that declares a `fn`, uses it, has a static error,
    and would otherwise print a `HOLDS` gets `UNKNOWN` and exit 1; the same
    protocol without the `fn` keeps baseline behavior.

### Adversary checklist for the independent reviewer

1. Duplicate an oracle call by macro, by a nested `fn`, by two calls in one
   expression, and by a `Let`-bound argument used many times; require the same
   answer within a run and no false soundness `HOLDS`.
2. Put a `hash_scalar` query in a role-level binding (shared) and repeat it in a
   step binding of the rewound role; require equality across the fork.
3. Write a challenge that ignores the commitment; require it not to be
   reprogrammed and require no extractor.
4. Try to launder a nonce or a secret through a macro: via a parameter reused
   twice, through a nested `fn`, through `Check`/`Let` wrappers, and via `inv` of
   an argument; require the analyzer's existing nonce-state and secret-send
   errors to fire.
5. Try to get `random` into a binding RHS through a macro or a nested call; require
   a definition error.
6. Try capture/hygiene: caller bindings named like parameters or `$0`; require no
   capture and no collision.
7. Try expansion blow-up: doubling chains, wide fan-out, nested calls at depth 33;
   require immediate bounded errors, never a hang or memory blow-up.
8. Try type mismatch through an unannotated binding and through `--unchecked` at
   runtime; require an error in both.
9. Try a protocol that uses `fn` and fails `check` but has an attack-looking goal;
   require `ATTACK`/`UNKNOWN` are still reported but no `HOLDS`.
10. Re-run every existing example; require byte-identical outputs.

### Approval gate

Implementation may start only after this document receives an independent
APPROVE. The implementation gate is: full test suite green; all ten checklist
scenarios carry tests; `examples/goals/expected.txt` unchanged; a review of the
diff confirming the changed locations are exactly those listed in "Files changed"
and that no feature outside this document is included.

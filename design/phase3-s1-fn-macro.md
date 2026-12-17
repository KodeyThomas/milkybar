# Phase 3 Stage S1 — Hygienic Call-by-Value `fn` Macro (Simplified)

Status: **Minimal S1 specification** — pure AST-to-AST expansion before analysis,
execution, and attack search. Implementation adds narrow handling in
`analyzer.rs` for expansion-generated `$fn_*` bindings; `runtime.rs` and
`attack.rs` are unchanged.

---

## 1. Design Goal and Architecture

S1 adds protocol-scoped pure helper macros (`fn`) that expand entirely at the
AST level inside `crates/milkybar-core/src/expand.rs`, invoked automatically at
the end of `parser::parse` and `parser::parse_str`.

```
source -> parser::parse_str / parser::parse
            -> lexer::lex -> raw parser -> expand::expand -> Protocol (no fns)
                                                                  |
                                   analyzer (narrow $fn_* handling) / runtime / attack
```

- **Minimal downstream handling:** `expand::expand` emits only existing AST nodes
  (`BindingStmt` with `BindingKind::Let` and existing `ExprKind` variants) and
  clears `Protocol.fns`. `runtime.rs` and `attack.rs` are unchanged;
  `analyzer.rs` treats expansion-generated `$fn_*` bindings transparently for
  direct-nonce `hash` blinding, `inv(0)` detection, assert DLog-warning
  suppression, committed-secret collection, and generator-flow lookup. The raw
  parser helpers are private, so no downstream entrypoint can observe an
  unexpanded `fn`.
- **Single integration point:** Every CLI command (`parse`, `check`, `run`,
  `attack` in `crates/milkybar-cli/src/main.rs`) and core test calls
  `parser::parse_str` (or `parser::parse`), both of which run `expand::expand`.
  On any expansion error, `parse_str`/`parse` fails and no partial expansion is
  observable.

---

## 2. Surface Grammar and AST Additions

`fn` is a protocol-level item inside `protocol Name { ... }` (any position;
declaration order relative to `group` and other `fn`s does not matter):

```ebnf
fn_decl    := "fn" IDENT "(" param_list? ")" "->" IDENT "{" fn_let* expr "}"
param_list := param ("," param)* ","?
param      := IDENT ":" IDENT
fn_let     := "let" IDENT (":" IDENT)? "=" expr ";"
```

- `token.rs` adds `TokenKind::Fn`; `lexer.rs` maps `"fn"` to `TokenKind::Fn`.
- `ast.rs` adds `FnDecl`, `FnParam`, `FnLetStmt`, and `pub fns: Vec<FnDecl>` on
  `Protocol`. No new variants are added to `ExprKind`, `RoleItem`, `LocalStmt`,
  `StepItem`, `VerifyDecl`, or `GoalKind`.
- Valid parameter, local-annotation, and return type names are the four value
  types of Milkybar: `Scalar`, `Point`, `Bytes`, `Bool` (`String` is valid only
  as the first literal tag argument to `hash`).
- Writing `secret`, `public`, `nonce`, `reveal`, or `assert` inside a `fn` body
  is rejected at parse time with a diagnostic pointing at that token.

---

## 3. Declaration Checks (All Checked in `expand.rs`)

Before any call site is expanded, `expand::expand` validates every `FnDecl`
(including uncalled functions):

1. **Disjoint names:** Each `fn` name must be distinct, not in `RESERVED_NAMES`
   (`Scalar`, `Point`, `Bytes`, `Bool`, `String`, `random`, `hash`,
   `hash_scalar`, `inv`, `Ristretto255`), and must not collide with any
   declared `group` generator, `role`, `step`, binding, or `knows` target in
   the protocol.
2. **Parameters and locals:** Parameter names and local `let` names within a
   `fn` must be distinct (no shadowing), not in `RESERVED_NAMES`, and not equal
   to any `group` generator or `fn` name. All parameter types, return types,
   and optional local `: Type` annotations must be in `{Scalar, Point, Bytes,
   Bool}`.
3. **Closed scope (no capture):** Inside a `fn` body, every bare identifier
   must be a parameter, a preceding local `let` of that `fn`, or a declared
   `group` generator. Any other identifier is a declaration error. `Qualified`
   (`Role.var`) references are forbidden inside a `fn` body.
4. **Pure callees only (no oracle or randomness):** Allowed callees inside a
   `fn` body are declared `fn`s, `inv`, and `hash`.
   - `random(...)` is rejected at declaration.
   - `hash_scalar(...)` is rejected at declaration (so no `fn` can introduce a
     programmable random-oracle call in `attack.rs` (`program_oracle`), removing all oracle
     reprogramming interactions from S1).
   - `hash(tag, payload...)` is allowed only with a non-empty string literal
     `tag` and `>= 1` payload argument of type `Scalar`, `Point`, or `Bytes`;
     by rules (3)-(4) every payload argument is a pure expression over
     parameters, body `let`s, generators, and literals (no fresh randomness).
   - `inv(x)` requires 1 `Scalar` argument; literal `inv(0)` / `inv(-0)` is
     rejected at declaration (matching `analyzer.rs` `flow_inv`).
5. **Acyclic call graph:** DFS over `fn -> fn` call edges rejects self- and
   mutual recursion, naming the cycle in the diagnostic.
6. **Static body type-checking:** Each `fn` body is type-checked once at
   declaration using Milkybar's exact algebraic rules (`analyzer.rs` `flow_binary`),
   checking every `let` annotation, builtin/callee argument type, and that the
   final result expression matches the declared return type.

---

## 4. Call-by-Value Hygienic Expansion

### 4.1 Supported Call Sites and Restrictions

`fn` calls may appear in any expression inside:
- `RoleItem::Binding` (`role R { ... }`),
- `LocalStmt::Binding` (`step S { R { ... } }`),
- `LocalStmt::Assert` (`step S { R { assert ...; } }`).

Restrictions enforced at call sites:
- **Arity:** Argument count must equal parameter count (error at call span).
- **No `random(...)` in `fn` arguments:** `random(...)` is only valid as the
  direct RHS of a binding (`analyzer.rs` direct-random check); hoisting `let $fn_0 =
  random(Scalar)` would turn a nested `random` into a direct RHS and bypass
  `analyzer.rs` bare-random and assertion checks. `expand.rs` rejects `random` anywhere inside a
  `fn` argument.
- **No `hash_scalar(...)` in `fn` arguments inside `LocalStmt::Assert`:** In
  `attack.rs` (step bindings vs asserts), step bindings run with `program_oracle = rewinding
  && s > 0` while step asserts run with `program_oracle = false`. Rejecting
  `hash_scalar` inside `fn` arguments of a `LocalStmt::Assert` guarantees
  hoisting never changes oracle-programming behavior. (Passing `hash_scalar` to
  a `fn` inside a `Binding` is allowed and evaluated **once**.)
- **No `fn` calls in `verify` or `goal never`:** `VerifyDecl` and
  `GoalKind::Never` have no statement list for hoisted `let` bindings, and
  inline substitution cannot enforce call-by-value or parameter/return types
  without new AST nodes. Calls there are rejected with a `help` hint suggesting
  binding the result in a step block first.

### 4.2 Expansion Transformation

For a call `f(arg_0, ..., arg_{n-1})` with `fn f(p_0: T_0, ...) -> Ret { let
l_0 = e_0; ...; res }`:

1. Expand `arg_0, ..., arg_{n-1}` left-to-right (innermost-first).
2. Allocate globally fresh hygienic names `$fn_k` from a protocol-wide counter.
   Because `lexer.rs` allows only `[A-Za-z_][A-Za-z0-9_]*`, `$` cannot
   appear in source, making capture or collision impossible.
3. Emit hoisted `BindingStmt`s (`BindingKind::Let`) right before the enclosing
   statement:
   - For each parameter `i`: `let $fn_{k+i}: T_i = expanded_arg_i;` (including
     unused parameters, so every argument is evaluated and type-checked once).
   - For each body `let l_j (: U_j)? = e_j;`: rename params and prior locals to
     their `$fn_*` names, recursively expand any nested `fn` calls in `e_j`, and
     emit `let $fn_m (: U_j)? = expanded_e_j;`.
   - For the result expression `res`: rename, recursively expand, and emit
     `let $fn_r: Ret = expanded_res;`.
4. Replace the call expression with `ExprKind::Ident("$fn_r")`.

### 4.3 Spans and Termination Bounds

- **Spans:** Hoisted parameter `ty` annotations and binding spans carry
  `arg_i.span` so `analyzer.rs` (`check_type_annotation`) and `runtime.rs` report caller
  type mismatches directly on the offending argument. Body expressions retain
  their spans in the `fn` body; call-site arity/limit/site errors point at the
  call span.
- **Termination:** Acyclic call graph + incremental limits checked on every
  call and emitted AST node/binding: `MAX_EXPAND_DEPTH = 32` and
  `MAX_EXPAND_NODES = 8192`. Doubling chains abort immediately upon exceeding
  8192 nodes rather than blowing up exponentially.

---

## 5. Security Labels and Analyzer / Attack Engine Interaction

Because `expand::expand` runs before `analyzer.rs`, every expanded protocol is
analyzed by the Phase 1 analyzer (with the narrow `$fn_*` handling below):

- **No secret laundering:** Every hoisted binding uses `BindingKind::Let`,
  which inherits `Flow` verbatim (`analyzer.rs` `BindingKind::Let` branch): `base`, `affine`,
  `residue_nonce_deps`, `has_secret_term`, `has_unblinded_secret_hash`,
  `generator`, and `derived_from_random` are preserved exactly. A `fn` cannot
  turn a `Secret` into `Public` (except via the existing `x * G` DLog carve-out,
  which preserves `derived_from_random` and still emits the A-2 warning on
  low-entropy secrets).
- **Nonce passed through a `fn` argument:** Passing `nonce k` to `f(n: Scalar)`
  emits `let $fn_0: Scalar = k;`. Its `Flow` carries `base: Nonce` and
  `affine: {id(k): 1}` pointing to the original `NonceId` (and diagnostics
  still name `k` via `analyzer.rs` `nonce_binding_name`, which searches for
  `BindingKind::Nonce`).
  - Affine masking (`n + c * x`) works through a `fn` and transitions `k` to
    `LinearlyConsumed` on send; reusing `k` in a second output, doubling it
    (`n + n + x`, coeff 2), or cancelling it (`n - n + x`, empty affine +
    residue) is still flagged by `check`.
  - **Direct `hash` blinding through `fn`:** `flow_hash` follows
    expansion-generated bare-identifier aliases (`let $fn_N = <ident>`,
    including `fn` body local `let` copies) back to the originating
    `BindingKind::Nonce` binding. A nonce passed through a `fn` into `hash(...)`
    is therefore a direct nonce blinder with the same lifecycle checks as
    hand-expanded `hash("t", k, ...)`; reuse is rejected. User-written aliases
    (`let r2 = r; hash("t", x, r2)`) remain conservative as in baseline Milkybar.
- **Expansion-binding transparency (analyzer):**
  - `flow_inv` looks through expansion aliases when checking literal `inv(0)`,
    so `my_inv(0)` matches hand-expanded `inv(0)`.
  - Hoisted `$fn_*` bindings immediately preceding a step `assert` are evaluated
    with DLog warnings suppressed, and `check_local_assert` saves/restores the
    flag, matching hand-expanded assertion diagnostics.
  - `collect_secret_binding_ids` recurses through expansion bindings to the
    underlying user secret bindings (never recording unnameable temporaries),
    and the DLog generator carve-out checks evaluated `flow.generator` rather
    than only a syntactic generator name (so `x * gen()` is recognized).
- **Attack engine safety:** All hoisted bindings are `BindingKind::Let`, so
  `attack.rs` (`public_names`) never exposes intermediate secret arguments
  of a `public` binding. Call-by-value ensures `zero(hash_scalar("t", X, R))`
  evaluates `hash_scalar` **once**, preventing macro-induced oracle
  duplication (`c - c == 0`).

---

## 6. Explicitly NOT in S1

- No changes to `runtime.rs`, `attack.rs`, or CLI commands; `analyzer.rs`
  changes are limited to transparent handling of expansion-generated `$fn_*`
  bindings for hand-expansion diagnostic equivalence, plus type-annotation
  mismatch poisoning to prevent cascaded errors.
- No `hash_scalar`, `random`, `secret`/`public`/`nonce`, `reveal`, `assert`, or
  `Role.var` inside `fn` bodies.
- No `fn` calls inside `verify` blocks or `goal never { ... }`.
- No direct-nonce hash-blinding through user-written aliases (`let r2 = r;
  hash("t", x, r2)`); only expansion-generated `$fn_*` aliases are followed.
- No oracle-programming rewrite in `attack.rs`.
- No recursion, polymorphism, closures, `model`/`primitive`/`equation`/`use`
  imports, loops, arrays, bit operations, or new types/builtins.
- No hiding of `$fn_*` bindings from `milkybar run --trace` output.

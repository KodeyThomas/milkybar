# Milkybar v1 Language Specification

Milkybar is a statically typed, security-explicit DSL for specifying, statically analyzing, and executing cryptographic protocols.

## Design Goals
1. **Explicit security intent in syntax:** Secrets (`secret`), single-use randomness (`nonce`), public parameters (`public`), pre-shared trust assumptions (`knows Role.Var`), and intentional openings (`reveal A -> B: ...`) are first-class syntax.
2. **Strict static typing with local inference:** Algebraic types (`Scalar`, `Point`, `Bytes`, `Bool`) and security qualifiers (`Secret`, `Nonce`, `Public`) are checked statically before execution.
3. **Executable with real cryptography:** Protocols simulate over real primitives (Ristretto255, SHA-256) with optional fault/adversary injection.

## Core Grammar (v1)

```ebnf
protocol      := "protocol" IDENT "{" protocol_item* "}"
protocol_item := group_decl | fn_decl | role_decl | step_decl | verify_decl

group_decl    := "group" IDENT "=" IDENT ";"
fn_decl       := "fn" IDENT "(" param_list? ")" "->" IDENT "{" fn_let* expr "}"
param_list    := param ("," param)* ","?
param         := IDENT ":" IDENT
fn_let        := "let" IDENT (":" IDENT)? "=" expr ";"

role_decl     := "role" IDENT "{" role_item* "}"
role_item     := knows_stmt | binding_stmt

knows_stmt    := "knows" IDENT "." IDENT ";"
binding_stmt  := ("secret" | "public" | "nonce" | "let") IDENT (":" IDENT)? "=" expr ";"

step_decl     := "step" IDENT "{" step_item* "}"
step_item     := role_block | send_stmt
role_block    := IDENT "{" local_stmt* "}"
local_stmt    := binding_stmt | assert_stmt
send_stmt     := "reveal"? IDENT "->" IDENT ":" IDENT ("," IDENT)* ";"

verify_decl   := "verify" IDENT? "{" assert_stmt* "}"
assert_stmt   := "assert" expr ";"

expr          := equality
equality      := additive (("==" | "!=") additive)*
additive      := multiplicative (("+" | "-") multiplicative)*
multiplicative:= unary ("*" unary)*
unary         := "-" unary | primary
primary       := IDENT "(" arg_list? ")"
               | IDENT "." IDENT
               | IDENT
               | INT
               | STRING
               | "true" | "false"
               | "(" expr ")"
arg_list      := expr ("," expr)*
```

## Protocol-Scoped `fn` Macros (Stage S1)
- A `fn` declaration is a pure, typed, acyclic helper macro: parameters, local `let`s and return type use `Scalar`, `Point`, `Bytes` or `Bool`; the body is `let` statements followed by one result expression.
- Bodies may call other `fn`s, `hash`, `inv` and use group generators, but not `random`, `hash_scalar`, `secret`, `public`, `nonce`, `reveal`, `assert`, or qualified `Role.var`; free identifiers must resolve to parameters, earlier locals or generators.
- Calls are call-by-value, hygienic, and expanded before analysis into `BindingKind::Let` `$fn_N` bindings; they are allowed in role/step bindings, step asserts and `fn` bodies, but rejected in `verify` and `goal never`. Expansion is limited to depth 32 and 8192 emitted nodes.

## Types & Builtins (v1)
- **Primitive Types:** `Scalar`, `Point`, `Bytes`, `Bool`
- **Algebraic Operators:**
  - `Scalar + Scalar -> Scalar`, `Scalar - Scalar -> Scalar`, `Scalar * Scalar -> Scalar`, `-Scalar -> Scalar`
  - `Point + Point -> Point`, `Point - Point -> Point`, `-Point -> Point`
  - `Scalar * Point -> Point`, `Point * Scalar -> Point`
  - `T == T -> Bool`, `T != T -> Bool`
- **Builtins:**
  - `random(Scalar) -> Scalar`
  - `random(Bytes) -> Bytes`
  - `hash(tag: String, args...) -> Bytes`
  - `hash_scalar(tag: String, args...) -> Scalar`
  - `inv(s: Scalar) -> Scalar`

## Static Security Rules (Day 2)
1. **Role Knowledge:** Every identifier used inside a role block or single-role `verify Role` block must be owned by, pre-shared via `knows`, or received by that role in a prior step.
2. **Secret Confidentiality:** Sending a `secret`-tainted value over `A -> B: v` is a compile error unless either:
   - it is algebraically masked/hidden (e.g., `x * G`, `hash(...)`, or masked with a fresh `nonce` as in `k + c * x`), or
   - the transfer is explicitly marked `reveal A -> B: v;`.
3. **Affine Nonce Hygiene:** A `nonce` may only blind/mask at most one linear combination sent on the wire; reusing the same `nonce` across two separate outputs triggers a compile error (key-recovery vulnerability).

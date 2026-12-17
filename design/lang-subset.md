# Milkybar Implementation-Tier Language (`lang-subset`)

Specification version: `lang-subset-1` (draft)
Date: 2026-12-17
Status: specification of the **VM-independent front end** implemented in `crates/milkybar-lang`. No bytecode codegen and no VM binding exists in this crate; the machine model is gated on the R1 performance comparison.

Normative vocabulary: **MUST**, **MUST NOT**, **SHOULD** are requirements on the implementation (`crates/milkybar-lang`), its tests, and any future lowering. Anything not fixed here is an unmeasured default to refine against the compiled-VM work.

This document is the companion to `design/north-star-user-defined-curves-and-slh-dsa.md` (the "North Star"; §1.2, §1.4, §1.5, M2/M4) and `design/vm-isa-spec.md` ("the VM spec"; `vm-isa-1`). Where the VM spec fixes the machine, this document fixes the source language and its typed IR, and states exactly what a future lowering must preserve. Where this document is stricter than the North Star, reviewers MUST treat the stricter reading as binding.

---

## 1. Status, scope, and non-goals

### 1.1 What exists

`crates/milkybar-lang` is a self-contained Rust crate with no dependency on `milkybar-core`, so it cannot conflict with the engine (`attack.rs`, `runtime.rs`, `analyzer.rs`, `zk.rs` are untouched by this work). It provides:

| Module | Provides |
|---|---|
| `lexer` | tokens, byte spans, integer/byte-string literals, comments |
| `parser` | recursive-descent parser to an untyped AST |
| `check` | name resolution, type checking, constant folding, recursion rejection, lowering to typed IR |
| `ir` | the canonical **typed structured IR** with a source span on every node |
| `pretty` | deterministic pretty-printer for the typed IR |
| `interpret` | slow, deterministic reference interpreter with fuel/memory accounting and the two outcome classes |
| `u256` | 256-bit unsigned integer carrier used by folding and the interpreter |
| `span`, `token`, `ast`, `types`, `value` | supporting types |

The CLI exposes it as one new subcommand (`milkybar lang check|run|ir <file.mb>`;
`run` also accepts `--fuel N`, `--mem N` and `--depth N` to override the
reference profile for one invocation; library conformance runs use that for
headroom, since a suite that does several 256-bit scalar multiplications in
one test would otherwise meet the default budget). Nothing else in the CLI changed, and no `.mb` protocol file is compiled through this crate: today's protocol language (`SPEC.md`) and its pipeline (`parser` → `expand` → `analyzer`/`runtime`/`attack` in `milkybar-core`) are unaffected.

### 1.2 Scope of the subset

The subset is the *implementation tier* of the North Star §1.2 layer 3, restricted to what M2 asks for plus the shapes M7/M8 will need:

- fixed-width unsigned integers `u8`, `u16`, `u32`, `u64`, `u128`, `u256` with fully defined overflow, division, and shift semantics;
- `bool`, `bytes` (length-delimited byte strings), statically-sized arrays `[T; N]`, and nominal structures with value semantics;
- functions with call-by-value, no recursion, no closures, no generics;
- bounded `for` loops (`for i in a..b`), `if`/`else`, `assert`, early `return`;
- compile-time constants and lookup tables (`const`/`table`);
- `test "name" { ... }` blocks that the reference interpreter executes.

### 1.3 Non-goals (deliberately absent)

`while`, recursion, function values/closures, enums/pattern matching, modules/imports, mutable references or aliasing, RNG, IO, ambient time, floating point, signed integers, sub-byte widths, `u512`/bignum, and any form of code generation. Each is either deferred to a later North Star milestone (M4 structures/enums/generics, M6 closures, M7 bignum, M5 bytecode) or excluded permanently (§1.2 of the North Star: no `unsafe`, no ambient IO).

The front end also does not implement the *label* checker (secret/taint tracking) or models/interfaces; those belong to M3/M4 and are separate work items. Consequently nothing in this crate is, or may be described as, verdict-authoritative.

### 1.4 Adversarial review attacks (10)

1. **Scope creep into the engine.** Claim this crate compiles or alters protocol (`SPEC.md`) programs, or that `attack`/`runtime` semantics changed. Requirement: the crate has no `milkybar-core` dependency, no engine file is modified, and `milkybar lang` is a separate entry point.
2. **Hidden bytecode path.** Claim "front end" secretly emits bytecode, or that the pretty-printer output is executable. Requirement: no codegen anywhere in the crate; the pretty-printer is a debugging surface; the IR is data.
3. **Verdict authority laundering.** Claim a passing `test` block is a security result or a `HOLDS`. Requirement: `test` blocks are conformance checks with model-free semantics; no verdict vocabulary (`HOLDS`, `ATTACK`, `UNKNOWN`) exists in the crate or the CLI output.
4. **Totality claimed for the wrong fragment.** Claim §5's termination argument covers code the checker admits but that can diverge. Requirement: recursion is rejected statically, `for` bounds are fixed values evaluated once, and the only unbounded resource is fuel — no `while`, no recursion, no goto.
5. **Feature smuggling through `test`.** Claim a `test` block can read host state, randomness, or time. Requirement: expression grammar has no ambient primitives; the interpreter has no inputs other than function arguments and constants.
6. **Spec/implementation drift.** Claim the document promises a feature the crate does not implement (or vice versa). Requirement: every normative rule names the module/test that enforces it; §10 lists the conformance tests by name.
7. **Untracked dependency growth.** Claim the crate silently adds dependencies that make it non-reproducible or that it cannot build in CI. Requirement: `crates/milkybar-lang/Cargo.toml` has an empty `[dependencies]`.
8. **Out-of-scope types asserted as present.** Claim signed integers, `while`, or bignum exist. Requirement: §1.3 lists them as absent, the lexer/parser have no tokens for them, and any use is a compile error.
9. **Span/diagnostic loss.** Claim errors cannot be attributed to source. Requirement: every IR node carries `Span`, every checker error is a `Diagnostic` with a span and a rendered caret line (§9).
10. **Milestone overclaim.** Claim this work satisfies M4/M5. Requirement: §1.1 states what exists; bytecode, gas schedule, verifier, and profiles are explicitly future work owned by the VM milestone.

---

## 2. Lexical structure and surface syntax

### 2.1 Lexical rules

- Source is UTF-8. Identifiers are ASCII `[A-Za-z_][A-Za-z0-9_]*`; non-ASCII inside an identifier is a lex error.
- Comments: `//` to end of line, and `/* ... */` (non-nesting). An unterminated block comment is an error.
- Integer literals: decimal, `0x`/`0X` hex, `0b`/`0B` binary, with `_` separators allowed between digits. An optional width suffix `u8`..`u256` fixes the literal's type. A literal that exceeds `2^256 - 1` is a lex error ("integer literal overflows u256"); an unknown suffix (`42u7`) is a lex error.
- Byte strings: `b"..."` with escapes `\\`, `\"`, `\n`, `\t`, `\r`, `\0`, `\xNN`. Raw non-ASCII bytes must be written as `\xNN`; a raw byte above 0x7F inside a literal is an error.
- String literals `"..."` exist only as `test` names.
- Keywords: `struct`, `const`, `table`, `fn`, `test`, `let`, `mut`, `if`, `else`, `for`, `in`, `return`, `assert`, `as`, `true`, `false`.
- Operators and punctuation: `+ - * / % << >> & | ^ ~ ! && || == != < <= > >= = .. . , : ; ( ) { } [ ] ->`.
- Two lexical shapes are ambiguous in Rust-like grammars and are resolved here: (a) `x { ... }` is a struct literal **only** where a struct literal is syntactically possible — never as the head of an `if`/`for` condition, so `for i in 0..n {` and `if a == b {` parse as control flow; (b) `[T; N]` is an array *type*, while `[e; N]` is an array *repeat expression*; both are distinguished by context (type position vs expression position).

### 2.2 Grammar

```text
program     := item*
item        := struct | const | fn | test
struct      := 'struct' IDENT '{' (IDENT ':' type (',' IDENT ':' type)* ','?)? '}'
const       := ('const'|'table') IDENT ':' type '=' expr ';'
fn          := 'fn' IDENT '(' params? ')' '->' type block
params      := IDENT ':' type (',' IDENT ':' type)*
test        := 'test' STRING block
type        := 'u8'|'u16'|'u32'|'u64'|'u128'|'u256'|'bool'|'bytes'|'()'
             | IDENT                       // a struct name
             | '[' type ';' INTLIT ']'
block       := '{' stmt* '}'
stmt        := 'let' 'mut'? IDENT (':' type)? '=' expr ';'
             | place '=' expr ';'
             | expr ';'                       // a call only
             | 'if' expr block ('else' (block | ifstmt))?
             | 'for' IDENT 'in' expr '..' expr block
             | 'return' expr? ';'
             | 'assert' '(' expr ')' ';'
             | block                             // a nested scope
place       := IDENT ('.' IDENT | '[' expr ']')*
expr        := precedence-climbing over the operators below, with
               primary := INT | 'true' | 'false' | BYTES | '()'
                        | IDENT | IDENT '(' args ')' | 'len' '(' expr ')'
                        | IDENT '{' fields '}' | '[' elements ']' | '[' e ';' N ']'
                        | '(' expr ')'
                        | expr '.' IDENT | expr '[' expr ']' | expr '[' expr '..' expr ']'
                        | expr 'as' type
```

Precedence, loosest first: `||`, `&&`, `== !=`, `< <= > >=`, `|`, `^`, `&`, `<< >>`, `+ -`, `* / %`, `as`, unary `! ~`, postfix (`.`, `[]`, `[..]`).

### 2.3 Adversarial review attacks (10)

1. **Parser/precedence divergence.** Claim `1 + 2 * 3` or `a & b == c` bind differently than documented. Requirement: §2.2's ladder is enforced by `parser.rs` (`parse_or` … `parse_mul`, `parse_cast`, `parse_unary`, `parse_postfix`) and tested; `&`/`|`/`^` bind tighter than comparison so `a & b == c` is `(a & b) == c`.
2. **Struct-literal/brace ambiguity.** Claim `for i in 0..n { … }` or `if c { … }` mis-parses as a struct literal, or that a real struct literal in a condition cannot be written. Requirement: `no_struct_lit` suppresses struct literals in `if`/`for` heads only; anywhere else `S { .. }` parses as a literal.
3. **Literal overflow or silent truncation.** Claim `0x1_0000_0000_0000_0000_0000_0000_0000_0000_0000_0000_0000_0000` (2^256) is accepted or silently wrapped. Requirement: lex error; `U256::parse` rejects overflow (§10 test `overflow_literal_is_error`).
4. **Suffix confusion.** Claim `42u8` is accepted where `u16` is expected, or that the suffix changes the *value* rather than the type. Requirement: suffixes set the literal type; the value must fit (`check_int` range check), so `300u8` is an error.
5. **Escape/byte-string smuggling.** Claim `b"\xff"` is length 2 or that a raw `é` is accepted. Requirement: `\xNN` decodes to one byte, raw non-ASCII is an error; `bytes` literals are length-delimited byte vectors.
6. **Comment/terminator handling.** Claim an unterminated comment or string is silently accepted, or that `//` inside a byte string starts a comment. Requirement: both unterminated cases error; strings consume `//` as data.
7. **Recovery masking errors.** Claim error recovery can drop a malformed item and produce a "successful" program. Requirement: any lexer/parser error fails compilation (`compile` returns `Err`) — recovery only collects more diagnostics.
8. **Ambiguous array syntax.** Claim `[u8; 4]` in expression position or `[0u8; 4]` in type position is accepted. Requirement: the two positions are separate productions (`parse_type` vs `parse_array_lit`).
9. **`as` versus comparison.** Claim `a as u32 < b` parses as `a as (u32 < b)`. Requirement: `as` binds tighter than comparison (`parse_cast` sits under `parse_mul`).
10. **Statement/expression confusion.** Claim `x + 1;` is a legal statement or that `f(x);` is rejected. Requirement: only a call expression may be a statement; anything else is a checker error ("expression has no effect").

---

## 3. Types and typing rules

### 3.1 Types

| Type | Values | Notes |
|---|---|---|
| `u8`..`u256` | `0 ..= 2^w - 1` | width is part of the type; no implicit widening |
| `bool` | `true`, `false` | |
| `bytes` | byte strings of arbitrary length | value type; length known at runtime |
| `()` | the unit value | only as a function result |
| `[T; N]` | exactly `N` values of type `T` | `N` is a literal, `T` may nest |
| `S` (struct name) | one value per declared field, in declaration order | nominal; no subtyping, no inheritance |

No implicit conversions of any kind. Integers of different widths are different types; `N` is part of the array type; a struct type is its name.

### 3.2 Typing rules

Judgements are `Γ ⊢ e : T` where `Γ` binds locals, parameters, constants, and top-level names. Top-level names (`struct`, `const`, `table`, `fn`) share one namespace; duplicates are errors.

- **Literals.** `n` with suffix `w` has type `u_w` and MUST satisfy `n < 2^w`. `n` without a suffix takes the *expected* type when the checker has one and that type is an integer; otherwise it defaults to `u64` (and must fit it). This is the only "inference" in the language, and it never crosses a function or struct boundary silently: a literal's type at every point is determined by the expected type at that point, which the checker computes deterministically.
- **Variables.** `Γ(x) = T`. Assignment requires `x` (or the root of a place) to be `let mut`.
- **Arithmetic** `+ - * / % & | ^`: both operands same integer type `u_w`, result `u_w`. `+` is overloaded on `bytes × bytes → bytes`.
- **Shifts** `<< >>`: left operand integer `u_w` (result `u_w`), right operand any integer type.
- **Comparison** `< <= > >=`: both operands the same integer type, result `bool`. Unsigned ordering only.
- **Equality** `== !=`: both operands the same *equatable* type (integers, `bool`, `bytes`, arrays of equatables, structs), result `bool`.
- **Boolean** `!`, `&&`, `||`: `bool` operands; `&&`/`||` short-circuit.
- **Bitwise complement** `~`: integer `u_w` → `u_w`.
- **Calls.** `f : (T₁..Tₙ) → R` requires exactly `n` arguments of the exact parameter types; the result has type `R`. No overloading, no default arguments, no varargs.
- **Field access** `e.f`: `e` has struct type `S` and `f` is a declared field of `S`; result is the field type.
- **Indexing** `a[i]`: `a : [T; N]` gives `T`; `a : bytes` gives `u8`. The index is any integer type (converted with an *unchecked mathematical* comparison at runtime, §4.3).
- **Slicing** `b[lo..hi]`: `b : bytes`, bounds integers, result `bytes`.
- **`len(e)`**: `bytes` or `[T; N]` → `u64`.
- **Cast** `e as T`: `e` integer, `T` integer; result `T`.
- **Struct literal** `S { f: e, ... }`: every field named exactly once; each `e` has the field's type. Missing, duplicate, or unknown fields are errors.
- **Array literal** `[e₁, ..., eₙ]`: all elements the same type `T`; the array type is `[T; n]`. With an expected `[T; N]`, `n` MUST equal `N`. An empty literal needs an expected array type.
- **Array repeat** `[e; N]`: element type `T`, result `[T; N]`; `e` is evaluated **once** and copied `N` times.
- **Constants.** `const K: T = e;` is folded at compile time by `eval_const`; `e` may reference constants declared *earlier* in the file, may not call functions, and the folded value MUST fit `T`.

### 3.3 Well-formedness rules beyond typing

- **No recursion.** The call graph induced by function bodies and `test` bodies MUST be acyclic; any cycle (direct or mutual) is an error. This is a *static* consequence of the North Star: general recursion is only admissible under fuel in the Turing tier, and it is not part of this subset at all.
- **Return on all paths.** A function whose result type is not `()` must `return` on every path; the checker's `block_returns`/`stmt_returns` compute this structurally (an `if` counts only when both arms return).
- **Struct acyclicity.** A struct MUST NOT contain itself by value, directly or through arrays or other structs; such a type has no finite size.
- **Unique fields.** Two fields of one struct MUST NOT share a name; the definition is rejected (a duplicate *name* is a diagnostic, and a rejected definition never shifts the AST-to-IR mapping — a bug of exactly that shape was found in review and fixed).
- **Test isolation.** A `test` block is a `()`-returning body checked in an empty environment (it may call functions and constants, not another test).

### 3.4 Adversarial review attacks (10)

1. **Implicit widening.** Claim `let a: u16 = b;` (where `b: u8`) is accepted. Requirement: `type_mismatch` error naming both types; test `type_mismatch_reports_both_types`.
2. **Silent truncation on assignment.** Claim assigning a wider value to a narrower slot truncates. Requirement: mismatch error; narrowing requires an explicit `as` (§4.2) and is documented as truncation.
3. **Literal inference across a boundary.** Claim `f(1)` can pick `1`'s type from `f`'s parameter list *and* from an unrelated later use, or that inference is order-dependent. Requirement: each literal's type is decided by exactly one expected type at its own node; no unification variables exist anywhere.
4. **Recursion through `test` blocks or consts.** Claim recursion can hide in a `test`. Requirement: `call_edges` covers function bodies; tests are entry points, and `test` may not call `test` (no test names exist in `Γ`).
5. **Struct cycle through arrays.** Claim `struct S { xs: [S; 0] }` is fine. Requirement: acyclicity is computed through array element types, so even `N = 0` is rejected (defensive; no infinite size may be admitted by accident).
6. **Missing-return hole.** Claim an `if` without `else` can satisfy a non-unit return, or that a `for` body returning counts. Requirement: `stmt_returns` requires both arms of an `if`; loops never contribute a return.
7. **Field/namespace collision.** Claim a function and a struct may share a name, or a const and a field. Requirement: distinct top-level namespace replays as "duplicate definition"; fields are per-struct.
8. **Cast laundering.** Claim `as` converts between non-integers (e.g. `bytes as u8`) or between structs. Requirement: both sides must be integer types.
9. **Array length inference.** Claim `[]` is accepted or that `[1u8, 2u8]` can inhabit `[u8; 3]`. Requirement: empty literal needs an expected array type; a length mismatch is an error.
10. **Equality on non-equatable types.** Claim `[u8; 2] == [u16; 2]`, or equality across widths, is accepted. Requirement: same-type requirement plus `is_equatable`; cross-width comparison is a type error.

---

## 4. Expression and statement semantics

Semantics are defined over values `v ::= n_w | true | false | bytes(b₀..bₙ₋₁) | () | [v₁..vₙ] | S(v₁..vₘ)`. Aggregates are **values**: assignment, argument passing, and return copy them (§4.4).

### 4.1 Integers

For width `w` and `M = 2^w`:

- `a + b`, `a - b`, `a * b` are computed exactly and reduced `mod M` (wrap-around). No overflow trap, no UB, no host width involved: `u256` arithmetic is carried out on four 64-bit limbs.
- `a / b` is truncated division; `a % b` is the corresponding remainder. **`b = 0` yields `0`** for both, matching `design/vm-isa-spec.md` §4.1's rule that arithmetic is total and division by zero cannot trap.
- `a << n`: if `n >= w`, result `0`; else `(a · 2^n) mod M`.
- `a >> n`: if `n >= w`, result `0`; else `floor(a / 2^n)` (logical shift; there are no signed integers).
- `~a` is `(M - 1) - a`.
- `& | ^` are bitwise over the `w` bits.
- Comparisons are unsigned on the mathematical values; results are `true`/`false`.
- `a as u_w'` is `a mod 2^w'` (explicit truncation; widening casts are exact because `a < 2^w ≤ 2^w'`).

Shift amounts are **mathematical**: an amount that does not fit `u64` is treated as `≥ 256` and therefore yields `0`. No host `u32`/`u64` truncation may ever turn a huge amount into a small one. One helper, `U256::shift_amount()`, is the single implementation of this rule and is shared by the interpreter and the constant folder — the folder originally had its own `as u32` cast, which was found in independent review and removed.

### 4.2 Bytes

`bytes` values are immutable byte strings with a runtime length. `len(b)` is the length (`u64`). `b[i]` reads one byte as `u8` and traps if `i >= len`. `b[lo..hi]` copies the half-open range and traps unless `lo <= hi <= len`. `a + b` concatenates. Equality is byte equality.

### 4.3 Arrays

`[T; N]` has exactly `N` elements. `a[i]` traps if `i >= N`; the index is compared mathematically (an index that does not fit `u64` is necessarily out of bounds). `a[i] = v` writes a `T`. `len(a) = N` (a `u64`). `[e; N]` evaluates `e` once, then copies the resulting value `N` times.

**Out-of-bounds access is a sticky trap, never a normal rejection.** A bounds failure is a program defect, not a declared rejection of a protocol step; converting it to `false` would let a buggy program "reject" malformed input and look correct (North Star §1.2's rule that normal rejection can never be synthesized from a sticky failure).

### 4.4 Structs and call-by-value

A struct literal evaluates its fields left-to-right and yields a value whose fields are in declaration order. `s.f` reads a field; `s.f = v` writes one. Assignment `x = v`, argument passing, and `return` **copy** the value: mutating the copy never observes the original. This is the whole aliasing story of the subset, and it is why the North Star's alias/label rules (M4) have nothing to bite on here.

### 4.5 Statements and expressions

- `let x [: T] = e;` evaluates `e`, checks it against `T` when written, binds an immutable local; `let mut` binds a mutable one. Shadowing within an inner block is allowed (separate scopes).
- `place = e;` evaluates `e`, then writes through the place (locals, field chains, index chains). The root of a place must be a mutable local.
- An expression statement must be a call (side effects are calls only).
- `assert(e);` requires `bool`; `false` **is a normal, deterministic rejection** (see §6).
- `return e;` / `return;` returns from the enclosing function (never from a `test` with a value; tests are `()`).
- `if c { } else { }`: `c` must be `bool`; short-circuit `&&`/`||` evaluate left to right and do not evaluate the right operand when the result is decided.

### 4.6 Adversarial review attacks (10)

1. **Wrap/fit ambiguity.** Claim a `u8` add produces `u16` or saturates. Requirement: result type is `u8`, value `(a+b) mod 256`; test `wrapping_arithmetic_per_width`.
2. **Division by zero.** Claim `a / 0` traps or is UB. Requirement: total, result `0`, checked by `division_and_remainder_by_zero_are_total`.
3. **Shift host-width leak.** Claim a shift amount of `2^32` or `2^63` behaves like its low 32 bits. Requirement: `shift_amount` clamps to 256; regression tests cover `1 << 32`, `1 << 40`, `1 << 63`, `U256::MAX`.
4. **Signed comparison slip.** Claim `255u8 < 128u8`. Requirement: unsigned only; test `comparisons_are_unsigned`.
5. **Byte-index boundary.** Claim `b[len(b)]` reads zero or wraps. Requirement: sticky trap; test `slice_out_of_bounds_is_sticky_trap` and the index case in `array_index_out_of_bounds_is_sticky_trap`.
6. **Slice bound order.** Claim `b[2..1]` yields an empty slice. Requirement: `lo > hi` traps.
7. **Copy/alias confusion.** Claim mutating a struct parameter mutates the caller's value. Requirement: deep value copy; test `structs_are_values_not_references`.
8. **Array-repeat aliasing.** Claim `[e; N]` shares one mutable cell. Requirement: `e` is evaluated once and the value copied (no aliasing exists in the language); `ArrayRepeat` clones in the interpreter.
9. **Evaluation order.** Claim field/element evaluation order or operand order is unspecified. Requirement: left-to-right for fields, elements, operands, and arguments (the interpreter is a strict left-to-right tree walk).
10. **Short-circuit bypass.** Claim `false && boom()` evaluates `boom()`. Requirement: `&&`/`||` short-circuit in `eval_expr` before the right operand is visited.

---

## 5. Control flow, calls, and totality

### 5.1 `for` loops

`for i in a..b { body }` evaluates `a` and `b` once, binds `i` immutably to successive values `a, a+1, …, b-1`, and runs `body` for each. `a` and `b` MUST have the same integer type (or an untyped literal adapts, §3.2); `i` has that type. If `a >= b`, the body never runs. The loop counter is immutable inside the body.

Iteration count is `max(0, b - a)` evaluated mathematically, so the loop executes at most `2^w` iterations and every iteration strictly increases the counter. There is no `break`/`continue`/`while` in the subset.

### 5.2 Functions and calls

A call evaluates arguments left to right, binds them **by value** to fresh parameter locals in a new scope, runs the body, and returns the result. Call depth is a resource-profile limit (§6.3); exceeding it is a sticky trap. Functions cannot recurse (§3.3), so the call stack depth is bounded by the *static* call graph height even before the profile limit is applied.

`()`-returning functions may fall off the end; all others must return on every path.

### 5.3 Totality

For the whole admitted surface, **termination is a theorem, not an assumption**:

1. The call graph is acyclic (checked), so a call chain has bounded length;
2. every `for` loop evaluates its bounds once and its counter strictly increases toward `b`, so each loop terminates in at most `b - a` iterations;
3. there is no `while`, no `break`/`continue`, no goto, and no recursive data type, so there is no other back edge;
4. every other statement is structurally smaller.

Therefore the reference interpreter terminates on every *well-typed* program **given unbounded memory**, and the only ways an execution can fail to produce a value are the sticky outcomes of §6.2 (fuel, memory, call depth) and the traps of §4.3, which are deterministic. This is exactly what M2's "total word/byte body sublanguage" asks for; it is *not* a claim about the Turing-complete M4 tier, whose recursion will be fuel-gated per the North Star.

Note that totality is a property of the *language*, not of a run: a run can still run out of fuel. Termination and "finishes within the budget" are different statements, and the verdict layer must never conflate them.

### 5.4 Fuel and memory accounting

Every executed IR node charges `1` fuel unit; each call charges an additional `10`; each slice charges `3`; allocation charges `3` per 32-byte word. Every value occupies one 32-byte slot plus its payload (arrays and structs sum their elements; `bytes` rounds its length up to whole words), and constructors charge that slot explicitly. Every materialised copy of an aggregate — a local read, a field/element read that yields an aggregate, an argument binding — is charged exactly like a fresh allocation and materialised exactly once (reads move rather than double-clone), so neither constructing nor copying can bypass the memory cap, and the charged amount matches the memory actually held. Allocations are counted cumulatively in `mem_used` (a charged-bytes counter, not a high-water mark). Fuel and memory are strictly monotone and deterministic; the observed values for identical `(program, inputs, options)` are identical (test `fuel_and_memory_accounting_are_reproducible`).

These constants are a **reference schedule**, not the VM gas schedule (`mb-vm-gas-v1` in `design/vm-isa-spec.md` §5.1). They exist to make resource exhaustion reachable and measurable pre-M5. The North Star §1.4 (deviation 6) requires exactly this: compiled gas and pre-M5 AST accounting are not required to agree, and the pre-M5 evaluator is a semantic oracle, never a gas oracle.

### 5.5 Adversarial review attacks (10)

1. **Loop-bound mutation.** Claim the end bound can be changed by the body, making the loop unbounded. Requirement: bounds are evaluated once before the loop into values; the body cannot touch them.
2. **Counter wrap.** Claim `for i in 250..10u8` wraps and runs forever, or that a counter overflowing its width loops. Requirement: `a >= b` means zero iterations; the counter never needs to wrap because it stops at `b`.
3. **Full-range loop.** Claim `for i in 0..256u8` is expressible and wraps. Requirement: `b` must fit the counter's type (255 max for `u8`), so a full 256-iteration loop uses a wider counter (`u64`) — documented, tested by `for_loop_over_full_u8_range`.
4. **Recursion hidden in a helper.** Claim depth-limited recursion is "totality-safe" because the profile traps. Requirement: recursion is rejected statically; the profile trap is defense-in-depth for non-recursive deep chains, not a licence for recursion.
5. **Totality claimed over traps.** Claim "total" means "always returns a value" including traps. Requirement: §5.3 separates *termination* (always reaches an outcome) from *success* (outcome is `Ok`); traps are outcomes.
6. **Fuel as a semantic oracle.** Claim fuel exhaustion can be observed by the program (branch on remaining fuel). Requirement: the language has no fuel expression; fuel is host-side only, mirroring the North Star's ban on gas introspection.
7. **Nondeterministic accounting.** Claim `mem_used`/`fuel_used` vary with allocation patterns outside the program's control. Requirement: accounting depends only on executed nodes and allocated words; reproducibility test asserts equality across runs.
8. **Memory as a high-water mark vs cumulative.** Claim `mem_used` reports peak memory, so a long-running program "uses" unbounded memory. Requirement: §5.4 defines it as cumulative charged allocation; CLI/labels say so.
9. **Test body returning a value.** Claim `test { return 1; }` is accepted. Requirement: tests are checked with result type `()`, so a value-returning `return` is an error.
10. **Call depth confusion with recursion.** Claim a deep non-recursive chain is rejected as recursion, or that the entry frame counts differently from a test body than from `call_function`. Requirement: the checker only rejects *cycles*; depth is a runtime profile limit with the entry body at depth 1 on both paths (§6.3), covered by `call_depth_limit_is_a_sticky_trap` and `call_depth_base_matches_the_spec_on_both_entry_points`.

---

## 6. Outcomes, traps, and the two-class taxonomy

### 6.1 Four outcomes

Every `test` execution and every `call_function` invocation ends in exactly one outcome:

| Outcome | Meaning | Standard-library analogy |
|---|---|---|
| `Ok { fuel_used, mem_used }` | ran to completion, all assertions held | success |
| `Reject { span, fuel_used, mem_used }` | a failed `assert` | **normal declared rejection** (decidable non-accept) |
| `Trap { kind, span, … }` | `IndexOutOfBounds`, `SliceOutOfBounds`, `CallDepth`, or `MemoryLimit` | **sticky execution-wide failure** |
| `OutOfGas { … }` | fuel exhausted | **sticky execution-wide failure** |

`Reject` is the only normal rejection. It is produced by a `false` `assert` and by nothing else: in particular, no trap may be converted into a rejection, and no rejection may be synthesized from a trap. Sticky outcomes abort the whole invocation; no sub-computation can catch, inspect, or convert them (there is no exception mechanism, and a future VM lowering must not invent one — the North Star forbids `try`/`catch`, stipend forwarding, and revert-on-failure conversions).

### 6.2 Mapping to verdict semantics

Per the North Star's two-class taxonomy, a `test` that ends `Reject` is a *decidable* negative result, while `Trap`/`OutOfGas` mean "this execution does not tell us anything": any future verdict path depending on it must be `UNKNOWN`/non-accept, never `HOLDS` and never a pass. This crate implements the taxonomy; it does not implement verdicts (§1.4 attack 3).

### 6.3 Resource profiles (reference)

`InterpOptions { fuel, mem_bytes, call_depth }` defaults to `10 000 000` fuel, `64 MiB` charged allocation, and `256` call frames. Frame depth is counted from the entry frame: a `test` body and a direct `call_function` body are both depth 1, a call creates `depth + 1`, and a call that would exceed the profile traps `CallDepth` before the callee runs. A profile of `N` therefore allows `N - 1` nested calls below the entry body, and both entry points apply that rule identically (test `call_depth_base_matches_the_spec_on_both_entry_points`; `call_function`'s own API errors are not resource traps, §10.1). These are *reference* defaults to be replaced by a named VM resource profile at M5; they carry no compatibility promise and are printed by the CLI per test (`fuel … memory …`).

### 6.4 Determinism

Identical `(source, arguments, options)` yield byte-identical outcomes, `fuel_used`, and `mem_used`. There is no ambient input, no RNG, no clock, no environment, no map-iteration order dependence in any result (local environments are name-keyed lookups only), and no host-width dependence: `u256` arithmetic is limb-based in the crate, not platform `u128` chains.

### 6.5 Adversarial review attacks (10)

1. **Trap-to-reject conversion.** Claim `assert(a[oob] == x)` can report a normal failure. Requirement: the trap aborts before the comparison; test `traps_are_not_convertible_into_assert_failures`.
2. **Reject-to-accept conversion.** Claim a `for` body's failed assertion is skipped or that a rejected test can exit 0. Requirement: the CLI counts any non-`Ok` outcome as a failure and exits 1.
3. **OutOfGas as a pass.** Claim a program that exhausts fuel "produced no counterexample". Requirement: `OutOfGas` is sticky and never `Ok`; test `out_of_gas_is_sticky_and_reports_full_fuel` checks `fuel_used == limit`.
4. **Partial fuel accounting.** Claim OOG reports the fuel left, letting a caller mistake it for completion. Requirement: OOG reports `fuel_used = fuel_limit` by construction.
5. **Catch-like lowering.** Claim a future compiler may lower `Reject` as a catchable exception, or catch a trap in a callee. Requirement: §6.1 forbids it; §7.4 states the lowering contract.
6. **Memory-limit bypass.** Claim array/bytes allocation escapes the charge after the first element, that `[b""; N]` costs nothing, or that copying an aggregate through a local is free. Requirement: every value costs a slot plus payload (`Value::words`), constructors charge the slot, and every constructed aggregate, slice copy, concatenation, local read, field/element read and argument binding is charged through `charge_copy`/`alloc` while materialising the copy once; tests `memory_limit_is_sticky_trap`, `empty_bytes_repeat_is_charged_per_element`, `aggregate_local_reads_are_charged`, `construction_charges_the_container_slot` and `aggregate_reads_are_charged_exactly_once_per_copy` cover the paths.
7. **Unspecified profile defaults.** Claim the numbers are the VM's gas schedule. Requirement: §5.4/§6.3 label them reference-only and name the M5 replacement.
8. **Determinism by luck.** Claim determinism rests on hash-map ordering. Requirement: environments are looked up by name only; no iteration over a `HashMap` affects values, fuel, or diagnostics.
9. **Span loss on outcomes.** Claim a trap cannot be located in source. Requirement: `Outcome::span()` returns the trap/reject site and the CLI prints its line.
10. **Silent clamping.** Claim resource limits silently truncate results instead of failing. Requirement: every limit check returns a sticky outcome before committing the effect (memory is charged before the value is returned).

---

## 7. Typed IR and the lowering contract

### 7.1 Why a structured IR, not SSA

The canonical IR is a **typed, structured tree** (statements nested inside blocks, expressions as trees) in which every node carries its resolved `Type` and a `Span`. Reasons, in order of weight:

1. **The reference interpreter is a tree walker.** A structured IR makes the semantic oracle trivially readable and independently reviewable against this document; an SSA form would need a CFG interpreter first, multiplying the chance of a semantic bug in the thing that is supposed to be the oracle.
2. **Spans stay exact.** Every IR node keeps the span of the source construct that produced it, so diagnostics, traps, and (later) bytecode source maps point at the right place. SSA phi nodes have no source span; blocks have only regions.
3. **The pretty-printer is a near-inverse of the checker.** Printing the IR is a debugging surface for humans (and for diffing compiler changes), which is only meaningful when the IR is close to the surface language.
4. **Determinism is easy to see.** There are no generated names, no reordering, no register allocation choices in the canonical form, so two compilations of the same source are byte-identical when printed.
5. **SSA is a compiler-internal form, not a contract.** When the M5 compiler needs SSA, it converts this IR to basic blocks internally; that conversion is unobservable and unconstrained by this document, while the *canonical* IR stays stable and reviewable.

### 7.2 IR shape

`ir::Program { structs, consts, funcs, tests }`; `FuncDef { name, params, ret, body }`; `Block { stmts, span }`; statements `Let`, `Assign`, `Call`, `Block`, `If`, `For`, `Return`, `Assert`; expressions `Int`, `Bool`, `Bytes`, `Unit`, `Local`, `Const`, `Unary`, `Binary`, `Call`, `Field` (resolved field index + name), `Index`, `Len`, `Cast`, `StructLit` (resolved struct id), `ArrayLit`, `ArrayRepeat`, `Slice`.

Notable resolution steps performed by the checker: field accesses are resolved to an index (with the name retained for printing), struct literals to a struct id, constants folded to `ConstValue`s, and integer literals annotated with their width. Nothing in the IR is ambiguous: a consumer never needs the source to type a node.

`ir::expr_type(&Expr)` returns the resolved type of any expression (`Int`, `Local`, `Const`, `Unary`, `Binary`, `Field`, `Index`, `Cast` carry it inline; `Call` carries `ret`; aggregates carry their element type/id). The one caveat, documented in the code, is that `StructLit` carries its `id` rather than a `Type`, and `expr_type` materialises `Type::Struct(id)` from it.

### 7.3 The lowering contract (what a future VM backend MUST preserve)

This section is normative for the M5 backend and for any intermediate lowering experiment. It names the source-level guarantees that bytecode must reproduce, mapped onto `vm-isa-1` (`design/vm-isa-spec.md`):

1. **Words.** All scalars lower to 256-bit VM words. `u8..u128` values are kept masked to their width; arithmetic is `ADD`/`SUB`/`MUL` followed by a mask with `PUSH` + `AND` (or `MOD` by a power of two), because §4.1's wrap semantics are exactly `mod 2^w`. `u256` needs no mask (its width is the word).
2. **Division.** `u256` `/`/`%` are `DIV`/`MOD`; the VM already defines division by zero as `0` (§4.1), so no emitted branch is needed. Narrower widths must ensure the operands are already masked (they are, by construction) and that the result is masked if the divisor is smaller than the width (e.g. `u8`: result of `% 2^k`).
3. **Shifts.** §4.1's saturating rule is `SHL`/`SHR` in the VM exactly: the VM pushes `0` for shift counts `>= 256`, and a source width `w < 256` additionally needs a post-mask. A shift amount that is a `u256` above `255` is `>= 256` in the VM as well, matching `shift_amount`.
4. **Casts.** `e as u_w` is a mask to `w` bits; widening casts are identity.
5. **Comparisons.** Unsigned `LT`/`GT`/`EQ` on masked values. Because every narrower value is always stored masked, no comparison needs extra correction.
6. **Aggregates.** Arrays, structs, and `bytes` live in per-frame linear memory with a static layout (`N × words(T)`), allocated by `MEXPAND` (or by the stores themselves) and copied with `MCOPY` for value semantics. Bounds checks are `LT` + a validated `TRAP` (sticky). This mirrors the VM's "no heap, no cross-frame references" rule (§1.4 deviation 5).
7. **`assert`.** Lowers to the *only* normal-rejection path: a `REVERT` with a compiler-assigned rejection tag (so the harness can distinguish "assert failed" from "input rejected"). It MUST NOT lower to `TRAP`.
8. **Traps.** Bounds violations, memory exhaustion, and call-depth violations lower to `TRAP` (sticky), never to `REVERT`. §6.1's non-convertibility is a lowering obligation, not just an interpreter property.
9. **Control flow.** `if`/`else` and `for` lower to `JUMPI` chains with validated static targets inside the function region, per `vm-isa-1` §1.4 deviation 3. `for` lowering must evaluate both bounds once into stack/memory temporaries and keep the counter out of the body's reach (§5.5 attack 1).
10. **Calls.** Direct `CALL imm32` with `nargs`/`nrets` from the artifact's function table; arguments are pushed in order so `arg₀` is deepest (§2.2 of the VM spec). Value semantics of aggregates are handled by copy-in/copy-out (MCOPY through caller memory), because frames share nothing.
11. **Fuel.** The reference `fuel_used` need not equal compiled gas (§5.4). The backend MUST still charge *some* deterministic cost per operation, and MUST NOT expose it to the program.
12. **Ordering.** Evaluation order (§4.6 attack 9) must be preserved: arguments left-to-right, fields in literal order, operands left-to-right. A backend may not reassociate or short-circuit differently; `&&`/`||` keep short-circuit lowering (`JUMPI` over the right operand).

A backend that cannot preserve one of these must say so in its own specification and change this document in the same PR — not silently deviate.

### 7.4 Adversarial review attacks (10)

1. **SSA claimed necessary.** Claim a structured IR cannot be lowered to validated-jump bytecode. Requirement: §7.1's reasons plus the `for`/`if` lowering sketch; SSA is internal to the backend and explicitly unconstrained.
2. **Assert as trap.** Claim `assert` may lower to `TRAP` because "it aborts anyway". Requirement: §7.3 rule 7; a failed assert is decidable non-accept and must remain `REVERT`.
3. **Trap as revert.** Claim a bounds check may lower to `REVERT` so the caller can handle it. Requirement: §7.3 rule 8; the North Star forbids catch-like lowering of resource failures.
4. **Mask elision.** Claim `u8` arithmetic may skip masking because values "happen to fit". Requirement: every narrower operation is masked (§7.3 rule 1); the IR's types make the mask statically known but not removable.
5. **Shift saturation lost.** Claim the backend can use `SHL` with host-truncated counts. Requirement: `shift_amount` in §4.1 and the VM's own `SHL`/`SHR` both saturate at 256.
6. **Cross-frame pointer.** Claim aggregate arguments can be passed by reference into the callee's memory. Requirement: §7.3 rule 10 and the VM spec's per-frame memory (§1.4 deviation 5).
7. **Rejection-tag collision.** Claim two different `assert` sites can share a tag, or that a tag can be forged by user code. Requirement: tags are compiler-assigned per site; the language has no REVERT primitive to forge one.
8. **Evaluation-order drift.** Claim the backend may evaluate `f(g(), h())` in any order. Requirement: §7.3 rule 12 fixes left-to-right order, matching the interpreter.
9. **IR ambiguity.** Claim a consumer needs the AST or the source text to interpret a node. Requirement: §7.2 lists every resolution step (field indices, struct ids, literal widths, folded constants).
10. **Span loss at lowering.** Claim a compiled trap cannot be mapped back to source. Requirement: every IR node has a span; the backend's source map must be derived from it, and the reference interpreter already reports trap spans.

---

## 8. Constants and tables

`const K: T = e;` and the synonym `table K: T = e;` (used for lookup tables) are folded at compile time by `check::eval_const`. Rules:

- The right-hand side is a *pure, closed* expression: literals, earlier constants, integer arithmetic/bitwise/shift operators, comparisons, casts, struct/array literals, indexing into constant arrays, slices of constant bytes, and `len`.
- **Folding is width-typed, exactly like the interpreter.** Every folded integer carries its width, so `~` masks to the operand's width (`~0u8 = 255`), a shift is defined by the left operand's width (`1u8 << 8` yields `0`, and an amount that does not fit `u64` yields `0`), and `+ - * / %` and the bitwise operators wrap at that width (`200u8 + 100u8` folds to `44`, `(200u8 + 100u8) >> 1` to `22`, `(200u8 * 2u8) / 2u8` to `72`). The width comes from the literal suffix, the cast target, or a referenced constant's declared type — so `(K << 1) as u64` is still a `u8` shift — from the type the context demands, which is what types a compound operand such as `(3u8 + 0u8)` in `const A: u8 = (3u8 + 0u8) << 7;`, or, for an untyped literal beside a typed operand, from that operand, exactly as at runtime (`const C: bool = 1 < 2u8;` compares a `u8`). A constant is therefore the compile-time value of the same expression: there is no const-vs-runtime arithmetic difference. Independent review at `bdc4d5e3` and `2357c111` found the opposite (compound operands defaulted to `u64`, so `(3u8 + 0u8) << 7` folded to `0x180` and was rejected, and exact 256-bit intermediates disagreed with runtime wrapping); `const_width_propagates_into_compound_operands` and `const_arithmetic_wraps_exactly_as_runtime_does` are the regression tests.
- **The budget bounds total folded storage.** Folding happens in the checker, where no runtime memory cap applies, so `MAX_CONST_WORDS` (65,536 words = 2 MiB per compilation) is charged for every value folding materialises: each literal, bytes value, slice, array element, array repeat, and each copy made by a reference to an earlier constant. The count and the footprint are checked before anything is constructed, so a repeat whose element count overflows the budget is a diagnostic rather than a `capacity overflow` panic (independent review at `1f9381ad` found `[0u8; 18446744073709551615]` doing exactly that, because a saturating multiply wrapped the charge to zero). The interpreter applies the same rule at run time: a repeat it cannot represent is a sticky `MemoryLimit` trap, never a panic (`runtime_repeat_that_cannot_be_represented_traps`), an index that does not fit `usize` is out of bounds rather than a truncated in-bounds index (`huge_index_is_out_of_bounds`), slice bounds are compared in `u64` before any host narrowing (`slice_bounds_are_compared_before_any_host_narrowing`), and a repeat the host cannot reserve is a `MemoryLimit` trap even under a profile that allows its logical footprint (`repeat_reserves_fallibly_under_a_permissive_profile`). That test exercises the deterministic host-vector bound (`count > isize::MAX / size_of::<Value>()`); the `try_reserve_exact` failure behind it is a second line of defence for an allocator that refuses a representable request and is deliberately not exercised, because forcing it would mean asking the host for a near-`isize::MAX` allocation. An oversized constant is a diagnostic rather than a host allocation. Independent review at `2357c111` bypassed an earlier version of the bound by aliasing a near-budget constant and by building array literals out of references (2.4 GB and 9.7 GB peaks from files under 120 KB); `constant_references_are_charged_against_the_budget` covers both, and the same files now peak below 15 MB. Projections charge what they keep, not what they discard: `len(A)` and `A[i]` on a constant that nearly fills the budget are one word each, because the folder reads the table's shape instead of copying it (`projecting_out_of_a_budget_filling_constant_charges_the_result_only`). The accounting is per constructed value, so `[0u8; N]` costs `N + 2` words (element, container, copies) while the equivalent literal list costs `N + 1`. The bound is a defensive default to refine when real tables need more.
- Function calls, locals, `if`, and `for` are not available in constants (no conditional constants yet; that is deliberate — it keeps folding trivially total).
- Errors are precise: unknown constant name, use-before-definition, a literal that does not fit its own suffix, a duplicate field in a constant struct literal, `len` of something that is not bytes or an array, a folded value whose width differs from the declared type (`const W: u8 = 1u64 + 2u64;` is a type mismatch, not an implicit narrowing), and an oversized constant. Division by zero is *not* an error (it is `0`, §4.1), and arithmetic does not raise on overflow — it wraps at the operand width, so the constant always equals the same expression evaluated at runtime.
- `const` values are stored in the IR as `ConstValue` and materialised at use sites by the interpreter (copying, with an allocation charge).

### 8.1 Adversarial review attacks (10)

1. **Use before definition.** Claim a constant may reference a later constant, requiring a dependency sort at fold time. Requirement: only earlier constants resolve; `eval_const` reports "not a constant in scope here".
2. **Cycle through constants.** Claim `const A: u8 = B; const B: u8 = A;` needs cycle detection. Requirement: unreachable by construction (use-before-definition is rejected first).
3. **Call in a constant.** Claim `const K = f();` is allowed "because f is pure". Requirement: rejected; purity does not imply constant-foldability here.
4. **Control flow in a constant.** Claim `if` in a constant expression must fold. Requirement: not accepted; §8 lists what is.
5. **Folding disagreements with the runtime language (four distinct claims).** (a) *A wide intermediate behind a range check:* `const X: u8 = (200u8 + 100u8) >> 1;` folds to `150` because arithmetic is done over 256 bits and only the final value is range-checked, while the interpreter yields `22` — requirement: folding is a partial evaluation of the runtime rules, so every operator wraps at its operand width (`const_arithmetic_wraps_exactly_as_runtime_does`). (b) *Host-truncated shift amounts:* `const A: u8 = 1u8 << 4294967296u64;` folds to `1` because the folder casts the amount through a host width — requirement: the folder uses the same `U256::shift_amount()` clamp as the interpreter, so an amount that does not fit `u64` clears the value; this was reproduced in independent review at `bdc4d5e3`, fixed, and is regression-tested by `const_shift_amounts_are_mathematical_not_host_truncated`. (c) *Width blindness, or a width stolen from the wrong place:* `const X: u8 = ~0u8;` is rejected as "does not fit u8", `const A: u8 = (3u8 + 0u8) << 7;` folds to `0x180` because the compound operand defaults to `u64`, or a shift takes its width from a surrounding cast — requirement: folded values carry their width, `~`/shifts use the operand's width, and a compound operand takes the width the context gives it (`const_complement_is_width_typed`, `const_width_comes_from_the_operand_not_the_context`, `const_width_propagates_into_compound_operands`). (d) *Unbounded folding:* `const A: [u8; 2000000000] = [0u8; 2000000000];` exhausts host memory in the checker, or the budget is defeated by aliasing — requirement: every materialised value is charged before it is constructed, references included (`huge_constant_is_rejected_without_allocating`, `constant_references_are_charged_against_the_budget`, `a_repeat_whose_count_overflows_the_budget_is_a_diagnostic`).
6. **Table mutation.** Claim a `table` is writable memory. Requirement: constants are immutable values, materialised per use; the language has no way to write one.
7. **Nested constant shapes.** Claim an array-of-struct constant is accepted without validating each element. Requirement: `validate_const` recurses through arrays and structs, checking widths and arity at every level.
8. **Constant identity across uses.** Claim two uses of a mutable-looking constant alias. Requirement: value semantics; each use copies (charged).
9. **Division by zero in folding.** Claim folding must reject `const Z: u8 = 1 / 0;`. Requirement: defined as `0` (§4.1) so it folds to `0`; total arithmetic is uniform.
10. **Shadowing.** Claim a local `K` changes a later constant's meaning. Requirement: constants are resolved in the top-level namespace only; locals cannot shadow them in constant position (constants are evaluated before any local scope exists).

---

## 9. Diagnostics

Every error is a `span::Diagnostic { severity, message, span, help }` rendered by `Diagnostic::render` as a caret snippet in the same shape the core CLI uses:

```text
error: type mismatch: expected `u16`, found `u8`
  --> f.mb:2:12
   |
 2 |     return a;
   |            ^
```

Guarantees:

- **Precision.** Errors point at the offending construct: an unknown name points at the name, a mismatch at the expression whose type is wrong (with both types named), a bad literal at the literal token.
- **Multiple errors.** The parser recovers at item/statement boundaries and the checker continues after each failed node, so one run reports as many independent errors as it can find; compilation fails if any error was produced.
- **No panics on malformed input.** Lexer/parser/checker are total functions on arbitrary UTF-8 input; the CLI prints diagnostics and exits non-zero. A panic here would be a bug (North Star M2 review attack 10).
- **Help text.** Where the fix is mechanical (a literal that does not fit, a mutability mistake, a recursion rejection) the diagnostic carries a `help:` line.

### 9.1 Adversarial review attacks (10)

1. **Panic on malformed input.** Claim `fn f( -> u8 {}`, a truncated file, or a duplicate item crashes. Requirement: parse errors are diagnostics, the parser has EOF checks in every list/block, and rejected items never shift IR identities (`duplicate_struct_is_a_diagnostic_not_a_panic`); a duplicate struct/index panic was found in review and fixed.
2. **Cascading noise.** Claim one missing `)` produces hundreds of errors. Requirement: recovery consumes to the next item/statement boundary; diagnostics are independent.
3. **Wrong span.** Claim the caret points at the wrong token for a binary expression. Requirement: the error is reported at the operand that is wrong (e.g. the RHS for a width mismatch), and `check_expr` records each node's span.
4. **Lost `help`.** Claim the mutability/recursion/fit hints are printed as raw messages. Requirement: `with_help` renders `= help:` lines (§9 tests).
5. **Success on errors.** Claim `compile` can return `Ok` while diagnostics exist. Requirement: `run` returns `Err` whenever `errors` is non-empty.
6. **Warning/error confusion.** Claim warnings satisfy `Severity::Error` checks. Requirement: only `Severity::Error` blocks; today the checker emits errors only.
7. **Non-ASCII column drift.** Claim Unicode input breaks the caret column. Requirement: columns are computed from byte offsets in `Span::line_col`, and non-ASCII in identifiers/strings is rejected, so rendered columns stay aligned.
8. **Empty/one-line file rendering.** Claim rendering panics on a one-line file or EOF span. Requirement: `line_col` clamps to `source.len()` and `render` falls back to an empty line.
9. **Error text instability.** Claim messages are too vague to test. Requirement: tests assert on message substrings (`unknown variable or constant`, `expected \`u16\`, found \`u8\``, `recursion is not supported`), which makes accidental rewording a test failure.
10. **Diagnostics from the interpreter.** Claim runtime traps must be reported as compile errors. Requirement: traps are `Outcome::Trap` with a span, printed by the CLI with a line number, and never silence a compile diagnostic.

---

## 10. Conformance, tests, and limits

### 10.1 Test inventory

`crates/milkybar-lang` tests are the enforcement mechanism for this document.

Unit tests (in-module, 17): lexer (keywords/operators, literals and suffixes, byte strings, comments, overflow), parser (items, `for`/mutation, slices/`len`, error reporting), `u256` (add/sub wrap, multiply low bits, shifts, division, parse/mask, comparison, display).

Integration tests `tests/semantics.rs` (76): wrapping arithmetic per width, division/remainder by zero, shift saturation (including `1 << 32/40/63` and `u256::MAX` amounts), bitwise masking, casts, unsigned comparisons, array bounds trap, slice bounds trap (including reversed bounds), bytes length/concat/equality, struct value semantics, nested aggregate mutation, repeat, `for` (sum, empty range, start-past-end, full `u8` range), `if`/early return, `assert` as `Reject`, constants/tables/folding/width checks, a battery of checker-precision tests (unknown names with exact `line:col`, type mismatches, literal fit, immutability, direct and mutual recursion, missing returns, duplicate definitions, unknown types, missing/unknown struct fields, recursive structs including a zero-length array cycle, arity, non-bool conditions, effect-free statements, indexing non-arrays, calls in constants, tests calling tests), precedence checks, inner-block shadowing, constant-folding width/shift/compound-operand/budget checks (references and array elements charged, duplicate const fields rejected, `len` of a non-aggregate rejected), struct-literal fields evaluated in source order (checked by trap identity), harness API errors and call-depth base, duplicate-item and duplicate-field diagnostics, empty-bytes repeat, container-slot and aggregate-copy memory charging, outcome taxonomy (`OutOfGas` sticky with `fuel_used == limit`, trap-non-convertibility, reproducible accounting, call-depth trap), malformed/non-ASCII input rendering without panics, and pretty-printing (stable, span-bearing, deterministic).

Integration tests `tests/examples.rs` (7) run the checked-in libraries in `examples/lang/`:

- `keccak_f.mb` — a full Keccak-f[1600] permutation in the subset (24 rounds, `theta`/`rho`/`pi`/`chi`/`iota`, rotation written with shifts), asserted against **two 25-lane vectors**: the all-zero state from FIPS 202's published test data and a distinct pattern state, so a permutation that silently drops a step cannot pass both.
- `modmul256.mb` — 256-bit modular multiplication over the P-256 field prime by double-and-add with a carry-free `addmod`, asserted against independently computed vectors ((p−1)² ≡ 1, a mixed 128-bit-half product, 2²⁰⁰ squared, and small cases), plus an anti-vacuity test that two different inputs give two different results.
- negative controls: mutating one expected lane / one expected product must produce a `Reject`, so the harness cannot pass by ignoring expectations; determinism across runs; a tiny fuel budget yields `OutOfGas`; a tiny memory cap yields a `MemoryLimit` trap.

The vectors in `examples/lang/*.mb` were computed outside the crate (Python reference implementations of Keccak-f[1600] and `mod p`) and are independent of the Rust code under test, except that `u256` itself backs the interpreter — which is why the compiler's own `u256` has its own limb-level tests.

### 10.2 What the tests do not establish

Passing tests are evidence about the tested inputs, not a proof:

- no coverage argument is made for the checker (property-based testing is future work);
- the reference interpreter is not verified against a second implementation (M5's differential harness will compare compiled bytecode against it, which is the mechanism the North Star requires);
- the folding/interpreter share one arithmetic carrier (`u256`), so an error in that carrier could pass both a folded constant and an interpreted computation; the external vectors in `examples/lang/` are the mitigation, and they cover addition, multiplication, division, shifts, and bitwise ops indirectly through two quite different algorithms.

### 10.3 Known limits

- No `while`, recursion, closures, enums, generics, modules, RNG, or IO (§1.3).
- No label/taint checking; nothing here is confidentiality-aware.
- `for` bounds are runtime values, so loops are structurally bounded but not statically unrolled; a future compiler may want a `for` over a constant range for full unrolling (not in this subset).
- `bytes` has no sub-slicing views, no `u16`/`u32` endian helpers, and no conversion to/from `[u8; N]`; the Keccak/SLH-DSA-shaped libraries will need little-endian load/store helpers, which are straightforward additions in a later slice (they are *not* in this one, and nothing here pretends otherwise).
- The pretty-printer prints resolved IR, not source; it is not guaranteed to be re-parseable as source (hex literals, resolved field indices, span comments).
- The CLI subcommand is a thin wrapper: `check`, `ir`, `run` (with optional
  `--fuel`/`--mem`/`--depth` overrides of the reference profile). There is no
  REPL, no package manager, no module resolution.

### 10.4 Adversarial review attacks (10)

1. **Vacuity.** Claim the Keccak/modmul tests pass without executing the algorithms (e.g. an `assert(true)`). Requirement: the vectors are exact 25-lane/64-bit comparisons and the two negative-control tests show a single wrong digit fails the suite.
2. **Self-confirming vectors.** Claim the vectors were generated by the implementation under test. Requirement: §10.1 records that they were computed outside the crate with independent reference implementations, and the crate's Git history shows the literal values.
3. **Vector count inflation.** Claim "published FIPS 202 vectors" plural where only one official state is used. Requirement: §10.1 says one official zero-state vector plus one internal pattern state, and labels them accordingly.
4. **Test-only code paths.** Claim the interpreter behaves differently under tests. Requirement: `run_tests` and `call_function` both drive the same `Machine`; no `cfg(test)` branches exist in `src/`.
5. **Coverage overstated.** Claim §10.1 proves the checker sound. Requirement: §10.2 disclaims coverage and points at future property tests and M5 differential testing.
6. **Reference-interpreter drift.** Claim the interpreter is the future gas oracle. Requirement: §5.4/§7.3 rule 11; the North Star explicitly forbids treating the pre-M5 evaluator as a gas oracle.
7. **Examples rotted.** Claim `examples/lang/*.mb` are not run by CI. Requirement: `tests/examples.rs` reads them from the repository by path, so CI fails if they break; the CLI also runs them (`milkybar lang run`).
8. **Unsupported claims about helpers.** Claim the subset can already express SHA-2/SHAKE, little-endian loads, or `u512` products. Requirement: §10.3 lists them as absent; `mulmod256.mb` shows the workaround shape (double-and-add) rather than pretending a wide multiply exists.
9. **Pretty-printer as a spec.** Claim printing the IR yields valid source. Requirement: §10.3 says it is a debugging surface, and the printer emits resolved indices and hex.
10. **CLI overreach.** Claim the new subcommand changes protocol-language behaviour. Requirement: `milkybar lang` dispatches before the protocol path is read; all existing commands are untouched, and `scripts/check-examples.sh` never visits `examples/lang/`.

---

## Appendix A. Reviewer checklist

- [ ] No file in `crates/milkybar-core` changed; `milkybar-lang` has no dependencies.
- [ ] Every normative rule in §3–§8 names the module or test enforcing it.
- [ ] Integer semantics are total (`/0 == 0`, saturating shifts) and tested at boundaries.
- [ ] `assert` → `Reject`; bounds/memory/call-depth → `Trap`; fuel → `OutOfGas`; no conversions.
- [ ] Recursion (direct and mutual) and missing returns are static errors.
- [ ] Aggregates are values: no observable aliasing.
- [ ] Fuel/memory accounting is deterministic and reproducible.
- [ ] Typed IR nodes all carry types and spans; lowering contract (§7.3) is explicit about masks, traps, rejection tags, and evaluation order.
- [ ] `examples/lang/keccak_f.mb` and `modmul256.mb` pass against external vectors, and the negative controls fail.

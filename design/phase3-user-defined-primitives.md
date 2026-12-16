# Phase 3 — User-defined primitives, and an implementation language to define them in

Status: DRAFT for adjudication (revised after the round-4 independent review).
No implementation code is proposed here.
Baseline read for this document: `main` at `4fb5065` — `runtime.rs`, `attack.rs`,
`analyzer.rs`, `parser.rs`, `ast.rs`, `lexer.rs`, `token.rs`, CLI `main.rs`.

**Guiding rule of the revision**: a smaller design that is airtight beats a larger
one that is not. Where a feature could not be given a stated deduction rule or a
checked invariant, it is cut or confined to a tier the tool does not have to reason
about.

## 0. The problem, and the four tiers

Every builtin is hard-coded in three unrelated places, so there is nowhere to put a
fifth one:

| builtin | concrete | symbolic | static flow |
|---|---|---|---|
| `random` | `runtime.rs:389` | `attack.rs:213` → `fresh_scalar` | `analyzer.rs:908` |
| `inv` | `runtime.rs:400` | `attack.rs:226` → `intern` | `analyzer.rs:1416` |
| `hash`, `hash_scalar` | `runtime.rs:427` `hash_values` | `attack.rs:237` → `intern` | `analyzer.rs:1479`, `:2358` |
| dispatch | `other =>` arms | `other =>` arms | `RESERVED_NAMES`, `analyzer.rs:27` |

`ast::ExprKind::Call { callee, args }` is already open: any identifier parses as a
call. The blocker is that each consumer has its own private notion of a primitive.

**The idea**: a primitive is one named spec read by all three consumers. There are
three user-visible forms of function and one abstract form:

| form | body | where it can be called | `run` | `check` | `attack` |
|---|---|---|---|---|---|
| `fn` (bare) | one expression | any expression | expanded (macro) | expanded | expanded |
| helper `fn` | statements, no `model` | only inside interpreted bodies | interpreter | type-checked at definition | interpreter only |
| `fn … model` | statements | any expression | interpreter | **model** decides flow | impl for values, **model** for symbols |
| `primitive` | none (`symbol`+`equation`+`property`) | any expression | **refuses** | properties decide flow | symbolic: no concrete `val` |
| `native` | Rust | any expression | Rust | Rust | Rust |

The maintainers ship `hash`, `hash_scalar` and `inv` as `native` (§6). The Keccak
library is a `fn … model` (§2, §8).

Three properties hold for every stage and are repeated as its gate (§9): a stage is
not shipped unless **`check` passes on every example**, **`milkybar attack` refuses
to print `HOLDS` when `check` reported an error**, and **any construct outside the
stage's sound fragment yields an error or `UNKNOWN`, never `HOLDS`**.

---

## 1. Tier A: `fn` — call-by-value macro

```
fn tag_mac(key: Bytes, msg: Bytes) -> Bytes { hash("tagmac/v1", key, msg) }
```

New top-level `fn` item; a bare `fn` body is a single expression in the *existing
protocol expression grammar* (operators on `Scalar`/`Point`/`Bytes`/`Bool`, existing
builtins, calls to other declared functions). **No bit ops, arrays, `u8`/`u64` or
loops in a bare body** — those exist only in interpreted bodies (§2), and a bare
`fn` that wants them is an error telling the author to declare a `model`.

**Semantics: hygienic, call-by-value expansion before analysis.** A call
`f(a1,…,ak)` expands to an internal AST node

```
ExprKind::Let { name: "$0", value: a1, body: Let { "$1" := a2, … body[f.p_i := "$i"] } }
```

where each `$i` is a fresh name the lexer cannot produce. `ExprKind::Let` is an
internal expression (no surface syntax); its evaluation is: evaluate `value` once,
bind `name`, evaluate `body`. Consequences, each checked by a test:

- **Each argument is evaluated exactly once**, even if the parameter occurs many
  times. `zero_trick(c) { c - c }` called on a hash call evaluates the hash once.
  This closes the duplication half of review B1; §3.2 closes the other half
  (programmed-oracle memoisation) independently, because today's protocol language
  can already write two identical `hash_scalar(...)` calls in one expression.
- **Argument order is left to right**, and an unused parameter is still evaluated
  (so an argument that is unbound or is `random(...)` keeps its existing error).
- **Nonce identity is preserved**: `$i` is bound to the argument's `Flow` by the
  analyzer's existing expression-let handling, so a nonce passed in is the same
  `NonceId`, affine coefficient and state, and the "bare `random` only as the
  direct RHS of a binding" rule works on the expansion unchanged
  (`secret x = blind()` expands to `let $0 = random(Scalar)`).
- **No capture**: parameter names cannot be referenced from outside; the body may
  reference only its parameters, generators in scope, declared functions/primitives
  and builtins. Any other free identifier is an error at the definition.
- **`random()` in a body** is evaluated at the call site (once), not at definition.

Restrictions: call graph over bare `fn`s acyclic (error naming the cycle);
monomorphic with all parameter and return types annotated; **arity and argument
types are checked by the analyzer on the expanded node** (there is no pre-analysis
type check — bindings may be unannotated, so types are only known after analysis);
the node budget `MAX_EXPAND_NODES = 8192` is checked **incrementally as expansion
proceeds** (depth cap `MAX_EXPAND_DEPTH = 32`), so a doubling body cannot reach
2^32 nodes before the check fires; parameters may not shadow reserved names, roles,
steps or generators.

Lint: a `hash` tag literal in a bare body not prefixed by the function name warns.

The differential test: `analyze(expand(AST))` equals `analyze(parse(hand-expanded
let-expression source))` diagnostics byte for byte, and likewise for `run`/`attack`.

---

## 2. Interpreted bodies and the bits-and-bytes sublanguage

Keccak-256 needs fixed-width words, xor/and/not, rotate, arrays, a counted loop and
byte access. Those are added **only** to interpreted bodies, i.e. the bodies of
helper fns and modelled fns. They never appear in a role, step, or verify
expression. This is the central confinement of the design: **the labelled language
gains no new operators at all**, so the analyzer's label algebra, nonce state
machine and affine arithmetic are untouched, and there is no such thing as a
labelled bit operation to reason about.

### 2.1 The sublanguage (interpreted bodies only)

```
fn_decl  := "fn" IDENT "(" params? ")" "->" ty ("model" model_list)? (expr | "{" stmt* expr "}")
ty       := "u8" | "u32" | "u64" | ty "[" INT "]" | "Bytes" | "Bool" | "Scalar" | "Point"
literal  := ("0x" HEX+ | DIGIT+) ("u8"|"u32"|"u64")?  "[" expr ";" INT "]"
stmt     := "let" "mut"? IDENT ":" ty "=" expr ";" | lvalue "=" expr ";"
          | "for" IDENT "in" expr ".." expr block | "if" expr block ("else" block)?
          | "test" block
ops      := "+ - * / %" on same-width ints; "==" "!=" "<" "<=" ">" ">=" -> Bool;
            "^ & |" and prefix "~"; "as" widening / "trunc_u8(u64)->u8"
builtins := rotl|rotr|shl|shr (u64, u64)->u64 | len(Bytes)->u64
          | byte_at(Bytes, u64)->u8 | set_byte(Bytes, u64, u8)->Bytes
          | slice(Bytes, u64, u64)->Bytes | concat | repeat(Bytes, u64)->Bytes
          | from_hex(String)->Bytes | bytes(String)->Bytes
          | to_u64_le(Bytes)->u64 | from_u64_le(u64)->Bytes
          | frame(args...)->Bytes
```

- All integer arithmetic is mod 2^n (`wrapping_*`), defined, never UB, never a
  panic; division by a zero literal is a compile error, by a zero value is a stuck
  evaluation (§5.4(e)). No implicit widening.
- `for i in 0..N` has runtime bounds; `i` is `u64`. There is no `while`, `break`,
  `return` or recursion outside the call graph, so every body terminates unless the
  interpretation budget `MAX_INTERP_OPS = 50_000_000` is hit, which is reported as
  an error naming the budget.
- Arrays are by value and fixed length; an out-of-range constant index is a compile
  error, a dynamic out-of-range index a stuck evaluation.
- **`frame(args...)`** is a new explicit encoding: for each argument in order, one
  type-tag byte (the same tags `Value::type_tag` uses), an 8-byte LE byte-length,
  then the bytes (`runtime.rs:427`'s internal prefix `b"milkybar-v1"`, counter and
  4-byte tag length are **not** part of `frame`; the variadic builtin `hash` keeps
  its own private encoding and is not desugared through `frame`). This removes the
  `concat(R,s)` / `concat(Rs,"")` ambiguity without changing any existing digest.
- `Bytes` is immutable; there is no mutable buffer type. `set_byte`, `concat` and
  `repeat` return new values; `repeat(b, n)` builds padding (cost charged to the
  interpreter budget).

**Macro vs helper vs modelled.** A `fn` with a `model` clause is modelled
(callable from every expression). A `fn` without `model` whose body is a
single expression using none of the body-only constructs is the bare macro of §1
(callable from every expression). Any other body — statements, `let mut`, `for`,
`if`, arrays, `u64`/bit ops, or a body-only builtin — makes it a **helper**:
interpreted, callable only from other interpreted bodies, and rejected if it is
named in a role, step or verify expression.

**Type checking, not label analysis, is what interpreted bodies get.** Since a
modelled fn body is only ever executed concretely, its internals never enter the
static label analysis of a role: a call `keccak256(e)` inside a role is one `Call`
expression whose `Flow` is computed from the declared model and the flow of `e`
(§5.3's rule for hiding symbols, reused for modelled fns). Consequently the
question "do secret labels flow through bit ops?" has the deliberate answer **there
are no bit ops in labelled expressions**: labels stop at the model boundary, the
only points of declassification remain a declared model and `reveal`, and the model
is printed as an assumption on every verdict (§7.2). What is enforced about the
body instead: types at definition, purity (below), and the declared output width.

**Purity.** An interpreted body may not call `random` (directly or via a bare fn)
and may not read any identifier other than its parameters and other declared
functions. Hence it is a deterministic function of its arguments, and "evaluated
twice" checks are unnecessary.

---

## 3. Implementation and model are separate declarations

```
fn keccak256(msg: Bytes) -> Bytes
    model random_oracle(output_bits = 256), collision_resistant(output_bits = 256),
          output_bytes = 32
{
    test { assert keccak256(bytes("")) ==
                 from_hex("c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"); }
    test { assert keccak256(bytes("abc")) ==
                 from_hex("4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"); }
    test { assert keccak256(repeat(bytes("a"), 135)) ==
                 from_hex("34367dc248bbd832f4e3e69dfaac2f92638bd0bbd18f2912ba4ef454919cf446"); }
    test { assert keccak256(repeat(bytes("a"), 136)) ==
                 from_hex("a6c4d403279fe3e0af03729caada8374b5ca54d8065329a3ebcaeb4b60aa386e"); }
    let st = keccak_bytes(msg);
    squeeze(st)
}
```

The `model` clause is a **closed set**: `random_oracle(output_bits = n)`,
`one_way`, `collision_resistant(output_bits = n)`, `output_bytes = n`. Semantics:
`random_oracle(output_bits = n)` implies `one_way` and `collision_resistant(n)`;
`output_bytes` declares the exact output length of a `Bytes` return and is
**mandatory** for one. There is no `inverting` or `prf` in `model`; those belong to
`primitive` properties (§5.2). Toned down from the earlier draft: `output_bits` is
checked statically (`≤ 8·output_bytes` for `Bytes`, `≤ 252` for `Scalar`; `n < 128`
is an error, `n < 256` a warning) and is not silently inferred from `output_bytes`.

### 3.1 The body is never unfolded symbolically

1. **Cost**: 24 rounds × 25 lanes × ~6 word-ops per call, per concrete evaluation,
   and the engine evaluates once per configuration (`AttackOptions.budget = 20000`,
   `attack.rs:977`).
2. **The symbolic domain cannot represent it.** `Sym` is `Scalar(Poly) |
   Point(Poly) | Bytes(usize) | Bool | Str` (`attack.rs:87`) with `Poly` a
   polynomial over the scalar field: no bitvectors, no words, no `and`. Symbolic
   Keccak is inexpressible, not slow.

So the symbolic meaning of a modelled fn is exactly its `model` clause; the body
only computes concrete values. This is printed on every report.

### 3.2 The adapter, programming, and why memoisation is mandatory

At a call to a modelled fn: `val = interpret(body, args)` and
`sym = intern(fn_id, arg_syms)` (`attack.rs:196`, unchanged; a `Scalar` return
becomes `Sym::Scalar(Poly::atom(id))` as `hash_scalar` does at `attack.rs:253`).
`intern` returns the same atom for the same argument symbols — "a deterministic
function of its arguments".

**Oracle programming is moved to the oracle call and memoised.** Today
`program_oracle` (`attack.rs:248-250`) returns `fresh_scalar(...)` on *every*
`hash_scalar` evaluation in a rewound session; two evaluations on identical input
therefore yield two different challenges, which is not a function and directly
enables the review's `zero_trick` false soundness `HOLDS` (two `hash_scalar` calls
in one expression become `c1 - c2 ≠ 0`, from which the extractor "recovers" `x`).
The new rule:

- In a rewound session, a call whose spec is `random_oracle` is served from
  `programmed: HashMap<(fn_id, Vec<Sym>), Dual>`, created on first use as a fresh
  attacker atom of the return sort with a fresh concrete random value (a random
  `Scalar`, or `output_bytes` random bytes, or a random point scalar multiple).
  Repeated queries with the same input symbols return the *same* dual.
- Because programming happens at the random-oracle call, it composes: a Bytes-valued
  oracle under `try_reduce` yields a fresh scalar in the rewound session with no
  syntactic "challenge term" predicate, and so does any deterministic expression of
  programmed results. There is no predicate to get wrong.

### 3.3 What is checked about implementation versus model

These are concrete checks run during `check` (vectors) and during every `run`/`attack`
evaluation of the modelled fn (the model-violation table is per invocation):

| check | rule | on failure |
|---|---|---|
| test vectors, **non-vacuous** | every `test` assert is `lhs == rhs` where `rhs` is a constant expression (literals, `from_hex`, `bytes`, `concat`) with no call to this fn, `lhs` calls this fn, the assert evaluates true; at least one `test` assert per modelled fn; `assert true` or a self-comparison is rejected | error at `check` |
| declared output length | concrete `val` of a `Bytes` return has exactly `output_bytes` bytes at every call | error (aborts the command) |
| determinism | follows from purity; plus `intern` dedup by symbols | — |
| collision observed | within an invocation, if two distinct concrete argument byte-strings map to the same concrete output for a `collision_resistant(n)`/`random_oracle(n)` fn | error: "implementation falsifies its declared collision resistance" |
| output width | static `output_bits` bounds (§3); `n < 128` error, `n < 256` warning | error/warning |
| reads only parameters | lexical free-identifier check, "parameter never used" lint | error/warning |

The collision table is cheap and doubles as the memo table keyed by argument bytes;
it catches a buggy implementation that ignores an input on any pair of calls the
command actually makes. It is a spot check, not a proof. The security claim itself
("24 rounds is enough", "the sponge is collision-resistant") is **not checkable**
and is carried as a printed assumption.

---

## 4. `Bytes`, `Scalar`, `Point`: conversions and reversible constructors

A conversion is a builtin with an explicit symbolic mode. There are two modes, and
the design's rule is: **if a constructor's inverse is computable, the attack engine
must have the inverse deduction rule; if it is not computable, its output is an
atom that reveals nothing of its inputs.**

| conversion / constructor | in roles? | encoding | symbolic rule |
|---|---|---|---|
| `frame(args...)` | yes | type tag, 8-byte LE length, bytes per arg | **reversible**: knowing the output reveals every argument |
| `encode(s: Scalar) -> Bytes` | yes | 32 bytes LE | **reversible**: reveals `s` |
| `compress(p: Point) -> Bytes` | yes | 32 bytes compressed Ristretto | **reversible**: reveals `p` (compression is injective) |
| `try_reduce(b: Bytes) -> Scalar` | yes | LE integer mod ℓ, 32 ≤ len ≤ 64 (wider uses `from_bytes_mod_order_wide`; shorter is LE zero-padded) | **forward only**: knowing `b` yields the scalar; the scalar reveals nothing about `b` |
| `from_hex(String)`, `bytes(String)` | yes | literal | public constant atom, no deps |
| `to_u64_le` / `from_u64_le`, `slice`, `repeat`, `byte_at`, `set_byte`, `len`, `concat`, int ops | interpreted bodies only | — | see §2/§3: a body's result is `val`; only a modelled fn crosses the boundary |
| any modelled `fn` | yes | body | per its `model` (§3) |

The reversible constructors are the reason review B2 found a hole: the earlier draft
gave `frame`/`encode`/`compress` forward `deps` only, so `reveal`ing
`frame("open", choice, r)` left `choice` unrecovered and `secrecy Alice.choice`
printed a false `HOLDS`. The fix is a stated deduction rule, not a special case:
**a reversible atom is "unpacked" in `Know`'s closure — when the atom is known,
every one of its dependency terms is added to the knowledge** (a scalar dep's
polynomial joins the scalar span, a point dep the point span, a bytes dep becomes
known). Because the reverse direction needs the dependency's concrete value for
the "confirmed against concrete values" line, `Atom.deps` stores `(Sym,
Option<Value>)` pairs. This is one builtin-level rule (`reversible: all args`)
that covers variadic `frame` and `concat`, which a per-index `invertible_with`
could not. For a user `primitive`, `invertible_with(sym, arg = i)` is the
single-position version of the same rule (§5.4).

Limits:

- `try_reduce` requires 32 ≤ length ≤ 64 (error otherwise). For a ≥ 256-bit input
  the reduction is within 2^-124 of uniform over `Scalar`; that bias is documented
  and is what lets a 32-byte `keccak256` digest serve as a challenge. No "warn
  below 48 bytes" (it would warn on every correct 32-byte digest). Lint: the
  argument should be rooted in `frame(...)` or in a modelled `one_way` fn; the
  reverse wording in the earlier draft ("frame whose leading component is
  one-way") is withdrawn.
- **No `Scalar -> Point`, no `decompress`**: both need a coin toss or a failure
  branch, and a silently failing `try` is a runtime soundness hole.
- `compress` and `encode` are **not** declared one-way; in the analyzer they are
  transparent constructors (§5.3), so `base`/nonce residue pass through unchanged.
  Only a modelled `one_way` hash makes a representation opaque.

---

## 5. Tier B: `primitive` — abstract symbols with equations and properties

```
primitive Aead {
    symbol seal(key: Bytes, nonce: Bytes, msg: Bytes) -> Bytes;
    symbol open(key: Bytes, nonce: Bytes, ct: Bytes) -> Bytes;
    equation open(k, n, seal(k, n, m)) = m;
    property one_way(seal);
    property keyed_prf(seal, key = 1);
    property unforgeable(seal, key = 1);
}
```

```
primitive_item := "symbol" IDENT "(" IDENT ":" ty, … ")" "->" ty ";"
                | "equation" expr "=" expr ";"
                | "property" name "(" IDENT ("," role "=" INT)* ")" ";"
```

A `primitive` has no body and no `model`: symbols, equations and properties are its
entire meaning, and it has no implementation (§5.6). Property names are a closed
set: `one_way(sym)`, `collision_resistant(sym, output_bits = n)`,
`keyed_prf(sym, key = i)`, `unforgeable(sym, key = i)`, `invertible_with(sym,
arg = i)`. Unknown names error with the list. `homomorphic` and any property not in
this set are rejected; they are not parsed and ignored.

### 5.1 Equations: termination and confluence

Equations are oriented term rewrite rules `l → r` over the primitive's symbols and
variables. Terms are built only from declared symbols and variables: no field `+`,
`*`, `1`, no builtins. (This is why `inv` no longer appears as an equation, §6.)
Declaration checks, each an error:

1. `vars(r) ⊆ vars(l)`; `l` is not a variable; the head of `l` is a symbol of the
   same primitive; all symbols in `l`/`r` belong to this primitive. No symbol has
   more than `MAX_RULES = 32` rules in one primitive (total ≤ 64 symbols, rules).
2. **Substitution-stable termination measure.** For every variable `x`:
   `occ_l(x) ≥ occ_r(x)` (no duplication on the right), and `|l| > |r|` (total
   symbol+variable nodes). Proof obligation discharged by the check: for any
   instance `σ`, `μ(t) = |t| + Σ_x occ_t(x)(|σx| − 1)` satisfies
   `μ(lσ) − μ(rσ) = (|l| − |r|) + Σ_x (occ_l(x) − occ_r(x))(|σx| − 1) > 0`, so
   every rewrite step strictly decreases `μ`: **termination is proven for all
   substitutions**. The earlier `(symbol nodes, term size)` lexicographic measure
   was not substitution-stable (the `p(q(r(x))) = dup(x,x)` cycle passed it).
   This is a syntactic sufficient condition, not full termination; rules outside
   it are rejected, not assumed.
3. **Left-hand-side shape.** The head `f` of `l` is the rule's only destructor
   position; there is at least one argument `t_j` of `f` that is a non-variable
   term and contains every variable of `l` (an **anchor**). This is what makes
   synthesis a pattern match rather than an enumeration (§5.4).
4. **Confluence.** Compute critical pairs (overlaps of `l` instances up to
   `MAX_CRITICAL_PAIR_SIZE = 64` nodes; 0 pairs if disjoint heads) and require each
   pair to have a common reduct by normalisation. Termination + joinable critical
   pairs gives confluence by Newman's lemma. Hitting the bound *rejects* ("could not
   establish confluence within 64 nodes"); a rule set needing > 8 pairs warns.
   Normalisation is additionally capped by `MAX_REWRITE_STEPS = 1024` and
   `MAX_NORMALISE_NODES = 256`; the proven termination makes the step cap
   unreachable for accepted rules, and a cut is reported as `UNKNOWN`, never `HOLDS`.

### 5.2 Properties: what each one means for `check` and `attack`

Properties are claims about one symbol. Consumers: (A) the analyzer's flow rule,
(D) the attacker deduction, (L) lints. **Default with no property is a transparent
constructor**: all arguments visible, output reveals them in the attacker model
(deps forward, no inverse), analyzer flow is the conservative join of §5.3.

| property | (A) analyzer flow | (D) attacker deduction | (L) lint |
|---|---|---|---|
| *(none)* | transparent join: base = join of args, nonce deps become residue, no affine | deps forward; *and* a symbol with no properties is a constructor: derivable from derivable args | `undeclared-symbol` warning if no equation either |
| `one_way(s)` | hiding (below) | none beyond deps; output stays opaque | — |
| `collision_resistant(s, n)` | **transparent** (collision resistance implies nothing about hiding: identity is injective) | none; records injectivity-on-args as an assumed axiom | `n < 128` error; `n < 256` warning |
| `keyed_prf(s, key = i)` | hiding; arg `i` is a key position | as `one_way` | L2: key arg `Public` or literal at **any** call site ⇒ **error** |
| `unforgeable(s, key = i)` | hiding; arg `i` is a key position | as `one_way` | L2 as above; `Bool` return ⇒ error |
| `invertible_with(s, arg = i)` | **reveals** arg `i` (transparent join; carries arg `i`'s flow and all args') | **new rule**: a known atom of `s` makes argument `i`'s term known | with `one_way`/`collision_resistant`/`keyed_prf`/`unforgeable` on the same symbol ⇒ error (contradiction) |

`random_oracle` is a **model** annotation on a modelled `fn` (§3) and on a
`native` spec (§6), not a property of an abstract symbol: it is the statement that
the concrete values are the oracle's answers, which a symbol with no implementation
cannot make. Its flow effect is `one_way`'s.

Why `one_way` adds no deduction rule: the attacker relation is "compute from what
you have", an opaque atom with declared deps already over-approximates it, and
`one_way` only removes a power (inversion) the model never granted. So `one_way`
changes what `check` accepts and what a report admits, not which attacks are found.
`invertible_with` is the only property that adds deduction power, and it is the one
with the contradiction error attached.

### 5.3 Analyzer integration: hiding vs transparent, no self-blinding

A call to a modelled fn or abstract symbol is handled by the existing `flow_call`
dispatch, consulting the spec. There are exactly two flow rules:

**Transparent** (no properties, `collision_resistant` alone, `invertible_with`):
`base = join_base` of args; `affine` cleared; every nonce of every arg moves to
`residue_nonce_deps`; `has_secret_term`/`has_unblinded_secret_hash` = any arg's;
`ty` = declared return. This can only lose protection relative to its arguments,
never gain it, and it is also the rule for `encode`/`compress`/`try_reduce`/the
protocol-level builtins.

**Hiding** (`one_way`, `random_oracle`, `keyed_prf`, `unforgeable`): mirrors
`flow_hash` (`analyzer.rs:1479`) and keeps its invariants:

- If every argument has base `Public` and no nonce deps / secret term, the output
  is `Public` (a hash of public values is public, as today).
- Otherwise the result is a **maskable** flow with `base = Secret` — never
  `Public` (returning `Public` would hit Branch 1 `is_public()` at
  `analyzer.rs:1740` and bypass nonce consumption; that was review B3).
- **Blinders**: (i) a `Nonce`-kind direct binding in any hidden argument position,
  found through transparent `frame(...)` wrappers, is a nonce blinder and yields
  `hash_blinding`; or (ii) a direct binding with `BindingKind::Secret` (and
  `derived_from_random`) in a declared **key position** (`key = i` of
  `keyed_prf`/`unforgeable`) is a key blinder and yields `key_blinding`. A `Secret`
  in a non-key position — including its own presence in `hash("c", choice)` — is
  **never** a blinder: that is the `bad_unblinded_hash.mb` error and the
  self-blinding bug of review B3. A key blinder does not mask its own argument;
  it masks the other arguments of the call.
- **Nonce blinders** follow the existing `NonceState` machine: Branch 3 requires
  them `Unused`, errors on reuse, and moves them to `HashBlinded` with
  `hash_committed_secrets` collected as today.
- **Key blinders** get an analogous new per-binding state: `Fresh → Committed` when
  sent in a key-masked call. `reveal` of a `Committed` secret binding is an error
  ("revealing `k` after it keyed `mac(k,m)` de-blinds the message"), whereas a
  `Fresh` secret may be revealed (its secret state is tracked independently of
  `hash_committed_secrets`, which only carries nonce-committed secrets).
- **No blinder at all** ⇒ the unblinded branch, exactly as `hash` today: base
  `Secret`, `has_unblinded_secret_hash = true`, and the send rule errors. Hiding
  is opt-in and a hiding call without a fresh blinder is a leak, not a mask.
- A `Bool` return (`verify`) is labelled by `join_base` like any `Bool` (rule B-8),
  so sending a verifier's answer leaks a bit and is rejected by the existing rule.

### 5.4 Attack engine: deps, normalisation, anchored synthesis, `val: Option<Value>`

The engine is extended at five precisely named points.

**(a) Forward deps** (`attack.rs:196`, `:533-543`): unchanged; a known atom
becomes known once every dep is derivable.

**(b) Normalisation and constructor construction.** Terms are the symbolic
normal forms used by `intern`; every symbol application the attacker can build from
derivable arguments is derivable (deps forward), and reversible constructors (§4)
plus `invertible_with(i)` unpack their arguments `(i)` from a known atom. Rules are
applied to normal forms so `open(k,n,seal(k,n,m))` normalises to `m`.

**(c) Anchored destructor synthesis** (replaces the earlier tuple enumeration,
which both missed constructor subterms and linear-combination keys and could hang
without a budget cut). For each equation with LHS `f(t1..tn) → r` and each anchor
`t_j` (§5.1 rule 3): for each known term `T` whose head is the anchor's head,
match the anchor against `T` (non-linear variables require syntactically equal
subterms). A successful match binds every variable of `l`; instantiate the arguments
of `f`. If every instantiated argument `σ(t_i)` is **derivable** (known term, span,
constructor of derivable args, reversible unpack, `invertible_with`), then `σ(r)`
is added to the knowledge. Justification: the attacker can apply a public `f` to
derivable arguments; the anchor match finds the relevant tuple without enumerating
`|knowledge|^arity` tuples. This handles both review counterexamples: `SplitKey`
(`combine(k1,k2)` is derivable from `k1,k2`, matching `seal(k1,k2,m)` binds the
variables whose instances are derivable) and the linear-combination key
(matching `seal(k, m)` against `seal(k1+k2, m)` gives `σ(k) = k1+k2`, derivable
via the span — no combination is enumerated). Cost is `rules × known terms ×
pattern size`; `MAX_SYNTH_MATCHES = 50_000` counts **match attempts**, and a cut is
`UNKNOWN`, never `HOLDS`. Equations without a suitable anchor are rejected at
declaration (§5.1 rule 3), not silently unused.

**(d) `val: Option<Value>` and the symbolic-only mode.** An abstract `primitive`
has no implementation, so its atoms and anything computed from them have no
concrete value: `Dual.val` and `Atom.val` become `Option<Value>` (concrete for
everything today; `None` only for terms depending on an abstract symbol). All five
sites that currently pattern-match on `val` are given an explicit rule, with no
catch-all fallback:

| site (`attack.rs`) | with `val = Some(v)` | with `val = None` (abstract) |
|---|---|---|
| `Know::reduce` `:423` | substitute known scalar atom by its value | do not substitute; add the atom's polynomial to the scalar span as a generator, so derivability stays exact over the free field |
| `apply_opt` `:894-934` | unchanged | dispatch on the **sort** of `Sym`, produce fresh attacker atoms of the same sort with `val = None` (Chosen/Offset), zero/identity/empty-bytes (Identity); an unsupported sort is stuck, never `honest.clone()` |
| asserts `:795`, `:853` | `Some(true)` accepts, `Some(false)` rejects | three-valued: equality of normal forms → `Some(true)` if identical, undecided `None` if distinct; acceptance `None` makes the session "acceptance unknown" |
| `check_agreement` `:1141` | compare `a.val == b.val` | identical normal forms compare equal; otherwise undecided → `UNKNOWN` |
| `explain_inner` `:562-596` | linear span + concrete confirmation | symbolic derivation under the declared equations, reported "symbolically derived; no concrete model, not confirmed on concrete values" |

Disclosure rule: a goal may be reported `HOLDS` only when no session it depends on
had unknown acceptance, no compared pair was undecided, and no synthesis budget was
cut. Otherwise it is `UNKNOWN` with the reason named. An `ATTACK` needs only a
positive symbolic witness and is labelled symbolic when abstract terms are involved.

**(e) Stuck evaluation is local.** A runtime partiality failure inside a role
(`byte_at` out of range, `try_reduce` wrong length, division by zero, a receive of
`Opt::Identity`'s zero-length `Bytes` where a 32-byte value was expected —
`attack.rs:931` delivers `Vec::new()`) currently returns `Ev::Fatal` and aborts the
whole attack run (`attack.rs:1352`). It becomes `Ev::Stuck`: that role's session is
aborted and the affected goals are `UNKNOWN` unless an attack is positively
witnessed. This is what makes active-attacker options safe on interpreted bodies.

### 5.5 Not expressible (rejected with a message naming the workaround)

- Commutativity/associativity; AC rewriting modulo the field (`x * inv(x) = 1`);
  any equation mentioning `+`, `*`, `1` or a builtin — rules are first-order term
  rules over primitive symbols only.
- Bilinear/pairing relations, multi-group or multi-prime-order models.
- Side conditions, non-syntactic matching, guessing/inversion not declared by
  `invertible_with`.
- `homomorphic` (needs a second formal level in `Poly`; write the scheme over `*G`
  as a `fn`).
- Inequalities, distinctness hypotheses, negative properties.

### 5.6 Runtime: an abstract primitive refuses to run

`milkybar run` on a protocol calling a `symbol` of a `primitive` exits with an
error naming the symbol and suggesting `fn` or `native`. A synthesised reference
model is rejected: it would print authoritative wire values for a function nobody
implemented. `check` and `attack` work on abstract primitives; that is the use case.

---

## 6. Tier C: `native`, and re-expressing `hash`, `hash_scalar`, `inv`

A `native` primitive is an entry in a new `prim.rs` with both a concrete
implementation and a Rust symbolic adapter (`sym` hook). Only the stdlib gets a
hook; user code has `fn` and `primitive`.

```
native primitive Hash {
    symbol hash(tag: String, payload: Bytes) -> Bytes;   // variadic native arity,
    property one_way(hash);                              // own private encoding
    property collision_resistant(hash, output_bits = 256);
}
native primitive HashScalar {
    symbol hash_scalar(tag: String, payload: Bytes) -> Scalar;
    property one_way(hash_scalar);
    model random_oracle(output_bits = 252);              // needed for FS rewinding;
}                                                        // a native has an oracle impl
```

(A `native` spec, being a real oracle implementation, carries `model`
annotations as well as properties; an abstract `primitive` carries properties
only.)

- The variadic builtins keep `hash_values`' exact encoding and their internal
  desugaring is not exposed as `frame`; the S5 differential test compares concrete
  outputs and `check` diagnostics on every `examples/` file.
- **`inv` stays a native with a hand-written symbolic hook and no term equations.**
  The earlier draft's `equation x * inv(x) = 1` was not a term rule (§5.1 requires
  symbols and variables only), had an unjoinable critical pair without
  commutativity of `*` (which §5.5 rejects), and could not match expanded `Poly`
  forms without AC rewriting. Its cancellation behaviour is outside this phase;
  that limitation is already in the README. A future native hook could attach an
  inverse tag to scalars without going through the user equation fragment.
- The differential gate: identical `check` diagnostics, identical `attack` verdicts
  and summaries, identical `run` output on every example before the hard-coded
  dispatch is deleted. `hash_values` stays as the single concrete implementation,
  since `attack.rs` computes concrete values through it and the two must agree.

---

## 7. Soundness: a declaration can be wrong, and that must never be silent

### 7.1 Conservative defaults

Undeclared symbol ⇒ transparent (no hiding). Modelled fn returning `Bytes` without
`output_bytes` ⇒ rejected. Modelled fn without test vectors ⇒ rejected at `check`.
`primitive` symbols in `milkybar run` ⇒ refused. Equations ⇒ rejected unless they
pass §5.1. A goal depending on an undecided abstract check ⇒ `UNKNOWN`.

### 7.2 Assumptions printed on every verdict, and `--strict`

`AttackReport` gains `assumptions: Vec<Assumption { what, String, site: Span, kind:
Declared|Builtin }>` and `GoalResult` an `assumes` list. The CLI prints, for every
invocation that concludes anything:

```
  assumes keccak256: random_oracle(output_bits = 256), collision_resistant(256), output_bytes = 32
                     (examples/lib/keccak.mb:2; 4 test vectors passed)
  assumes Mac.mac: unforgeable(key = 1)                                     (lib/mac.mb:12)
  line 24: secrecy Prover.x  HOLDS (assuming keccak256, Mac.mac)
```

A verdict that used a user declaration and omits it from its list is a **bug**, with
a test. `check` prints the equivalent closing line. `--strict` downgrades every
verdict resting on a `Declared` assumption to `UNKNOWN` with the list; `Builtin`
assumptions are always printed and cannot be suppressed.

### 7.3 The equation ↔ visibility cross-check

An equation states a law; a property states what an attacker cannot do. They can
contradict each other, and the check is on **unconditional exposure**, defined
syntactically with the hiding positions of §5.2.

For an equation `g(t1,…,tn) → r`, a hidden argument position of a symbol `s` is:
every position of `s` if `s` has `one_way`/`keyed_prf`/`unforgeable`; none
otherwise. For each variable `v` in `r`:

- `v` must occur in `l`. Let `J = {j : v occurs in t_j}` (with `t_j = v` allowed).
- If `n = 1` (a unary destructor) the exposure is **unconditional**: error if `g`
  hides. (`unseal(seal(m)) = m`, `peek(commit(r,m)) = m`.)
- Otherwise, for every `j ∈ J` and every other argument `t_i` (`i ≠ j`), `t_i` must
  be **protected by `t_j`**: `vars(t_i)` is non-empty and every variable of `t_i`
  occurs in `t_j` only inside hidden positions of a symbol in `t_j`. If any
  co-argument is unprotected, error.
  - `tag(k,m) = m`: co-argument `k` has variables not occurring in `t_2 = m` ⇒
    unprotected ⇒ **error**.
  - `open(k, n, seal(k,n,m)) = m`: co-arguments `k` and `n` occur in `t_3` only as
    hidden arguments of `seal` ⇒ protected ⇒ allowed (conditional; synthesis fires
    only when `k` and `n` are derivable).
  - `recover(pk, sign(sk,m)) = m`: `pk` does not occur in `t_2` ⇒ unprotected ⇒
    **error**.
  - `unseal(pair(seal(m), 0)) = m`: `g` is unary ⇒ error (a transparent wrapper
    does not launder a unary destructor).

This is conservative; a rule the check rejects can be re-expressed with the key or
nonce as an explicit extra argument of the destructor, which is the shape the
synthesis rule wants anyway.

### 7.4 Lints (L1–L9), with L2 an error at every call site

| id | condition | severity |
|---|---|---|
| L1 | `invertible_with` with a hiding property on the same symbol | error |
| L2 | a `keyed_prf`/`unforgeable` key argument is `Public` (base `Public`, no nonce deps) or a literal at **any** call site | error |
| L3 | `collision_resistant`/`random_oracle` with `output_bits < 128` (error) or `< 256` (warn); `output_bits > 8·output_bytes` or `> 252` for `Scalar` | error/warning |
| L4 | `unforgeable` on a `Bool`-returning symbol | error |
| L5 | a symbol with no properties and no equation | warning |
| L6 | a `one_way` `Bool` used directly as a peer-role assert operand | warning |
| L7 | a tag literal not namespaced by its fn name; a `try_reduce` argument not rooted in `frame(...)` or a modelled one-way fn | warning |
| L8 | an equation set needing > 8 critical pairs | warning |
| L9 | a bare `fn` expanding past 50% of the node budget at a call site; a modelled fn with fewer than two vectors of distinct input lengths (Bytes parameter) | warning |

L2 is the review's "unforgeable primitive with a publicly derivable key": it was a
warning in the earlier draft, which let one benign call (`mac(secret_k, msg)`)
alongside one bad call (`mac(public_key, msg)`) pass both `check` and `attack`.
Passing a public value as a declared secret key is a contradiction at that call
site, so it is an error, and `milkybar attack` is gated on `check` (§9) so no
`HOLDS` can be printed over it.

### 7.5 Residual risk, admitted

An equation or property can be semantically wrong while passing every check —
`verify(sk*G, m, sign(sk,m)) = true` is consistent with a `sign` that leaks `sk`.
Vectors and concrete checks catch implementation bugs (wrong length, ignored input
on observed pairs, a constant function on the vectors); they cannot establish a
computational claim. The mitigation is procedural: printed assumptions, `--strict`,
and the independent gate on the primitive library itself.

---

## 8. Worked example, end to end

### 8.1 `examples/lib/keccak.mb` (abridged; full file ~140 lines, S6 delivers `use`)

The body language is concrete and interpreted. Helper fns are helpers (no model),
called only from the modelled `keccak256`; all statements are theirs, not the
protocol's.

```
fn keccak256(msg: Bytes) -> Bytes
    model random_oracle(output_bits = 256), collision_resistant(output_bits = 256),
          output_bytes = 32
{
    test { assert keccak256(bytes("")) == from_hex("c5d246…a470"); }
    test { assert keccak256(bytes("abc")) == from_hex("4e0365…c45"); }
    test { assert keccak256(repeat(bytes("a"), 135)) == from_hex("34367d…f446"); }
    test { assert keccak256(repeat(bytes("a"), 136)) == from_hex("a6c4d4…386e"); }
    let st = absorb_all(zeros25(), msg);
    squeeze32(st)
}

fn zeros25() -> u64[25] { [0u64; 25] }

fn absorb_all(st: u64[25], msg: Bytes) -> u64[25] {
    let n = (len(msg) + 1u64) % 136u64;
    let pad_len = (136u64 - n) % 136u64;
    let padded = concat(concat(msg, bytes("\x01")), repeat(bytes("\x00"), pad_len));
    let padded = set_byte(padded, len(padded) - 1u64, byte_at(padded, len(padded) - 1u64) ^ 0x80u8);
    let mut s = st;
    for off in 0u64..(len(padded) / 136u64) {
        let blk = slice(padded, off * 136u64, off * 136u64 + 136u64);
        for i in 0u64..17u64 { s = xor_lane(s, i, to_u64_le(slice(blk, i * 8u64, i * 8u64 + 8u64))); }
        s = keccak_f(s);
    }
    s
}

fn keccak_f(st: u64[25]) -> u64[25] {
    let mut a = st;
    for r in 0u64..24u64 {
        a = theta(a);
        a = rho_pi(a);
        a = chi(a);
        a = iota(a, r);
    }
    a
}
```

(The 136-byte vector is the one that exercises the loop bound: a 136-byte message
fills block 1, `0x01` is byte 0 of block 2 and `0x80` byte 135 of block 2.) The
digests were computed by an independent Keccak-256 implementation of the spec that
reproduces both published vectors. Its suite: the four vectors, `output_bytes = 32`
checked at every call, collision observations checked per invocation.

### 8.2 `examples/goals/schnorr_fs_keccak.mb`

```
use "lib/keccak.mb";

protocol SchnorrFSKeccak {
    group G = Ristretto255;

    role Prover   { secret x = random(Scalar); public X = x * G; }
    role Verifier { knows Prover.X; }

    step prove {
        Prover {
            nonce k = random(Scalar);
            let R = k * G;
            let c = try_reduce(keccak256(frame(X, R)));
            let s = k + c * x;
        }
        Prover -> Verifier: R, s;
    }

    verify Verifier {
        assert s * G == R + try_reduce(keccak256(frame(X, R))) * X;
    }

    threat { sessions Prover = 2, Verifier = 2; network active; }
    goal secrecy Prover.x;
    goal soundness Verifier accepts => knows Prover.x;
    goal agreement Verifier accepts with Prover on { X, R, s };
}
```

Expected output:

```
$ milkybar attack examples/goals/schnorr_fs_keccak.mb
protocol SchnorrFSKeccak
  assumes keccak256: random_oracle(output_bits = 256), collision_resistant(256), output_bytes = 32
                     (lib/keccak.mb:1; 4 test vectors passed)
  line 25: secrecy Prover.x  HOLDS (assuming keccak256)
      no attack found within bounds: 2 session(s), active network, … configuration(s) (exhaustive)
  line 26: soundness Verifier accepts => knows Prover.x  HOLDS (assuming keccak256)
      rewinding extractor recovers Prover.x: … (confirmed against concrete values)
  line 27: agreement Verifier accepts with Prover on { X, R, s }  HOLDS (assuming keccak256)
```

The soundness verdict relies on §3.2: in the rewound session the `keccak256` call
is programmed (memoised by argument symbols), so `try_reduce(…(X,R))` is a fresh
challenge distinct from session 0's and the extractor recovers `x`. If the user
writes `frame(R)` without `X`, the tool still says HOLDS — weak Fiat-Shamir needs
the attacker to *choose* `X`, which this engine cannot express; a documented limit.

### 8.3 Broken declarations the tool must catch

```
primitive Seq { symbol tag(k: Bytes, m: Bytes) -> Bytes; property one_way(tag);
                equation tag(k, m) = m; }
$ milkybar check
error: equation `tag(k, m) = m` exposes `m` with no protecting co-argument, but
       `one_way(tag)` declares it hidden; one of the two is false

primitive Silent { symbol seal(m: Bytes) -> Bytes; symbol unseal(c: Bytes) -> Bytes;
                   property one_way(seal); equation unseal(seal(m)) = m; }
error: `unseal` is a unary destructor, so `m` is recoverable from `seal(m)` alone:
       a keyless inverse of a symbol declared `one_way`

protocol BadMacChannel { …; step m { Client { let a = mac(key, n); } Client -> Server: a; } … }
error: `mac` declares `unforgeable(key = 2)` but argument 2 is `Client.key`, which is
       `public` at this call site: it cannot be a secret key
milkybar check → exit 1; milkybar attack → refuses to print verdicts over a failed check

primitive Loop { symbol p(x: Bytes)->Bytes; symbol q(x: Bytes)->Bytes;
                 symbol r(x: Bytes)->Bytes; symbol dup(x: Bytes, y: Bytes)->Bytes;
                 equation p(q(r(x))) = dup(x, x);
                 equation dup(u(v(w(x))), y) = p(q(r(y))); }
error: equation duplicates `x` on the right-hand side (occ_l(x) = 1 < occ_r(x) = 2);
       rewriting need not terminate
```

---

## 9. Staging

Every stage ends with the full test suite green and an independent-reviewer gate
(fresh-context adjudicator, read-only charter, verdict in `ADJUDICATION_LOG.md`).
**Stage gate (applies to all):** `check` passes on every example; `milkybar attack`
runs the analyzer first and refuses to print verdicts (exit nonzero) when `check`
reported an error; no out-of-fragment construct produces `HOLDS` — it produces an
error or `UNKNOWN` naming the reason; every budget that can bite converts `HOLDS`
to `UNKNOWN`.

**S1 — call-by-value `fn` macro, and oracle programming memoisation.**
~400 lines. `token.rs`/`ast.rs`/`lexer.rs`/`parser.rs` (`fn`), new `expand.rs`,
internal `ExprKind::Let` handled in `runtime.rs`/`attack.rs`/`analyzer.rs`,
programming memo in `attack.rs`. Bare bodies restricted to the existing expression
grammar; node budget checked incrementally. CLI: `attack` gated on analyzer errors.
Tests: expansion equals hand-written let source; `zero_trick(hash_scalar(...))` does
**not** yield a false soundness `HOLDS`; duplicate `hash_scalar` calls in one
expression in a rewound session return the same challenge; unused parameter still
evaluated; DAG/hygiene/arity checks.

**S2 — interpreted bodies, model clause, conversions, reversible deduction.**
~1400 lines (the Keccak stage is sound end to end or not shipped).
`token.rs`/`ast.rs`/`parser.rs` (integers, arrays, `for`/`if`/`let mut`,
model/test clauses), new `interp.rs`, new `prim.rs` (`Spec`, `Model`, `Registry`),
`runtime.rs` (registry dispatch, `frame`/`encode`/`compress`/`try_reduce`),
`attack.rs` (`Ctx::call` by spec, reversible-unpack rule, programmed oracle by
spec, collision/width tables), `analyzer.rs` (hiding/transparent call rules,
`key_blinding`, `SecretState::Committed`, nonce blinder through `frame`),
assumption list + `--strict`, `--` example library (single file; `use` is S6).
Tests: 135/136 multi-block vectors; `frame` leak ATTACK (`reveal opening` →
`secrecy choice` ATTACK, the B2 case); model checks (wrong `output_bytes`
error; collision error; vacuous test rejected; `assert true` rejected); FS
extractor recovers `x` under programmed Bytes oracle; `bad_unblinded_hash.mb`
still errors (no self-blinding); a nonce consumed inside `frame(...)` is consumed;
a modelled fn with no `output_bytes` is rejected.

**S3 — abstract `primitive`s without equations.**
~500 lines. Parse `symbol`/`property`; **`equation` is a parse error naming S4**
(never parsed-and-ignored). `Dual.val: Option<Value>`, symbolic-only mode at all
five sites, stuck-is-local, lints L1–L6, `run` refuses, assumption lines for
properties. Gate: every abstract goal whose acceptance/agreement is undecided is
`UNKNOWN`; no secret-derived value passes `check` through an undeclared/hiding
symbol without a blinder; `BadMacChannel` L2 error at the call site.

**S4 — equations: termination, confluence, normalisation, anchored synthesis,
exposure check.**
~600 lines in `parser.rs`/`prim.rs`/`attack.rs`/`analyzer.rs`. Tests: the `Loop`
cycle rejected; `SplitKey` and linear-combination-key protocols flip `HOLDS` →
`ATTACK` only via synthesis; AEAD with `k,n` public on the wire derives `m`,
without them does not; `unseal` unary rejected; `recover(pk, sign(sk,m))`
rejected; `tag(k,m)=m` rejected; synthesis match budget cut → `UNKNOWN`.

**S5 — `native` stdlib re-expression.**
~300 lines in `prim.rs`/`runtime.rs`/`attack.rs`. `Hash`, `HashScalar`
(`random_oracle` model), `Inv` with a Rust hook and no equation. Gate: the §6 differential
suite passes on every example before hard-coded dispatch is removed.

**S6 — library files (`use`).**
~200 lines. Path resolution relative to the importing file, no cycles, no remote
fetch, interning collisions rejected, and the content hash (first 8 hex of SHA-256)
printed on every `assumes` line for a library-defined declaration.

### 9.1 Performance

Keccak-256 of a short input is ~3–4 × 10³ `u64` ops: ~20–40 µs per call in a
tree-walking interpreter, ~3–8 µs with slot-indexed frames. The engine evaluates
concretely once per configuration and session; memoising by (fn id, argument bytes)
is sound by purity and has a high hit rate because configurations change only
network choices. A user who wants native speed declares it:

```
fn keccak256(msg: Bytes) -> Bytes builtin "keccak256@milkybar-1"
    model random_oracle(output_bits = 256), collision_resistant(output_bits = 256),
          output_bytes = 32
```

**No automatic substitution of a native implementation for a body by test-vector
match** (the earlier draft's fast path was wrong: `attack.rs::simulate` evaluates
asserts on the concrete `val` and `check_agreement` compares concrete values, so a
different implementation can change acceptance and findings, not only the clock). A
`builtin` declaration is explicit, runs no Milkybar body, prints
`note: executing the shipped builtin "keccak256@milkybar-1"; no Milkybar body was
executed`, and records it on the assumption line. `MAX_INTERP_OPS` bounds a run.

### 9.2 Adversary checklist for the reviewer of each stage

1. Duplicate an oracle call (via a macro, a binding, or two calls in one
   expression) in a rewound session; require no false soundness `HOLDS`.
2. Launder a secret through every new construct without `reveal`; require a `check`
   error at each (bit ops only exist in interpreted bodies; conversions are
   transparent; hiding calls need a nonce or key blinder that is not the secret).
3. Self-blind a secret (`hash("c", choice)`, `keccak256(encode(choice))`); require
   the unblinded-secret-hash error.
4. Reuse a nonce conditionally: as key blinder, through `frame`, or in a repeated
   bind; require the existing state-machine error.
5. Reveal a key that keyed a MAC/commitment; require error (`Committed`).
6. For every equation: try nested constructors, a derivable linear-combination key,
   an out-of-fragment composition, and an equation that cycles or has an unjoinable
   critical pair; require synthesis/ATTACK or a declaration error, never `HOLDS`
   or a hang.
7. For every conversion, `reveal` its output and require `secrecy` on the input to
   be ATTACK for reversible ones and HOLDS only where forward-only is sound.
8. Attack a modelled fn's implementation: wrong output length, ignores an input on
   a pair the run evaluates, vacuous vector, `assert true`; require an error, and a
   test-vector file that falsely validates must fail.
9. Assert `s*G == R` in a protocol whose challenge is out of fragment or whose
   acceptance is undecided; require `UNKNOWN`, not `HOLDS` or a fabricated ATTACK.
10. Feed `Opt::Identity`'s empty `Bytes` into every new byte builtin; require the
    role to abort as `Stuck`/`UNKNOWN`, never the whole run to die or HOLDS.

---

## 10. Non-goals

- Bit ops, arrays, `u8`/`u64`, loops outside interpreted bodies; any new operator in
  a role/step/verify expression.
- Floats, `i128`, generics, traits, user-defined sorts, mutable references, `while`,
  recursion outside a checked call graph, data-dependent loop bounds (loops are
  bounded by `MAX_INTERP_OPS`).
- A new curve, second group, pairings, bilinear maps.
- User Rust at runtime: `native` and `builtin` are stdlib-only.
- Computational-security reasoning: no security-level estimates, no guessing model,
  no unbounded/unification/AC equations, no side conditions.
- `homomorphic` and field-level (`+`, `*`, `inv`) equations.
- Length hiding: padding leaks length; `len` is not available in role expressions at
  all and a modelled `Bytes`-returning fn has a fixed declared `output_bytes`.

---

## 11. Open questions for the owner (5, each with a recommendation)

1. **Should `one_way` be the default for an abstract symbol?** Default-transparent
   is safer but noisier. *Recommend transparent-by-default*, as designed; a
   `default one_way` header can be added later if libraries complain.

2. **Should a verdict resting on a user declaration still read `HOLDS`?** Options:
   `HOLDS (assuming keccak256)` with the `assumes` line; a distinct `HOLDS*`; or
   `UNKNOWN` for any user declaration. *Recommend the first plus `--strict` for the
   third*, with `--strict` in CI on the stdlib.

3. **Does an abstract `primitive` make `run` refuse?** *Recommend refusing*; a
   synthesised reference implementation prints authoritative output for a function
   that does not exist.

4. **Is an unqualified `use "lib/keccak.mb"` acceptable without pinning?** A
   swapped library keeps the same `model` line. *Recommend `use` plus the content
   hash printed on every `assumes` line*; full pinning is a later decision.

5. **Is excluding `homomorphic` and field equations from phase 3 acceptable?** The
   engine has one formal level (`Poly * G`); a second level changes `Poly` itself.
   *Recommend yes: ship without them*, with the `*G` + `fn` workaround documented,
   and reconsider only when a real scheme demands it.

---

## 12. Fixed by review round 4

Independent review of `7906d96` returned REJECT with B1–B9 and advisories. Every
finding was checked against the baseline code and the document; all are accepted.
(Items already remediated in `59b21d9` — unary destructors, the secret-shape rule,
the 135/136 vectors, the `try_reduce` note — are carried forward; the design now
makes several of them structural rather than textual, noted below.)

| finding | verdict | what changed |
|---|---|---|
| **B1** call-by-name + non-memoised `program_oracle` → false soundness HOLDS | confirmed (`attack.rs:248-250` returns a fresh scalar every evaluation) | §1: expansion is hygienic **call-by-value** via an internal `ExprKind::Let`; every argument is evaluated once. §3.2: programming moved to the random-oracle call and **memoised by (fn_id, argument symbols)** for both `Scalar` and `Bytes` returns, so an oracle is a function even when programmed. §9 S1 gate adds the `zero_trick` and duplicate-query tests. |
| **B2** conversions/bit ops lack inverse deduction rules → false secrecy HOLDS | confirmed (`deps` is forward only; `Sym` has no words) | §4: every constructor is either **reversible** (unpack rule in `Know`: knowing the atom reveals all deps; `Atom.deps` carries `(Sym, Option<Value>)`) or forward-only (`try_reduce`), stated per builtin; §5.4(b). Bit ops are **confined to interpreted bodies** (§2), so no symbolic word fragment is needed; a `xor`-bodied bare `fn` is a declaration error. S2 gate has the `frame` reveal → ATTACK test. |
| **B3** `flow_apply` breaks masking/nonce-blinding/secret-committed invariants | confirmed (`is_public` precedes Branch 3; `hash_committed_secrets` only checked on nonce reveal) | §5.3: hiding output is `base = Secret` (never `Public`); only a **key-position** direct `Secret` binding (`key = i`, `derived_from_random`) is a key blinder and it never masks its own argument; `Secret` in a non-key position is never a blinder (`bad_unblinded_hash.mb` stays an error); nonce blinders found through `frame`; key blinders get `SecretState::Committed` and `reveal` of a committed key errors. |
| **B4** abstract primitives omit `val`; five `Value`-sites fail silently | confirmed (`reduce`, `apply_opt`, two assert sites, `check_agreement`, `explain_inner`) | §5.4(d): `val: Option<Value>` with an explicit rule at each of the five sites, no catch-all fallback; three-valued asserts; `UNKNOWN` when acceptance/agreement is undecided; symbolic-only explanation wording. S3 gate lists each site. |
| **B5** destructor closure misses constructor subterms and linear-combination keys | confirmed | §5.4(c): replaced tuple enumeration by **anchored pattern-matching synthesis**: match the LHS anchor against known terms, bind all variables, require every instantiated argument derivable (span, constructor, reversible, `invertible_with`). Handles `SplitKey` and `seal(k1+k2, m)` without enumerating combinations; `MAX_SYNTH_MATCHES` counts match attempts and cuts to `UNKNOWN`. §5.1(3) requires an anchor at declaration. |
| **B6** termination measure not substitution-stable; exposure check gaps; `Inv` violates §5.1/§5.5 | confirmed (`p(q(r(x)))=dup(x,x)` cycles; unary `peek`; `x*inv(x)=1` not a term rule) | §5.1(2): substitution-stable measure (`occ_l ≥ occ_r`, `|l| > |r|`) with the proof that `μ(lσ) > μ(rσ)`; `MAX_REWRITE_STEPS`. §7.3: unary destructor is unconditional; co-arguments must be **protected** (their variables occur in the matched term only in hidden positions), catching `tag(k,m)`, `recover(pk,sign(...))`, `peek(commit(...))`, `unseal(pair(seal(m),0))` while allowing AEAD. §6: `Inv` keeps a native symbolic hook and has no user equation, resolving the contradiction. |
| **B7** `repeat`/`slice` + always-public `len()` declassify secrets | confirmed on the reviewed revision; fixed in `59b21d9` at the textual level | Now structural: **`len`, `repeat`, `slice`, `byte_at`, `set_byte`, loops and `u64` exist only in interpreted bodies**, none of which is label-analysed or reachable from a role expression; role expressions gain no shape builtin; a modelled `Bytes`-returning fn declares mandatory `output_bytes`, concretely checked at every call, so `len` of a modelled result is a static constant. |
| **B8** S2/S3 ship unsound intermediate states; `attack` not gated on `check`; L2b allows mixed call sites | confirmed (`main.rs:204-241` continues past static errors; S3 parsed-ignored equations) | §9: S2 includes assumption printing, `--strict`, reversible deduction and programming; S3 **rejects `equation` at parse** (never parsed-and-ignored) and implements the full symbolic-only mode; every stage gate requires `attack` to refuse verdicts when `check` failed and out-of-fragment constructs to be `UNKNOWN`; §7.4 L2 is an **error at any call site**, closing the benign-call bypass. |
| **B9** implementation-vs-model divergence undetected | confirmed (no length/collision check; `assert true` vector passes) | §3.3: concrete checks at every call — exact `output_bytes`, observed-collision table for `collision_resistant`/`random_oracle` (error), deterministic by purity; **non-vacuous vectors** required (constant side, no fn call, fn called on the tested side, at least one); `output_bits` static bounds on both `collision_resistant` and `random_oracle`. Residual risk stated in §7.5. |

**Advisories** (all accepted): corrected `runtime.rs` line references in §0
(`389`/`400`); `frame` redefined as a new explicit encoding distinct from
`hash_values`' prefix/counter/tag-length encoding, and variadic `hash` no longer
described as desugared through `frame` (§2.1, §6); `LocalStmt` reuse claim removed —
interpreted bodies get their own `FnBody`/`Stmt` AST (§2.1); the claim that attack
already tracks truncation `UNKNOWN` removed — this baseline has no such mechanism,
so S2/S4 must add the budget-to-`UNKNOWN` plumbing from scratch (§9 gates);
type-checking-before-analysis and dropping unused parameters removed (§1); expansion
budget checked incrementally (§1); sublanguage completed for Keccak (integer `/`,
`%`, `|`, comparisons, `if`, array repeat literals, `len -> u64`, `set_byte`,
`repeat`, usize/u64 indexing) and helper fns formalised as a separate interpreted
form with by-value arrays (§2.1, §8.1); `model` closed set cleaned up (`inverting`
and `prf` removed; `output_bytes` added and mandatory; `random_oracle` defined;
`HashScalar` declares `random_oracle`; `String` spelling), `try_reduce` bias/lint
wording fixed, `frame` unwrapped for nonce blinders (§3, §4, §5.3, §6); `Opt::Identity`
empty-`Bytes` aborts only the role via `Ev::Stuck` (§5.4(e)); no loop-fixpoint
claim for interpreted bodies (they are unlabelled); `Know` mutability and
arity-cap-as-declaration-error now moot/already covered; "evaluated twice"
determinism check removed (purity); `use` is S6 only (§9).

**Round-3 deferred items** folded in: synthesis budget counts match attempts
(`MAX_SYNTH_MATCHES`) not added terms (§5.4(c)); co-argument protection by secrecy
position (§7.3); §8.1 comment corrected (136-byte pad starts block 2); `len` no
longer exists in role expressions and `output_bytes` closes the native/primitive
length avenue (§2, §3).

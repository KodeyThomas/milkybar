# Phase 3 — User-defined primitives, and an implementation language to define them in

Status: DRAFT, for adjudication. No implementation code is proposed here.
Baseline read for this document: `main` at `4fb5065` — `runtime.rs`, `attack.rs`,
`analyzer.rs`, `parser.rs`, `ast.rs`, `lexer.rs`, `token.rs`.

## 0. The problem, stated against the current code

Every builtin is hard-coded in three unrelated places, so there is nowhere to put
a fifth one:

| builtin | concrete | symbolic | static flow |
|---|---|---|---|
| `random` | `runtime.rs:388` | `attack.rs:213` → `fresh_scalar` | `analyzer.rs:908` |
| `inv` | `runtime.rs:399` | `attack.rs:226` → `intern` | `analyzer.rs:1416` |
| `hash`, `hash_scalar` | `runtime.rs:427` `hash_values` | `attack.rs:237` → `intern` | `analyzer.rs:1479`, `:2358` |
| the dispatch table | `other =>` arms | `other =>` arms | `RESERVED_NAMES`, `analyzer.rs:27` |

`ast::ExprKind::Call { callee, args }` is already open: any identifier parses as a
call today. The front end is not the blocker; the blocker is that each consumer
has its own private notion of what a primitive is.

**The idea**: a primitive is a named spec — (a) a typed signature, (b) optionally
a concrete implementation, (c) a symbolic model — declared once, read by all three
consumers through one adapter each. No engine's semantics change; a primitive is a
new row in a table each engine already consults.

| tier | concrete impl | symbolic model | `run` | `check` | `attack` |
|---|---|---|---|---|---|
| `fn` (bare) | Milkybar expression | none — expanded away | yes | yes (expanded) | yes (expanded) |
| `fn` + `model` | Milkybar statements (§2) | declared (§3) | yes | yes | impl for values, model for symbols |
| `primitive` | none | equations + properties (§5) | **refuses** | yes | yes (deps + equations) |
| `native` | Rust | Rust | yes | yes | yes |

Users get `fn` and `primitive`; the maintainers ship `hash`, `hash_scalar` and
`inv` as `native` (§6); the Keccak-256 library is a `fn` + `model` (§2, §8).

---

## 1. Tier A: `fn` — a macro over expressions

```
fn tag_mac(key: Bytes, msg: Bytes) -> Bytes { hash("tagmac/v1", key, msg) }
```

New top-level item, accepted inside `protocol { … }` and at file top level in a
library file: `fn IDENT "(" IDENT ":" ty, … ")" "->" ty ("model" clause)? body`.

**Semantics: hygienic substitution on the AST before any analysis.** The three
consumers never see a bare `fn`; they see the expansion. Why not a call node:

- The analyzer gets it for free *and* correctly. A nonce passed as an argument
  stays the same `Ident`, hence the same binding, hence the same `NonceId`, affine
  coefficient, `residue_nonce_deps` and state machine. There is no new node for a
  nonce or secret to hide in, so there is no new way to launder one.
- `runtime` and `attack` get it for free for the same reason, and the "bare
  `random` only as the direct RHS of a binding" rule keeps working unchanged:
  `secret x = blind()` with `blind = random(Scalar)` expands to exactly
  `secret x = random(Scalar)`.

Restrictions:

1. **Loop-free.** Bare bodies are expressions; statements and loops belong to the
   model tier (§2) and are not expandable.
2. **No recursion**, direct or mutual: the call graph over bare `fn`s must be a
   DAG, checked at definition, error naming the cycle.
3. **No capture.** A body may reference only its parameters, in-scope generator
   idents, other `fn`s/`primitive`s and builtins. Any other free identifier is an
   error at the definition, not the call. This is what makes `fn` a macro rather
   than a closure, and it is what later makes "the implementation reads nothing
   ambient" (§3.4) true by construction.
4. **Monomorphic, fully annotated.** No overloading or type variables; arity and
   argument types checked per call site against the existing `Ty` lattice.
5. **Expansion budget.** `MAX_EXPAND_NODES = 8192`, `MAX_EXPAND_DEPTH = 32`; over
   either is an error printing the size, never a hang.
6. Parameters may not shadow reserved names, roles, steps or generators; `fn`
   names join `RESERVED_NAMES` dynamically.

Lint: a `hash` tag literal inside a bare `fn` not namespaced by the fn name is
warned — two schemes reusing `"mac"` silently share a domain.

Cost: ~300 lines — parser/`ast`/`lexer` plus a new `expand.rs`. The differential
test that pins it: `analyze(expand(AST))` must equal `analyze(parse(hand-expanded
source))` diagnostics, byte for byte, and likewise for `run` and `attack`.

---

## 2. Tier A′: bits and bytes — the sublanguage Keccak needs

The motivating case is **Keccak-256 written in Milkybar**, then used as the hash in
a Fiat-Shamir protocol. Milkybar has no fixed-width words, no xor, no arrays, no
loops. Additions below are justified one-for-one by Keccak-f[1600]:

| Keccak step | needs |
|---|---|
| θ (column parity) | `xor` of five `u64`, `rotl(x, 1)` |
| ρ, π (lane/bit permutation) | `u64` array, constant indices, `rotl(x, k)` |
| χ | `xor`, `and`, `not` |
| ι | 64-bit hex constants |
| sponge absorb/squeeze | `u64` ↔ 8 LE bytes, `len`, byte indexing, `concat` |
| pad10\*1 (`0x01` … `0x80`) | byte write into a lane, masking |
| round counter | `for r in 0..24` |

### 2.1 The sublanguage

```
ty       := "u8" | "u32" | "u64" | ty "[" INT "]"            // fixed-size array
literal  := ("0x" HEX+ | DIGIT+) ("u8"|"u32"|"u64")?          // optional suffix
fn_block := "{" local* expr "}"                              // only with `model`
local    := "let" "mut"? IDENT ":" ty "=" expr ";" | lvalue "=" expr ";"
          | "for" IDENT "in" expr ".." expr block          // bounds Public (§2.2)
arith    := expr "^" expr | expr "&" expr | "~" expr
builtin  := rotl|rotr|shl|shr (u64,u32)->u64 | len(Bytes)->Scalar
          | byte_at(Bytes,Scalar)->u8 | slice(Bytes,u64,u64)->Bytes
          | concat | repeat(Bytes,Scalar)->Bytes | from_hex(String)->Bytes
          | bytes(String)->Bytes | to_u64_le | from_u64_le
          | frame(tag: String, args...)->Bytes
```

Decisions:

- **`^ & ~` are operators; rotate and shift are builtins.** `^`/`&` bind looser
  than `+`/`-` and tighter than `==`; `~` is prefix like `-`. Rotate amounts must
  be bounded (0 < k < 64), and a builtin checks that with a good span.
- **All arithmetic is mod 2^n and defined** (`wrapping_add`), never UB and never a
  panic. No implicit widening; `u8 as u64` widens, `trunc8(u64)->u8` narrows.
- **Arrays by value, fixed length, `Scalar` index.** A constant index is folded; an
  out-of-range constant index is a compile error.
- **`for i in 0..N`, where `N` is a literal or an expression whose flow base is
  `Public`.** A *secret* bound is impossible (§2.2), so the iteration count is
  public by construction and no search is needed to bound it. The body is
  interpreted at runtime as a counted loop (Keccak's block count is
  `(len(msg) + 1 + 135) / 136`, which is exactly this case); no `while`, `break`,
  `continue` or early return. Static analysis treats the loop by label fixpoint
  rather than by unrolling, so the iteration count does not affect analysis cost.
- **Mutation only inside `fn` bodies.** Roles and steps keep the declarative
  `let`-once grammar.
- **`frame(tag, args...)`** is the framing `runtime::hash_values` already does
  (`runtime.rs:427`: tag, then per-argument type tag, length, bytes). Exporting it
  removes the real hazard in hand-rolled transcripts — `concat(R,s)` and
  `concat(Rs,"")` are the same bytes.

Grammar fit: statements enter in exactly one production, the `model`-bearing `fn`
body. Roles and steps are untouched; the parser's item loop gains one arm, `let`
reuses `LocalStmt`, and only assignment and `for` are new. AST gains `Ty::U8/U32/
U64/Array`, `ExprKind::{BitXor, BitAnd, BitNot, Index}` and `Stmt::{Let, Assign,
For}` under `FnBody`.

### 2.2 Static analysis of the new types

- **Labels flow transparently through every bit operation**: `join_base` over all
  operands, union of `residue_nonce_deps`, `has_secret_term` if any. A `secret`
  cannot be declassified by `& 0xFF`, `~`, a rotate or a xor. The only
  declassification points remain a modelled one-way symbol and `reveal`.
- **No secret may determine a shape.** A secret is forbidden as a loop bound, an
  array subscript, a shift amount, and — same rule, written once — as any argument
  that determines a result's **length or index**: `repeat`'s count, `slice`'s
  bounds, `byte_at`'s index. Each is an implicit declassification, and worse, it
  defeats the rule that makes length public: `len(repeat(bytes("a"), s))` would be
  `Public` and equal to the secret `s`. Error, with the fix named. The resulting
  labels: `repeat(b, n)` has base `join(base(b), base(n))` with `n` required
  `Public`; `slice(b, i, j)` has base `base(b)` with public bounds; `len(x)` is
  `Public` **because** everything that could make a length secret is rejected. This
  is also what makes a runtime-evaluated loop bound sound: `nblocks =
  (len(msg)+136)/136` is `Public`, so the iteration count cannot become a covert
  channel.
- **A nonce read inside a loop body is a nonce used more than once** ⇒ error, by
  the existing rule replayed per iteration. Loops are otherwise analysed by
  iterate-to-fixpoint over the body (finite lattice, monotone joins, reached in
  ≤ #bindings × 2 passes and computed, not assumed).
- **Lengths are public.** `len(b)` is always `Public`; padding leaks plaintext
  length. Real and unavoidable for any padded scheme, documented, not modelled.
- **Determinism.** A `model`-bearing body may not call `random`, directly or
  through a bare `fn`: its `val` must be a function of its arguments.

---

## 3. Implementation and model are separate declarations

```
fn keccak256(msg: Bytes) -> Bytes
    model random_oracle(output_bits = 256), collision_resistant
{
    let mut st: u64[25] = zeros();
    absorb(st, pad01(msg));
    for r in 0..24 { st = round(st, r); }
    squeeze(st)
}
```

`model` takes a **closed set**: `random_oracle`, `one_way`,
`collision_resistant(output_bits = n)`, `prf(key = i)`, `inverting`.

### 3.1 Why the body is never unfolded symbolically

Two reasons, the second decisive:

1. **Cost.** 24 rounds × 25 lanes × ~6 word-ops ≈ 3–4 × 10³ operations per call,
   per concrete evaluation, and the engine evaluates concretely once per
   configuration (`AttackOptions.budget = 20000`, `attack.rs:977`).
2. **The symbolic domain cannot represent it.** `Sym` is `Scalar(Poly) |
   Point(Poly) | Bytes(usize) | Bool | Str` (`attack.rs:87`) with `Poly` a
   polynomial over the scalar field. No bitvectors, no 64-bit words, no `and`. A
   symbolic Keccak execution is not slow, it is inexpressible.

So: **the implementation is only ever executed concretely; the symbolic meaning of
a modelled fn is exactly its declared model.** This is not an optimisation and it
is printed on every report (§7.2).

### 3.2 The adapter is the one `hash` already uses

```
let val = interpret(body, args)                 // new interpreter, §9 S2
let sym = intern(model.dedup_key, arg_syms)     // attack.rs:196, unchanged
```

`intern` already returns the same atom for the same `(tag, argument symbols)` —
precisely "a deterministic function of its arguments", which is both what
`random_oracle` claims and what the attacker model needs. A `Scalar`-valued model
becomes `Sym::Scalar(Poly::atom(id))` exactly as `hash_scalar` does at
`attack.rs:253`. The whole symbolic change for this tier is: dispatch on the spec
instead of the name.

One consequence must be scheduled, and the naive version of it is wrong: it is not
enough to program calls whose own model is `random_oracle` with a `Scalar` output.
A challenge is usually *composed* — `try_reduce(keccak256(frame(...)))` is a
`Bytes`-valued oracle followed by a conversion — and the current
`program_oracle` (`attack.rs:248`) keys on `name == "hash_scalar"`, which no
composition satisfies. The rewind would then produce the same challenge twice,
`s₁ - s₂ = (c₁ - c₂)·x = 0`, and `soundness` would report a false ATTACK.

So the predicate must be defined on **challenge terms**, not on calls: a term is a
programmable challenge iff its outermost atom is `Scalar`-valued and the chain
beneath it is a random-oracle result followed by zero or more
uniformity-preserving conversions (§4: only `try_reduce` and `encode` qualify, and
`try_reduce` of a ≥ 256-bit oracle output is a random oracle up to a 2^-124 bias).
`program_oracle` then applies to that outermost atom, which subsumes today's
`hash_scalar` case exactly.

### 3.3 Checked vs not

| claim | check | on failure |
|---|---|---|
| the impl computes the stated function | **test vectors, mandatory** (§7.4) | error at `check` |
| the impl is deterministic | evaluated twice per run, compared | error |
| the impl reads only its parameters | lexical, plus "parameter never used" lint | error / warning |
| `collision_resistant` with `output_bits < 128` | static | error |
| output is fresh per distinct input | `intern` canonicality, structural | — |
| "24 rounds is enough"; "the sponge is collision-resistant"; "one-way because the capacity is secret" | **not checkable** | printed as an assumption |

That last row is the honest boundary. A model is a claim about an adversary's
runtime. The design does not check it; it makes it impossible to forget: the
declaration has a span, it is printed on every verdict that used it, and
`--strict` refuses to conclude anything on top of a user-declared model (§7.2).

---

## 4. Moving between `Bytes`, `Scalar` and `Point`

| conversion | encoding | symbolic model |
|---|---|---|
| `from_hex`, `bytes(String)` | literal | constant atom, no deps (public) |
| `encode(s: Scalar) -> Bytes` | 32 bytes LE | atom `E(s)`, deps `{s}`, not one-way |
| `compress(p: Point) -> Bytes` | 32 bytes compressed Ristretto | atom `C(p)`, deps `{p}`, not one-way |
| `try_reduce(b: Bytes) -> Scalar` | LE integer mod ℓ (`from_bytes_mod_order_wide` for 64 bytes, exactly `hash_values`' tail) | atom `R(b)`, deps `{b}`, not one-way |
| `frame(tag, args...)` | `hash_values`' framing, no hashing | structural: argument symbols become the payload |
| `to_u64_le` / `from_u64_le` | 8 bytes LE | atom with deps |

Three limits, because this is where naive conversions go wrong:

- `try_reduce` is uniform over `Scalar` only to within 2^-124 for ≥ 256-bit input.
  Require ≥ 32 bytes (error below), warn below 48, and lint that the argument is
  rooted in `frame(...)` whose leading component is a one-way symbol. Uniformity
  is also what licenses §3.2: `try_reduce` of a ≥ 256-bit random-oracle output
  **is** a random oracle into `Scalar`, so the composition is programmable; applied
  to anything else it is only a representation change and is not programmable.
- **No `Scalar -> Point`, no `decompress`.** Both need a coin toss or a failure
  branch the language cannot express, and a silently-failing `try` is a runtime
  soundness hole.
- `compress` is **not** one-way: Ristretto compression is injective on points, so
  it is a representation change. It keeps `deps(p)` and `base(p)`. Only a modelled
  hash makes a point representation opaque.

---

## 5. Tier B: `primitive` — symbols with equations and declared properties

For schemes whose algebra Milkybar lacks: a new MAC, VRF, AEAD, accumulator, a
pairing-flavoured scheme, a toy primitive for a paper.

```
primitive Aead {
    symbol seal(key: Bytes, nonce: Bytes, msg: Bytes) -> Bytes;
    symbol open(key: Bytes, nonce: Bytes, ct: Bytes) -> Bytes;

    equation open(k, n, seal(k, n, m)) = m;

    property one_way(seal);
    property unforgeable(seal, key = 1);
    property keyed_prf(seal, key = 1);
}
```

```
primitive_item := "symbol" IDENT "(" IDENT ":" ty, … ")" "->" ty ";"
                | "equation" expr "=" expr ";"
                | "property" name "(" IDENT ("," role "=" INT)* ")" ";"
```

A `primitive` has no body and no `model`: symbol + equation + property is its
entire symbolic meaning, and it has no implementation at all (§5.6). Property
names are a **closed set**; an unknown name lists the set and errors. Deliberate:
an uninterpreted property would be silently ignored or approximated, and a user
would believe a claim was enforced.

### 5.1 Equations

Oriented rewrite rules, left to right, consumed only by the attack engine (§5.4).
Declaration checks, all errors:

1. `vars(rhs) ⊆ vars(lhs)`, and `lhs` is not a single variable.
2. `lhs` is not a proper subterm of `rhs` (self-embedding).
3. A decreasing measure: `(symbol nodes, term size)` strictly decreases. Cheap and
   conservative — it is *not* general termination, and the doc says so.
4. All symbols in an equation belong to the same primitive.
5. A left-hand-side head arity of at most `MAX_SYNTH_ARITY = 4` (§5.4), so the
   destructor closure can always apply every declared rule.
6. **Confluence**: compute critical pairs up to `MAX_CRITICAL_PAIR_SIZE = 64` and
   require a common reduct. Hitting the bound *rejects* ("could not establish
   confluence within 64 nodes"); it never accepts silently. The engine likewise
   refuses to normalise a term above `MAX_NORMALISE_NODES = 256` and reports
   `UNKNOWN` for the affected goal — the disclosure discipline `attack.rs` already
   uses for budgets.

Orientation is what makes rules sound for a deterministic primitive: `l → r` is
applied only to a term the attacker already holds, and it states that two
syntactic forms denote the same value. It never lets the attacker *produce* `l`
from `r`.

### 5.2 Properties → rules, and which consumer reads them

Consumers: (A) the analyzer's flow rule, (D) the attack engine's deduction, (L)
the linter. **Default with no property is the fully transparent symbol** — nothing
hidden, everything derivable from arguments, every argument carried to the output.
Hiding is opt-in and auditable.

| property | (A) analyzer flow | (D) attacker deduction | (L) lint |
|---|---|---|---|
| *(none)* | transparent: base = join of args, nonce deps carried, `has_unblinded_secret_hash` set | recomputable iff all args derivable (existing `deps` rule) | `undeclared-symbol` warning |
| `one_way(f)` | hidden: base `Public`, legal mask, unblinded flag cleared | **no new rule** — `intern` already keeps it opaque | — |
| `collision_resistant(f, n)` | as `one_way` | none; records that `intern`'s injectivity on argument tuples is an assumed axiom | `n < 128` error; `n < 256` warning |
| `keyed_prf(f, key = i)` | as `one_way`; arg `i` must be high-entropy | none beyond the deps rule, which explicitly includes `i` | key arg `Public`/literal at **all** call sites ⇒ error; at some ⇒ warning |
| `unforgeable(f, key = i)` | as `one_way` | none | same key lint; `Bool` output ⇒ error |
| `invertible_with(f, arg = i)` | **output leaks arg `i`**: base = join(base(arg i)), `i`'s nonce deps carried | **new rule**: when an `f`-atom is known, arg `i`'s term becomes known | with `one_way`/`collision_resistant` ⇒ error (contradiction); on a `Bytes` arg ⇒ warning |
| `homomorphic(f, op)` | transparent, plus a warning when two outputs of the same symbol are both sent | **not implemented this phase** (§5.5) | error naming the `*G` workaround |

Two rows need defending, because a skeptic will notice them.

**`one_way` and `unforgeable` add no deduction rule, and cannot.** The relation is
"compute what you can from what you have"; an opaque atom with declared
dependencies already over-approximates it, and `one_way` only *removes* a power
(inversion) that the model never granted. So these properties are load-bearing
for `check` and for the report, not for the search. `one_way` changes what
`check` accepts and what the verdict admits; it changes nothing about which
attacks `attack` finds. `invertible_with` is the only property that changes the
search, which is exactly why it is the one with a contradiction error attached.

**`keyed_prf(key = i)` is not redundant**: it names the argument whose secrecy is
the entire assumption, which is what the linter needs to reject `mac(k, m)` with a
public `k` (§7.3 L2) and what the report prints. At the deduction level it equals
`one_way`; the difference is which claim is being made and checked.

### 5.3 The analyzer: `flow_apply`

`flow_hash` already encodes mask semantics for `hash`; a primitive generalises it
via a per-symbol **visibility vector** `vis : arg → Hides | Reveals`, default
`Reveals`; `one_way`/`keyed_prf`/`unforgeable` set `Hides` on every argument;
`invertible_with(i)` forces `Reveals` on `i` (and is an error combined with the
others). `flow_apply(sig, args)` mirrors `flow_hash` with two generalisations the
current code lacks:

- **The blinder need not be a nonce.** Today masking requires a *direct nonce
  binding* (`analyzer.rs:1543-1563`); for `mac(k, m)` the blinder is the secret key
  `k`. So a direct binding whose flow base is `Nonce` **or** `Secret`, in a `Hides`
  position, acts as the blinder. A `Nonce` blinder keeps the existing state machine
  (consumed, `HashBlinded`, no reuse — nonce reuse through a primitive is the same
  bug as through `hash`). A `Secret` blinder gets only
  `hash_committed_secrets` bookkeeping, so `reveal`ing the key is not mistaken for
  declassifying the MAC.
- The output type is the symbol's declared return type; a `Bool` return (`verify`)
  is labelled by `join_base` like any `Bool` (B-8), so sending a verifier's answer
  leaks a bit and is rejected by the existing rule.

With no blinder in a `Hides` position the flow falls to the "unblinded" branch
exactly as `hash` does: base `Secret`, `has_unblinded_secret_hash = true`, which
the send rule already turns into an error. That is the SAFE default: a symbol
nobody declared one-way is a channel.

### 5.4 The attack engine

`val` is unavailable, so the symbolic side is the whole story. Four rules — three
extend existing code, one is new:

1. **Dependencies.** `Ctx::call` interns an atom whose `deps` are the argument
   symbols (`attack.rs:196`); `close_until` marks it known once every dep is
   derivable (`attack.rs:533-543`). Unchanged.
2. **Normalisation.** Before interning, argument symbols and the resulting atom are
   normalised by the primitive's oriented rules, so `open(k,n,seal(k,n,m))`
   normalises to `m` when the protocol itself *calls* `open`.
3. **Constructive destructor closure (new, and the point of the tier).**
   Normalisation alone is not enough, because the attacker may have to call a
   destructor the protocol never calls: with `seal(k,n,m)`, `k` and `n` on the
   wire and no `open` anywhere in the protocol, `close_until` only visits atoms
   that were interned during simulation (`attack.rs:533` iterates `self.atoms`),
   so nothing ever *constructs* `open(k,n,seal(k,n,m))` and `secrecy m` reports a
   false HOLDS. The closure therefore gains a synthesis step: for each equation
   whose left-hand side is `f`-headed (only those can be destructors — a symbol
   with no equation adds nothing the deps rule does not already give), and each
   argument tuple drawn from the current knowledge (arguments restricted to
   derivable singles — no products, no two-sided search), compute the normal form
   and add it to the knowledge, repeating to fixpoint: the deps rule, made total
   over destructors. Its cost is `rules × |knowledge|^arity`, which is why it is
   budgeted at `MAX_SYNTH_ARITY = 4` and `MAX_SYNTH_TERMS = 20_000`. An equation
   whose left-hand side exceeds `MAX_SYNTH_ARITY` is **rejected at declaration**
   (§5.1), never skipped, and the arity cap is *also* on the `UNKNOWN` list in case
   a future import widens it. A cut closure is `UNKNOWN` naming the budget — never
   `HOLDS`. The arity cap is the highest-risk budget in this design, because a
   silently skipped destructor is exactly the false-HOLDS bug class the tier exists
   to avoid.
4. **`invertible_with`.** When an atom of a symbol declaring it becomes known, arg
   `i`'s term is added to the knowledge (`Know::add`, `attack.rs:397`) and the
   closure reruns. The only rule that reveals an input the attacker did not already
   have. In practice it is subsumed by rule 3 for symbols that also have an
   inverse equation, and is the honest way to declare an inverse that has none
   (e.g. `inv`).

Budgets: `MAX_NORMALISE_NODES`, `MAX_SYNTH_TERMS` and the per-round atom cap; any
of them biting yields `UNKNOWN` for the affected goal, never `HOLDS` — the rule
MILK-2 established for the product closure, applied here too.

### 5.5 Not expressible (rejected with that message)

- **Commutativity / associativity.** `h(a,b) = h(b,a)` does not terminate as an
  oriented rule and is canonicalisation, not rewriting. Rejected: fix the argument
  order in `frame(...)`.
- **Bilinear/pairing relations**, multi-group or multi-prime-order models. The
  engine is one group with one order.
- **Side conditions**, non-syntactic matching, and any rule the attacker must
  *solve*; only `invertible_with` reveals an argument, and only wholesale.
- **`homomorphic`** for user primitives: it needs a second formal level (`Poly`
  coefficients over a formal symbol instead of over the field) so `f(a+b)` and
  `f(a)+f(b)` unify. The engine has exactly one such level — the point machinery
  (`Poly * G`, `attack.rs:471-490`), which is why Diffie-Hellman malleability *is*
  found. The workaround is writing the scheme over `*G` as a `fn`.
- **Inequalities, distinctness hypotheses, negative properties.**

### 5.6 Runtime: an abstract primitive refuses to run

```
error: `seal` is a primitive with no concrete implementation (Milkybar can reason about it
       but not execute it): `milkybar check` and `milkybar attack` still work; to execute,
       define it as `fn` or use a `native` implementation
```

Rejected alternative: a synthesised reference model (random bytes, identity). It
would print authoritative-looking wire values for a function nobody implemented,
and `run` is the one command whose output looks like ground truth. `check` and
`attack` both work on abstract primitives, which is the actual use case.

---

## 6. Tier C: `native`, and re-expressing `hash`, `hash_scalar`, `inv`

One entry per primitive in a new `crates/milkybar-core/src/prim.rs`:

```
struct PrimSpec { name, params: Vec<(name, Ty)>, ret: Ty,
                  impl_: Option<fn(&[Value]) -> Result<Value, EvalError>>,
                  sym:   Option<fn(&mut SymCtx, &[Sym]) -> Sym>,
                  props: Vec<Property>, equations: Vec<Rule> }
```

```
native primitive Hash {
    symbol hash(tag: Str, payload: Bytes) -> Bytes;      // variadic form desugars to frame()
    property one_way(hash);
    property collision_resistant(hash, output_bits = 256);
}
native primitive HashScalar { symbol hash_scalar(tag: Str, payload: Bytes) -> Scalar;
                              property one_way(hash_scalar); }
native primitive Inv {
    symbol inv(x: Scalar) -> Scalar;
    equation inv(inv(x)) = x;
    equation x * inv(x) = 1;
    property invertible_with(inv, arg = 1);
}
```

What the `Inv` row buys: `inv` is opaque today, so `a * inv(a) = 1` is invisible to
the engine (README limit). With a degree-decreasing rule and `invertible_with(1)`,
the engine can cancel inverses *and* recognise that seeing `inv(a)` yields `a`. A
capability change — and that is the test of whether the mechanism is real: **a
re-expression that loses or gains a finding is a design bug to be adjudicated, not
papered over.**

Gate: a differential test that the re-expressed stdlib yields identical `check`
diagnostics on every file in `examples/`, identical verdicts and summaries on every
`examples/goals/` file, and identical `run` output. Only then is the hard-coded
dispatch deleted. `hash_values` stays as the implementation of `Hash`: it is the
one thing that must not be duplicated, because `attack.rs` computes concrete values
through it and the two must agree.

---

## 7. Soundness: a user declaration can be wrong, and that must never be silent

The failure mode: `property one_way(mac)` is a claim the tool cannot disprove. If
it is false, `check` accepts a leak and `attack` reports HOLDS for a broken
protocol, with no trace of why. This is the soundness-direction analogue of the
budget bugs the analyzer gate has already rejected twice.

### 7.1 Conservative defaults

Undeclared symbol ⇒ fully transparent. No implementation ⇒ `run` refuses. A
modelled `fn` with no test vectors ⇒ rejected at `check`. A `model` on a
non-deterministic body ⇒ rejected. Equations ⇒ rejected unless they pass §5.1;
nothing is "assumed confluent".

### 7.2 The assumption is printed on every verdict it touched

`AttackReport` (`attack.rs:958`) gains `assumptions: Vec<Assumption { what, site:
Span, kind: Declared|Builtin }>`; `GoalResult` gains `assumes: Vec<usize>`.

```
protocol FsSchnorr
  assumes keccak256: random_oracle(output_bits = 256), collision_resistant  (lib/keccak.mb:41)
  assumes Mac.mac: unforgeable(key = 1)                                    (lib/mac.mb:12)
  line 24: secrecy Prover.x  HOLDS (assuming keccak256, Mac.mac)
      no attack found within bounds: ...
```

`check` prints the equivalent: `ok: passes static analysis (assuming Mac.mac is
one_way with a hidden key)`. Rules: a verdict that used a user property and omits
it is a **bug**, and there is a test for exactly that (§9); `--strict` downgrades
any verdict resting on a `Declared` assumption to `UNKNOWN` with the list;
`Builtin` assumptions (`hash` is a random oracle) are always printed and cannot be
suppressed.

### 7.3 Equation ↔ visibility cross-check (the one strong static check)

An equation and a property describe the same symbol from two sides, so they can be
checked against each other. The check must be on **unconditional** exposure, or it
rejects the very example it is meant to protect: in
`open(k,n,seal(k,n,m)) = m` the message *is* recoverable, but only with the key and
nonce in hand, which is exactly what a cipher should do. So exposure is defined
relative to the other arguments of the rule's left-hand side:

- If a variable `v` occurs in `r` and appears as the **whole** of some argument
  `tⱼ` of the left-hand side's head `g`, the equation says `g`'s output determines
  that argument, so `g` cannot be `one_way` in position `j`. This is the
  `tag(k, m) = m` case and it is an error.
- If `v` occurs only *inside* `tⱼ`, recovery needs the other arguments of `g` as
  well — but only if `g` *has* others. A **single-argument** destructor therefore
  exposes whatever it wraps, unconditionally: `unseal(seal(m)) = m` with
  `one_way(seal)` is an error, because it hands out a keyless inverse of `seal`.
  The check must look through the inner symbol's position, not just the outer head.
  A destructor with two or more arguments is conditional recovery:
  `open(k,n,seal(k,n,m)) = m` is allowed, and the auxiliary inputs it depends on
  are recorded on the assumption line.
- `invertible_with(i)` with no `f`-headed left-hand side anywhere is *unjustified*:
  warn and record it as an unchecked assumption (still allowed — some inverses are
  assumptions, e.g. `inv`).
- Every symbol in an equation must be declared in the same primitive.

This catches the canonical mistake (§8.3) with no search. Lints:

| id | condition | severity |
|---|---|---|
| L1 | `invertible_with(i)` with `one_way`/`collision_resistant`/`keyed_prf` on one symbol | error |
| L2 | a `keyed_prf`/`unforgeable` key arg is `Public` or a literal at **every** call site | error ("anyone can compute this value") |
| L2b | …at *some* call site | warning with the site |
| L3 | `collision_resistant` with `output_bits < 128` | error |
| L4 | `unforgeable` on a `Bool`-valued symbol | error |
| L5 | a symbol with no properties | warning |
| L6 | a `one_way` `Bool`/`Point` result used directly as a peer-role assert operand | warning (1-bit channel) |
| L7 | a tag literal not namespaced by its fn name; a `try_reduce` not rooted in `frame(...)` | warning |
| L8 | an equation set needing > 8 critical pairs | warning |
| L9 | a `fn` expanding past 50% of the node budget at some call site | warning |

L2 is the lint the brief names ("an unforgeable primitive with a publicly
derivable key") and it is an **error**: the claim and the code contradict each
other outright.

### 7.4 Shipping a primitive with its own checks

- `fn … model … { test { assert keccak256(bytes("")) == from_hex("c5d2…"); } }` —
  **at least one vector mandatory** for a modelled `fn`, run by `check` (bodies are
  pure, so no threat model is needed). A model with no vectors is an unfalsifiable
  claim and is rejected.
- For a `native` primitive with both impl and equations, `check` samples 100 random
  argument tuples per equation and asserts both sides agree concretely. Abstract
  primitives cannot be checked this way — stated, not glossed.
- `milkybar verify-primitives <file.mb>` runs only these checks (vectors,
  determinism, equations, lints) so a library can be validated in CI.
- Normaliser self-consistency: both sides of every equation must normalise
  identically, and normalisation must be idempotent. Free, in `check`.

### 7.5 Residual risk, admitted

An equation or property can still be semantically wrong while passing every check —
`verify(sk*G, m, sign(sk,m)) = true` is consistent with a `sign` that leaks `sk`.
Nothing here detects that. The mitigation is not technical: printed assumptions,
`--strict`, and an adversarial gate on the primitive library itself, which is why
primitive files get the same adjudication as the analyzer.

---

## 8. Worked example, end to end

### 8.1 `examples/lib/keccak.mb` (abridged; the real file is ~110 lines)

```
fn keccak256(msg: Bytes) -> Bytes
    model random_oracle(output_bits = 256), collision_resistant
{
    test { assert keccak256(bytes(""))
             == from_hex("c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"); }
    test { assert keccak256(bytes("abc"))
             == from_hex("4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"); }
    // rate = 136. length 135 pads inside one block (0x81 at byte 135); length 136
    // pads into a second block (0x01 at the end of block 1, 0x80 in block 2), so
    // these two are the pad edges and the second is the only one that exercises
    // the loop bound at all. Digests from an independent implementation.
    test { assert keccak256(repeat(bytes("a"), 135))
             == from_hex("34367dc248bbd832f4e3e69dfaac2f92638bd0bbd18f2912ba4ef454919cf446"); }
    test { assert keccak256(repeat(bytes("a"), 136))
             == from_hex("a6c4d403279fe3e0af03729caada8374b5ca54d8065329a3ebcaeb4b60aa386e"); }

    let mut st: u64[25] = zeros();
    absorb(st, pad01(msg));                 // rate 136, pad10*1 with 0x01
    for r in 0..24 { st = round(st, r); }
    squeeze(st)                             // first 32 bytes of the state
}

// θ: five column parities c0..c4, then d0..d4, each a xor of two rotates.
// ρ, π: a[25] permuted with a per-lane rotate constant (a table, written out).
// χ: per row, b ^ (~c & d).  ι: lane 0 xored with round_constant(r).
fn round(a: u64[25], r: Scalar) -> u64[25] { … }
```

Its suite: the two vectors, determinism (two evaluations agree), and `output_bits =
256 ≥ 128`. Everything else about Keccak — that 24 rounds defeats a distinguisher,
that the sponge is collision-resistant at 256 bits — is a printed assumption, not a
verified claim.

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
            let c = try_reduce(keccak256(frame("schnorr-fs", X, R)));
            let s = k + c * x;
        }
        Prover -> Verifier: R, s;
    }

    verify Verifier {
        assert s * G == R + try_reduce(keccak256(frame("schnorr-fs", X, R))) * X;
    }

    threat { sessions Prover = 2, Verifier = 2; network active; }
    goal secrecy Prover.x;
    goal soundness Verifier accepts => knows Prover.x;
    goal agreement Verifier accepts with Prover on { X, R, s };
}
```

Expected output — today's `schnorr_fiat_shamir.mb` shape plus the assumption line
that is the whole point:

```
$ milkybar attack examples/goals/schnorr_fs_keccak.mb
protocol SchnorrFSKeccak
  assumes keccak256: random_oracle(output_bits = 256), collision_resistant   (lib/keccak.mb:1)
  line 25: secrecy Prover.x  HOLDS (assuming keccak256)
      no attack found within bounds: 2 session(s), active network, 5 input strategies/slot,
      625 configuration(s) (exhaustive)
  line 26: soundness Verifier accepts => knows Prover.x  HOLDS (assuming keccak256)
      rewinding extractor recovers Prover.x: linear combination of {s, s} (confirmed against concrete values)
  line 27: agreement Verifier accepts with Prover on { X, R, s }  HOLDS (assuming keccak256)
```

`milkybar check` on the same file: `ok: SchnorrFSKeccak passes static analysis
(assuming keccak256 is one_way)`, after running both vectors.

Two notes. The soundness verdict exists only because `program_oracle` now keys on
the **challenge term** rather than a builtin's name (§3.2): the rewind programs the
outermost `Scalar` atom, which here is `try_reduce(keccak256(frame(...)))` — not the
`Bytes`-valued `keccak256` call, and not the `try_reduce` name either — and the
extractor recovers `x` from the two transcripts, exactly as it does for
`hash_scalar` today. And if the user writes `frame("schnorr-fs", R)` (omitting `X`), the tool
still says HOLDS — weak Fiat-Shamir needs the attacker to *choose* `X`, which this
engine cannot express. That is a real limit for the README, not a bug report.

### 8.3 Broken declarations the tool must catch

```
primitive Seq {
    symbol tag(key: Bytes, msg: Bytes) -> Bytes;
    property one_way(tag);
    equation tag(k, m) = m;          // the output IS the message
}
$ milkybar check examples/bad_primitive.mb
line 4: error: equation `tag(k, m) = m` exposes `m`, but `one_way(tag)` declares that
        `tag` hides it; one of the two declarations is false
```

```
protocol BadMacChannel {                        // L2, the brief's exact case
    group G = Ristretto255;
    role Client { public key = random(Bytes); nonce n = random(Bytes); }
    role Server { knows Client.key; }
    step m { Client { let a = mac(key, n); } Client -> Server: a; }
    …
}
$ milkybar check examples/bad_mac_key.mb
line 6: error: `mac` declares `unforgeable(key = 1)` but argument 1 is `Client.key`,
        which is `public` at every call site: anyone can compute this value
```

and the case that a head-only check misses:

```
primitive Silent { symbol seal(m: Bytes) -> Bytes;  symbol unseal(c: Bytes) -> Bytes;
                   property one_way(seal);
                   equation unseal(seal(m)) = m; }
$ milkybar check examples/bad_primitive2.mb
line 3: error: `unseal` has one argument and reads inside `seal`, so `m` is recoverable
        from `seal(m)` alone; this is a keyless inverse of a symbol declared `one_way`
```

The `BadMacChannel` one is worth dwelling on: `milkybar attack` on that protocol reports HOLDS,
because an abstract primitive has no concrete semantics and the attacker cannot be
shown to compute the MAC. That gap is exactly why L2 is an **error** and why
`check` — not `attack` — is the gate for declared properties.

---

## 9. Staging

Each stage ends green and passes an independent-reviewer gate (fresh-context
adjudicator, read-only charter, verdict written to `ADJUDICATION_LOG.md`).

**S1 — `fn` macro tier.** ~400 lines, no consumer changes. Files: `token.rs`,
`ast.rs`, `lexer.rs`, `parser.rs` (+`parse_fn_decl`), new `expand.rs`, `lib.rs`
(pass order), `analyzer.rs` (dynamic `RESERVED_NAMES`). Tests: expansion equals
hand-written bodies; DAG check; hygiene; arity/type at call site; budget error;
nonce identity inside a `fn`; `random`-in-fn keeps the direct-RHS rule.

**S2 — bits and bytes, `model`, registry, conversions, FS programming.** ~1200
lines. Files: `token.rs` (types, `^ & ~`, `mut`, `for`, `test`, `model`, `use`, hex),
`ast.rs`, `parser.rs` (`fn_block`, arrays, indexing, `for`), new `interp.rs`, new
`prim.rs` (`PrimSpec`, `Model`, `Registry`), `runtime.rs` (registry dispatch,
`frame`, conversions), `attack.rs` (`Ctx::call` by spec; `program_oracle` keyed
on challenge terms per §3.2, including the composed `try_reduce ∘ oracle` chain),
`analyzer.rs` (bit-op flows, loop fixpoint, secret-as-index/bound errors, Public
bound check).
Tests: `u64` wrap vs Rust reference; rotate bounds; index bounds; a secret loop
bound is rejected and a public one is accepted; label propagation through every new
op; nonce-in-loop error; Keccak vectors through the interpreter for lengths 0, 3, 135 and
**136** (136 is the only case that needs a second block, hence the only test of the
loop bound) and the two published digests;
a `xor`-bodied bare `fn` is transparent, not one-way; the FS extractor still
recovers `x` when the challenge is `try_reduce(keccak256(...))` (this is the test
that catches the Bytes-oracle programming gap).

**S3 — `primitive` (abstract), transparent-only.** ~350 lines. Parse
`symbol`/`property` (equations stored, unused); `flow_apply`; `run` refuses;
`undeclared-symbol` warning; assumption printing and `--strict`. Gate: nothing
passing `check` sends a secret-derived value through an undeclared symbol.

**S4 — equations, normalisation, constructive destructor closure,
`invertible_with`.** ~550 lines in `attack.rs`. Gate: all existing example verdicts
unchanged, plus three protocols — (a) `unmask(mask(k,r), r)` with `r` public, where
the protocol *calls* `unmask`, flipping HOLDS to ATTACK by normalisation; (b) a
protocol that sends `seal(k,n,m)`, `k`, `n` and never calls `open`, flipping HOLDS
to ATTACK only via the synthesis step (§5.4 rule 3) — normalisation alone must fail
this test, and the failure is the reason the rule exists; (c) a cut-synthesis run
reporting `UNKNOWN`, never HOLDS.

**S5 — `native` stdlib, re-expression of `hash`/`hash_scalar`/`inv`.** ~300 lines.
The §6 differential suite is the gate; the hard-coded dispatch is deleted only
after it passes. `Inv`'s new rules change what the engine sees; every finding
change is adjudicated individually.

**S6 — library files (`use`), then `homomorphic`.** ~250 lines. Path resolution
relative to the importing file, no cycles, no remote fetch, unqualified imports
with collision errors.

### 9.1 Performance

Keccak-256 of a one-block message is ~3–4 × 10³ `u64` ops. A tree-walking
interpreter with a `HashMap` environment costs ~20–40 µs per call; with
slot-indexed frames ~3–8 µs. The attack engine evaluates concretely once per
configuration and session, so one hash per session costs ≈ 20 000 × 2 × 30 µs ≈
1.2 s worst case. Two mitigations, neither symbolic:

1. **Memoise by (fn id, argument bytes).** Determinism is enforced (§2.2), so the
   memo is sound, and the hit rate across configurations is high because most
   configurations change only network choices.
2. **A `builtin` implementation, declared, never substituted.** Substituting a
   native implementation for a Milkybar body on the strength of matching test
   vectors would be unsound, and the earlier draft of this paragraph was wrong to
   claim it could only change the wall clock: `attack.rs::simulate` evaluates the
   verifier's asserts on the **concrete** `Dual::val`, and `check_agreement`
   compares concrete values, so a different implementation can change acceptance
   and therefore findings. Vectors are a spot check, not proof. Instead a
   declaration may say that no body exists in the file:

   ```
   fn keccak256(msg: Bytes) -> Bytes builtin "keccak256@milkybar-1"
       model random_oracle(output_bits = 256), collision_resistant
   ```

   which is honest about what runs: `run` and `attack` print
   `note: keccak256 is the shipped builtin "keccak256@milkybar-1"; no Milkybar body
   was executed`, and the assumption line records it. A user who wants the speed
   and trusts the shipped implementation says so explicitly; nothing is swapped
   behind a body's back.

Disclosure: exceeding `MAX_INTERP_OPS = 50_000_000` reports the budget rather than
hanging.

---

## 10. Non-goals

- No types beyond `u8/u32/u64` and fixed arrays; no floats, `i128`, generics,
  traits or user-defined sorts.
- No dynamic control flow: no `while`, no data-dependent bounds, no recursion, no
  early return; no mutation outside `fn` bodies.
- No new curve, second group, pairings or bilinear maps.
- No user Rust at runtime: `native` is stdlib-only.
- No computational-security reasoning: no security-level estimates, no "24 rounds
  is enough", no guessing model. Every computational claim is a printed assumption.
- No unification-based equations, commutativity or side conditions (§5.5).
- No length hiding: padding leaks length, `len()` is always public.
- No attacker that can derive a term it cannot compute — that is a guessing model,
  and it is out.

---

## 11. Open questions for the owner (5, each with a recommendation)

1. **Should `one_way` be the default for a primitive symbol?** Default-transparent
   is safer (a missing declaration cannot hide a leak) but noisier. *Recommend
   keeping transparent-by-default*; ergonomics can later be bought with a
   `primitive … { default one_way; }` header, but a leaky default cannot be undone
   by a flag.

2. **Should a verdict resting on a user declaration still read `HOLDS`?** Options:
   `HOLDS (assuming keccak256)`; a distinct `HOLDS*`; or `UNKNOWN` for any
   user-written declaration. *Recommend the first plus `--strict` for the third*,
   with `--strict` in CI on the stdlib alone.

3. **Does an abstract `primitive` make `run` refuse, or should the tool synthesise
   a reference implementation?** *Recommend refusing*: synthesised output for a
   function that does not exist is worse than an error, and `run` is the one
   command whose output looks like ground truth.

4. **Is an unqualified `use "lib/keccak.mb"` acceptable, or must imports be
   pinned?** A swapped-out library keeps the same `model` line, so every report
   would look identical. *Recommend `use` plus printing the library's content hash
   (first 8 hex of SHA-256) on every `assumes` line*, so a result names the exact
   revision; full pinning is a later decision.

5. **How much of `homomorphic` do we need before the first external user?** It is
   the one property the engine cannot express. *Recommend shipping without it*,
   documenting `*G` + `fn` as the workaround, and scheduling the second formal
   level only when a real scheme demands it — the two-level `Poly` is a genuine
   change and should not ride on this phase.

---

## 12. Revision note

Round-1 review (five findings, all accepted) changed: loop bounds from literal-only
to Public-valued, because variable-length absorption cannot be a fixed unroll (§2.1;
multi-block vector added to the gate); challenge programming from "the call's model
is a Scalar oracle" to a predicate on challenge *terms*, because
`try_reduce(keccak256(...))` is a composition (§3.2, §4); the deduction rule set
from "normalisation" to "normalisation plus a bounded constructive destructor
closure", because the attacker may have to call a destructor the protocol never
calls (§5.4 rule 3); the equation/visibility cross-check to unconditional exposure
via bare-argument occurrence, which is what keeps both the `tag(k,m) = m` rejection
*and* the AEAD decryption equation (§7.3); and the native fast path from
vector-gated substitution to a declared `builtin` implementation, because
substitution *can* change findings — asserts and agreement are evaluated on concrete
values (§9.1).

Round 2 (three medium, two low, all accepted): the exposure check now treats a
single-argument destructor as unconditional, so `unseal(seal(m)) = m` is rejected
while multi-argument keyed decryption remains allowed (§7.3, §8.3); the
secret-as-shape rule covers every builtin argument that determines a length or an
index, and `repeat`/`slice` labels are stated, because `len(repeat(bytes("a"), s))`
was a public value equal to a secret (§2.2); `MAX_SYNTH_ARITY` is a declaration
error *and* a disclosed budget rather than a silent skip (§5.1, §5.4); the Keccak
gate uses lengths 135 and 136 with digests from an independent implementation,
since 200 bytes is two blocks and not a pad edge (§8.1); and §8.2 names the
`try_reduce` term as the programmed atom, matching §3.2.

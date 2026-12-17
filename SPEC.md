# Milkybar v1 Language Specification

Milkybar is a statically typed, security-explicit DSL for specifying, statically analyzing, and executing cryptographic protocols.

## Design Goals
1. **Explicit security intent in syntax:** Secrets (`secret`), single-use randomness (`nonce`), public parameters (`public`), pre-shared trust assumptions (`knows Role.Var`), and intentional openings (`reveal A -> B: ...`) are first-class syntax.
2. **Strict static typing with local inference:** Algebraic types (`Scalar`, `Point`, `Bytes`, `Bool`) and security qualifiers (`Secret`, `Nonce`, `Public`) are checked statically before execution.
3. **Executable with real cryptography:** Protocols simulate over real primitives (Ristretto255, SHA-256) with optional fault/adversary injection.

## Execution Model on `main` (v1)

This version of the language runs in native Rust. Values are `Scalar`, `Point`, `Bytes`, `Bool` and hash-tag `String`; `Scalar` and `Point` are Ristretto255 values from `curve25519-dalek`, `hash` and `hash_scalar` are fixed SHA-256 constructions over the `"milkybar-v1"` encoding, and `random` uses the operating system RNG. `Ristretto255` is the only accepted group name. The first `group` declaration binds the Ristretto255 basepoint and each further declaration binds an independent generator derived from its declaration by hash-to-group, with its discrete log unknown.

`fn` helper macros expand to the existing expression language before analysis; they add no types, loops, byte operations or primitive definitions. The v1 protocol pipeline uses none of the implementation-tier crates (`milkybar-lang`, `milkybar-vm`, `milkybar-lower`), and there is no gas accounting, user-defined primitive or model declaration in protocol checking. `HOLDS` on `main` is evidence about this fixed built-in model only. The north-star design (`design/north-star-user-defined-curves-and-slh-dsa.md`) and VM ISA specification (`design/vm-isa-spec.md`) describe future compiled and model-relative behaviour; they are not part of v1 semantics.

## Core Grammar (v1)

```ebnf
protocol      := "protocol" IDENT "{" protocol_item* "}"
protocol_item := group_decl | fn_decl | role_decl | step_decl | verify_decl
               | threat_decl | goal_decl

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

threat_decl   := "threat" "{" threat_item* "}"
threat_item   := "sessions" IDENT "=" INT ("," IDENT "=" INT)* ";"
               | "network" ("active" | "passive") ";"
               | "corrupt" IDENT ("," IDENT)* ";"
               | "leak" IDENT "." IDENT ("after" "step" IDENT)? ";"

goal_decl     := "goal" goal_body ";"
goal_body     := "secrecy" IDENT "." IDENT ("forward")?
               | "agreement" IDENT "accepts" "with" IDENT
                 "on" "{" IDENT ("," IDENT)* "}" ("non_injective")?
               | "soundness" IDENT "accepts" "=>" "knows" IDENT "." IDENT
               | "zero_knowledge" IDENT "." IDENT
               | "never" "{" expr "}"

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
  - `hash(tag: String, args: Scalar|Point|Bytes...) -> Bytes` (at least one arg)
  - `hash_scalar(tag: String, args: Scalar|Point|Bytes...) -> Scalar` (at least one arg)
  - `inv(s: Scalar) -> Scalar`

## Static Security Rules (Day 2)
1. **Role Knowledge:** Every identifier used inside a role block or single-role `verify Role` block must be owned by, pre-shared via `knows`, or received by that role in a prior step.
2. **Secret Confidentiality:** Sending a `secret`-tainted value over `A -> B: v` is a compile error unless either:
   - it is algebraically masked/hidden (e.g., `x * G`, `hash(...)`, or masked with a fresh `nonce` as in `k + c * x`), or
   - the transfer is explicitly marked `reveal A -> B: v;`.
3. **Affine Nonce Hygiene:** A `nonce` may only blind/mask at most one linear combination sent on the wire; reusing the same `nonce` across two separate outputs triggers a compile error (key-recovery vulnerability).

## Threat Model (`threat`)

A protocol may declare at most one `threat` block; a second one is a parse error.
Every setting inside it is optional and terminated by `;`. With no block (or an
empty one) the defaults are: 1 session, active network, no corrupted roles, no
leaks. `threat`, `sessions`, `network`, `corrupt`, `leak`, `after` and `step` are
contextual keywords, not reserved words.

| Setting | Meaning |
|---|---|
| `sessions R = N;` | Bound on the number of protocol sessions in the attack search. `N` must be in `1..=8`. Roles must exist. |
| `network active;` | Default. The attacker may deliver honestly, replay an earlier session's copy, substitute its own value, add `1`/`G`, or send zero/identity, on every message. On a single-generator protocol the best-effort secrecy constant-delivery pass and derivation search also run (Attack Semantics). |
| `network passive;` | Every delivery is honest; the attacker only observes the wire. `sessions` still decides how many sessions run. |
| `corrupt R, S;` | Long-term state of these roles is given to the attacker: every role-level binding and every per-session value they hold. |
| `leak R.v [after step S];` | The attacker learns `R`'s value `v` in every session, as if it had been published. |

Normative rules:

1. `sessions` sets **one global session count** — the maximum `N` over all
   entries. Entries for different roles are not independent counts; `sessions
   Prover = 2, Verifier = 2;` and `sessions Prover = 2;` describe the same run.
2. A later `network` statement overrides an earlier one; `corrupt` and `leak`
   statements accumulate across the block.
3. A role named by `sessions`, `corrupt` or `leak` that does not exist is an
   error from `milkybar attack` (exit 2).
4. `after step S` is accepted by the parser and recorded in the AST, but the
   timing is **not modelled**: a leak applies to the whole run regardless of the
   step named. See [Limits](#limits).
5. The threat model is input to `milkybar attack` only. `milkybar check` ignores
   it, and `milkybar run` executes exactly one session regardless of it.
6. `network passive` disables both best-effort attacker passes, and `corrupt` or
   `leak` excludes the derivation search; a note says why for each affected
   agreement goal.

## Goals (`goal`)

Each `goal ...;` is one property to decide, evaluated in declaration order. Goals
are adjacent to the syntax that makes them checkable: `secrecy` names a binding,
`agreement` and `soundness` name a role with a `verify` block.

```
goal secrecy Prover.x;
goal secrecy Alice.shared_a forward;
goal agreement Verifier accepts with Prover on { X, R, c, s };
goal agreement Bob accepts with Alice on { m } non_injective;
goal soundness Verifier accepts => knows Prover.x;
goal zero_knowledge Prover.x;
goal never { s == s };
```

| Goal | Holds when |
|---|---|
| `secrecy R.v` | The attacker cannot derive `R`'s value `v` — checked for the role-level binding and for the value in every session. |
| `secrecy R.v forward` | Same, but the attacker additionally starts out knowing **every role-level binding of every role** (all `secret`, `nonce`, `public` and `let` values declared directly in a `role` block). Values computed inside steps remain unknown. This asks whether the session value survives exposure of all role-scope state. |
| `agreement V accepts with P on {a, b, ...}` | Every session in which `V` accepts has a `P` session that ran with the same concrete values for all listed variables. Injective by default: distinct accepting `V` sessions must match distinct `P` sessions. `non_injective` requires only that some match exists. Decided by the strategy menu plus the best-effort derivation search; `HOLDS` means neither found a counterexample within the printed bounds. |
| `soundness V accepts => knows P.x` | A structural gate first requires `verify` to constrain the proof and any shipped Fiat-Shamir challenge to bind the commitment and, unless the verifier holds it, the statement; a weak challenge or vacuous verifier yields `ATTACK` or `UNKNOWN`, never `HOLDS`. On the gate-pass path a rewinding extractor requires both sessions to be accepted by the verifier, two different challenges and the response's nonce replayed by session 1, then recovers `P.x` confirmed against the concrete values. Any missing fact is `UNKNOWN`; the current rewind model does not accept its second session, so gate-pass soundness goals report `UNKNOWN`. |
| `zero_knowledge R.v` | Parsed; the verdict is `UNSUPPORTED`. |
| `never { expr }` | Parsed; the verdict is `UNSUPPORTED`. |

Normative rules:

1. `R.v` / `P.x` must name a value the role actually holds, otherwise `attack`
   reports `role R never holds a value named v` (exit 2).
2. `agreement` and `soundness` require a `verify V` block for the verifier:
   a role accepts only when every `assert` in its own `verify` block holds. A
   missing block is an error.
3. Every variable listed in `agreement ... on { ... }` must be held by both the
   verifier and the peer; the comparison is on concrete values.
4. `zero_knowledge` and `never` parse so that the language can grow, but they are
   reported `UNSUPPORTED` and never cause a failure exit.

## Attack Semantics

Every run is executed twice at once: **symbolically** (polynomials over fresh
atoms) and **concretely** (real Ristretto255 scalars and points). Scalars are
polynomials in the atoms; points are polynomials over the declared generator
atoms, with each `group` declaration holding its own symbolic and concrete
generator identity (the first is the Ristretto255 basepoint and further ones are
independent derived points); hashes and inverses are opaque atoms, except that a
hash becomes recomputable once all of its arguments are derivable (see
[Values and Primitives](#values-and-primitives)).

**Knowledge for secrecy.** The attacker knows:

- every message sent and every message delivered in every session (the wire is
  public);
- every `public` binding visible to its role in that session — a role-level name
  counts only while the role's final declaration of it is `public` (a later
  binding of the same name, or `knows Role.v`, removes it), and a step-level
  `public` binding counts until a later binding or an incoming delivery shadows
  the name;
- all role-level and per-session values of corrupted roles (`corrupt`);
- every leaked value (`leak`);
- with `forward`, every role-level binding of every role (all `secret`, `nonce`,
  `public` and `let` values declared directly in a `role` block).

It knows nothing else: a `secret` or `nonce` declared inside a step stays hidden
unless it is sent, leaked, or corrupted.

**Derivability.** A value is derivable when it lies in the closure of the known
values under linear combinations (addition, subtraction, scalar/point
multiplication), pairwise products of observed scalar rows, and hashing or `inv`
applied to derivable arguments. The product closure is bounded; a bound that cuts
it short makes a secrecy or soundness goal `UNKNOWN` — never `HOLDS` for secrecy,
never `ATTACK` for soundness — and is noted (see *Closure caps and the per-goal
work budget*).

A secrecy violation must survive the concrete twin: the symbolic derivation is
applied to the real values and compared with the secret, and the report says
`(confirmed against concrete values)`. If the value looked derivable but the
concrete comparison fails, or there is no derivation to confirm, the goal is
`UNKNOWN`, never `ATTACK`.

**Agreement** is decided by two searches. The **strategy menu** (below) substitutes
a menu option into every message slot, evaluates the verifier's `verify` asserts
per session, and compares the listed variables against every peer session.
Injective agreement is a bipartite-matching question (an augmenting-path check);
`non_injective` is only a non-empty match. On top of the menu, the best-effort
**derivation search** tries to solve the verifier's acceptance condition for
messages the attacker can build, and replays each candidate concretely.

**Soundness** is a structural gate followed by a single deterministic rewind, not
part of the strategy search. The gate requires the verifier's `verify` block to
constrain the proof and any shipped Fiat-Shamir `hash_scalar` challenge to bind
the commitment and, unless the verifier holds it through `knows`, the statement.
A failed gate searches for a forger: a concretely confirmed forgery is `ATTACK`,
otherwise the goal is `UNKNOWN`, never `HOLDS`. On the gate-pass path two
sessions run, the second reuses the prover's `random(...)` draws from the first
and programmes the random oracle for it, and every message delivered *to* the
prover in the second session is attacker-chosen. Before reporting `HOLDS` the
extractor requires three facts of that run: both sessions are accepted by the
verifier, the two challenges differ, and the response's nonce is the one the
second session replayed. Any missing fact is `UNKNOWN`. When the facts hold, a
witness derivable from the two transcripts and confirmed against concrete values
is `HOLDS`; a witness that is not derivable and not cut by a closure bound would
be `ATTACK`. The current rewind model does not accept its second session, so
gate-pass soundness goals report `UNKNOWN` today. Soundness always runs two
sessions: it is unaffected by `--budget` and by `sessions`, but uses its own
per-goal work slice.

**Vacuous verdicts.** A goal whose subject is compromised cannot be decided:
`secrecy R.v` when `R` is corrupted, `agreement` when either role is corrupted,
`soundness` when the verifier is corrupted — each is reported `VACUOUS` with the
reason rather than `HOLDS` or `ATTACK`.

### Search bounds

The attack search has three layers. Only the first is exhaustive when the total
configuration count fits the budget; the other two are best-effort and can only
add a confirmed `ATTACK` or a cutoff note — they never remove an `ATTACK` and
never turn `UNKNOWN` into `HOLDS`.

**1. Strategy menu.** Per message slot the menu is *honest*, *replay of each
earlier session*, *attacker-chosen value*, *honest `+1`/`+G`*, and *zero/identity*
— `4 + (sessions - 1)` strategies per slot, or exactly 1 under `network passive`.
Derived deliveries are not part of this menu; they come from layers 2 and 3. The
total configuration count is the product over all session slots.

- `--budget N` (default 20000) caps the menu configurations examined.
- If the total is within the budget the menu search is **exhaustive**, and
  absence of an attack is `HOLDS` (unless a cut below applies to the goal).
- Otherwise `N` configurations are sampled, and absence of an attack is
  `UNKNOWN` — never `HOLDS`.
- `UNSUPPORTED` (unimplemented goal) and `VACUOUS` (compromised subject) are
  reported before any search starts.

**2. Secrecy constant-delivery pass** (best-effort; active network, single
generator). Secrecy is a span question, not an acceptance condition, so it is not
solved for attacker terms. After the menu, if a secrecy goal is still unresolved,
the run is on an active network, and the protocol declares at most one `group`,
the search delivers a constant into one session slot at a time (leaving every
other slot honest) and re-checks the secrecy goals. Constants are `0..=8`, their
negatives, a fixed set of unit fractions (`±1/2, ±1/3, ±2/3, ±1/4, ±3/4, ±1/5,
±1/8`) and up to 16 integer literals appearing in the protocol (both signs),
capped at 64 distinct values. At most `min(--budget, 512)` deliveries are
attempted, and the pass stops as soon as every secrecy goal is resolved. A
confirmed leak is the secrecy `ATTACK` with `attacker delivered <var> = <expr>`
appended to the summary.

If the cap is reached while a secrecy goal is still unresolved, the goal is
`UNKNOWN` with a note saying the constant-delivery search hit its budget; it is
never `HOLDS`.

**3. Derivation search** (best-effort and non-exhaustive; agreement goals only).
For each undecided agreement goal whose protocol lies in the fragment below, and
for each session as the target, the search marks every scalar or point value
delivered in that session as an unknown, solves the verifier's `verify` equalities
for them in terms of the attacker's span (messages, public/corrupted/leaked
values, the generator) and replays up to 8 candidate derivations concretely. A
candidate is reported as an `ATTACK` only when the replayed target session
accepts and violates agreement. Each derivation is printed as an `attacker
derivation:` line between the summary and the trace, and the delivery it replaces
is labelled `<DERIVED var' = ...>` in the trace.

- If the menu already reported an `ATTACK` for the same goal, the menu trace is
  kept and the summary is extended with `; a derivation search independently
  confirmed a forgery for the same goal: <derivations>`.
- A miss is never evidence of absence: it does not change the menu verdict and
  is not announced in the verdict.
- The search has internal caps on its span basis, variables, rows, wires and
  elimination work. Reaching one stops the search for that goal with a note
  (`the best-effort derivation search for `<goal>` hit a budget: <why>` or
  `... stopped early: <why>`); the menu verdict stands unchanged.
- When a `HOLDS` verdict is produced for a goal for which the derivation search
  ran, the bounds line appends `, plus a best-effort (non-exhaustive) derivation
  search for linear acceptance conditions`. A secrecy `HOLDS` whose
  constant-delivery pass simulated at least one delivery appends `, plus
  constant-delivery strategies for secrecy tried one slot at a time (constants
  from small integers, unit fractions and up to 16 protocol literals)`.

**Fragment of the derivation search.** It runs only when all of the following
hold; otherwise the goal gets the note
`derivation search not applied for `<goal>`: <reason>` and the menu verdict stands.

- The protocol declares at most one `group` (multi-generator protocols are out of
  fragment: the derivation search's linear span assumes a single basepoint).
- The threat model is active (`network passive` is out), with no `corrupt` and no
  `leak`.
- Exactly one role has a `verify` block, it is the goal's verifier, and there is
  no role-less `verify` block; every assert in that block is an equality `l == r`
  of scalars or points.
- There is no `assert` inside a step and no `public` binding inside a step.
- No role-level or step-level binding shadows a declared generator name.
- Every expression in roles, steps and `verify` is built from `+`, `-`, `*`,
  integer literals, variables, generators and `random(Scalar)`, with polynomial
  degree at most 2; there is no `hash`, `hash_scalar`, `inv`, `Str`, `Bool`,
  `Bytes` or comparison (`==`/`!=`) in an expression.

### Closure caps and the per-goal work budget

Each active goal — every goal not already settled as `VACUOUS` or `UNSUPPORTED` —
receives its own slice of a `100,000,000`-unit work budget per `attack` call: the
slice is `100,000,000 / (number of active goals)`, and the slices sum to at most
`100,000,000`. Work is charged for allocations, pivot scans, eliminations and row
normalisation in that goal's knowledge closures (menu secrecy checks, the
secrecy constant-delivery pass, the soundness extractor) and in its derivation
search. A goal's slice is independent: one goal cannot starve another, and a cut
for one goal never changes another goal's verdict.

Within a goal, the knowledge closure is additionally bounded by:

| Bound | Value |
|---|---|
| Observed scalar rows in the product closure | 14 (the constant row is not counted) |
| Product terms | 400,000 |
| Matrix cells | 500,000 (row and column caps are checked before any dense allocation) |
| Point-span rows | 20,000 |

Reaching any bound marks that goal's closure incomplete. The effect is per goal:

- A **secrecy** goal whose closure or constant-delivery pass was cut is `UNKNOWN`,
  with the bound named in the verdict message and a note naming the goal.
- A **soundness** goal whose extractor closure was cut, or whose concrete
  confirmation failed or had no derivation, is `UNKNOWN`, never `ATTACK`.
- A **derivation-search** cut for an agreement goal is a note only and leaves the
  menu verdict unchanged; the menu's per-configuration agreement check itself is
  exact.
- No cut is silent: each one emits a note naming the affected goal and the bound
  or reason, once per goal.

Note shapes (the closure-cap line appears verbatim):

```
note: the attacker's scalar product closure hit its budget (14 observed scalar rows, 400000 product terms, 500000 matrix cells, 100000000 work units per attack call shared across active goals); `secrecy Prover.x` is reported UNKNOWN rather than deciding the goal while its product closure is incomplete
note: the secrecy constant-delivery search hit its budget (512 deliveries); unresolved secrecy goals are reported UNKNOWN rather than HOLDS
note: the best-effort derivation search for `agreement ...` hit a budget: <why>
note: the best-effort derivation search for `agreement ...` stopped early: <why>
note: derivation search not applied for `agreement ...`: <reason>
```

### Verdicts and exit codes

| Verdict | Meaning |
|---|---|
| `HOLDS` | No attack found within the printed bounds; for secrecy and soundness no closure cut applied to that goal. A cut inside the best-effort derivation search is a note only and does not change an agreement verdict. |
| `ATTACK` | A breaking run was found and confirmed. |
| `UNKNOWN` | The search was sampled, a bound or budget cut the goal's closure, concrete confirmation failed, or soundness had nothing to extract. Never treat as `HOLDS`. |
| `UNSUPPORTED` | `zero_knowledge` and `never { .. }` are parsed but not checked. |
| `VACUOUS` | The goal involves a role compromised by the threat model. |

`attack` exits `1` if any goal is `ATTACK`; `HOLDS`, `UNKNOWN`, `UNSUPPORTED` and
`VACUOUS` do not fail the run. Traces label each delivery with the strategy used:
`<honest>`, `<REPLAYED from session j>`, `<ATTACKER-CHOSEN value>`,
`<TAMPERED (+1 / +G)>`, `<ATTACKER-CHOSEN zero/identity>`, or
`<DERIVED var' = ...>`; a tampered delivery whose nominal sender aborted is
labelled `<ATTACKER-CHOSEN +1>`, `<ATTACKER-CHOSEN +G>` or
`<ATTACKER-CHOSEN tampered Bytes>` by type.

## Runtime Execution Model (`milkybar run`)

`run` plays every role once over real primitives. It is a single session and never
invents attacker behaviour: it is the reference execution the static analyzer and
the attack search are written against, plus optional fault injection. `fn` helper
calls are expanded before execution (see [Protocol-Scoped `fn` Macros](#protocol-scoped-fn-macros-stage-s1)).

1. **Role level.** All `role` items are evaluated in dependency order to a fixed
   point: an item whose expression is not yet bound waits, and within one role a
   later item waits behind an earlier one. A circular dependency is an error.
   `knows R.v` copies `R`'s current value into this role's environment, so roles
   may be declared in any order.
2. **Steps**, in declaration order, items in source order. A `role` block
   evaluates bindings in the role's environment plus the group generators; a
   declared type is checked against the runtime type and a mismatch is an error.
   An `assert` inside a step records a check with scope `step::role`; a failure
   does not abort execution — later statements, sends and steps still run.
3. **Sends.** `A -> B: v, w;` requires each named variable to be present in `A`'s
   environment and copies its value into `B`'s environment under the same name.
   Each named variable is one wire message. `reveal` is recorded on the wire and
   printed, but has no runtime effect: it is the marker the secret-confidentiality
   rule looks for, and that rule is static. A protocol that violates it still
   executes under `--unchecked`.
4. **Verification**, after the last step, in declaration order. In `verify R` a
   bare name resolves in `R`'s environment; in a role-less `verify` block only
   `Role.var` names and the group generators resolve, and a bare name is a
   runtime error.

Faults injected with `--tamper VAR` / `--drop VAR` apply to every message carrying
`VAR`:

| Value | `--tamper` result |
|---|---|
| `Scalar` | `+1` |
| `Point` | `+G` |
| `Bytes` | first byte XOR `1` (`0x01` appended if empty) |
| `Bool` | negated |
| `String` | `"!"` appended |

`--drop` withholds the delivery: no value is inserted for the receiver, and a role
that reads it fails with `` `<name>` is not available at runtime ``.

Output is `protocol <Name>`, one line per wire message, the final role
environments under `--trace`, then one `PASS`/`FAIL` line per check with its
source line. Any failed check means exit 1.

## Values and Primitives

- **Integers** are `Scalar`s: the literal is reduced modulo the group order.
  Equality requires identical runtime types — comparing a `Scalar` with a `Point`
  is an error, not `false`.
- **`random(Scalar)`** draws uniformly from the scalar field; **`random(Bytes)`**
  returns 32 random bytes.
- **`inv(s)`** is exact scalar inversion; `inv(0)` is an error.
- **`hash(tag, args...)`** takes a `String` tag and **one or more** payload
  arguments of type `Scalar`, `Point` or `Bytes` (a `String` payload is a static
  error). The digest is SHA-256 over `"milkybar-v1"`, a separator byte, the
  length-prefixed tag, then each argument as *(type tag, length, encoding)*.
  Tag and argument boundaries are unambiguous, so `hash("a", 1)`,
  `hash("a1", 1)` and `hash("a", 1, 1)` are three different values.
- **`hash_scalar`** hashes twice (separator bytes `1` and `2`) into a 64-byte wide
  value reduced modulo the group order.
- **Ristretto255** is the only group in the v1 allowlist: `milkybar check` rejects
  any other curve name and the runtime refuses to execute it. The first `group X
  = Ristretto255;` declaration binds the Ristretto255 basepoint; each further
  declaration binds an independent point derived from its declaration by
  hash-to-group, so `G != H` holds concretely and symbolically. Protocols
  declaring more than one `group` are still excluded from the best-effort
  derived attacker passes.

## Commands and Exit Codes

| Command | Exit 0 | Exit 1 | Exit 2 |
|---|---|---|---|
| `milkybar parse` | parsed | lex/parse error | — |
| `milkybar check` | no errors (warnings allowed) | static error | — |
| `milkybar run` | every check passed | failed check, runtime error, or refused static errors | bad flag |
| `milkybar attack` | no goal reported `ATTACK` | some goal reported `ATTACK` | input error (unknown role reference, unknown goal variable, missing `verify` block) |

`run` refuses to execute a protocol with static errors unless `--unchecked` is
passed; `attack` runs anyway but prints a note pointing at `milkybar check`. A
protocol with no `goal` line is not an error: `attack` prints a note saying there
is nothing to check. `attack --budget N` (default 20000) caps the strategy-menu
configurations and the secrecy constant-delivery deliveries (`min(N, 512)`); the
derivation search is bounded by the per-goal work budget instead. `ATTACK` is the
only verdict that makes `attack` exit 1; `UNKNOWN` exits 0 like `HOLDS`.

## Conformance

`design/spec-conformance.sh` replays every normative claim on this page against
the built binary — the grammar of `threat` and `goal`, the session and network
semantics, the strategy menu, the secrecy constant-delivery pass, the derivation
search and its fragment, the closure caps and per-goal cut verdicts, the runtime
phases, the fault table and the primitives:

```
cargo build --release && design/spec-conformance.sh
```

Run it after touching the parser, the analyzer, the runtime or the attack engine.
A failure names the claim that no longer matches the implementation.

## Limits

These are properties of the current implementation, not of the language. Each one
bounds what a result means:

- **`HOLDS` is bounded-search evidence, not a proof.** It means the exhaustive
  menu found no attack and no cut applied; a sampled search or a cut is `UNKNOWN`,
  never `HOLDS`. Changing the protocol, threat block or budget can change the
  result.
- **Closure caps and the work budget can hide an attack.** The product closure is
  bounded by 14 observed scalar rows, 400,000 product terms and 500,000 matrix
  cells, and each goal gets a slice of the 100,000,000-unit work budget. A cut is
  reported as `UNKNOWN` with a note, never as a false `HOLDS`, but it can report
  `UNKNOWN` where a complete search would have found an `ATTACK`. A derivation
  search cut is a note only and leaves the menu verdict standing. The caps are
  printed in the note, not in the `HOLDS` bounds line.
- **The attacker menu is limited.** `Offset` cannot add another public point and
  `Chosen` is an independent fresh value rather than a combination, so a missed
  attack can still report `HOLDS` when the derivation search does not apply or
  finds nothing.
- **The derivation search is best-effort and non-exhaustive.** It covers agreement
  goals only, on single-generator protocols in the fragment above (active network,
  no corruption or leaks, one verifier with equality asserts, degree ≤ 2
  polynomials over `+ - *`, no hashes/inverses/`Bytes`/`Str`/`Bool`/step asserts).
  Out-of-fragment goals get an applicability note and keep the menu verdict; a
  cut gets a note and keeps the menu verdict; a miss is never evidence of absence.
- **Multi-generator derived passes are declined.** Each `group` declaration has
  its own generator identity (the first is the Ristretto255 basepoint, further
  ones are independent derived points), so `G != H` holds in runs and the menu.
  The derivation search (whose linear span assumes a single basepoint) and the
  secrecy constant-delivery pass still decline protocols that declare more than
  one `group`, with a note; the strategy menu still runs and its verdict stands.
- **Secrecy constant deliveries are fixed constants.** The pass tries the fixed
  constant set one slot at a time, on single-generator active protocols, and stops
  at `min(--budget, 512)` deliveries; it is not a general search over attacker
  terms for secrecy.
- **Soundness gates the extractor, then requires three rewind facts.** A weak
  challenge or vacuous verifier is `ATTACK` (or `UNKNOWN` when no forger can be
  built), never `HOLDS`. On the gate-pass path, both sessions must be accepted by
  the verifier, the challenges must differ and the response's nonce must be the
  one session 1 replayed; any missing fact is `UNKNOWN`. The current rewind model
  does not accept its second session, so gate-pass soundness goals report
  `UNKNOWN` today. The extractor also does not quantify over alternative prover
  strategies, so OR-proofs' disjunctive soundness cannot be expressed.
- **`leak ... after step S`** ignores `S`; the leak is global.
- **Sessions run in sequence.** Interleaving inside a session is not modelled, and
  `Replay(j)` can only copy the same slot from an earlier session.
- **`inv` and hashes are opaque symbolically**, so algebraic identities such as
  `a * inv(a) = 1` are invisible to the attack search even though `run` evaluates
  them exactly.
- **`zero_knowledge` and `never` are unchecked** by `attack` (both report
  `UNSUPPORTED`).
- **No user definitions are executable.** The only group is Ristretto255 and
  the only hash is SHA-256 under the `"milkybar-v1"` encoding. User-defined
  curves, hashes, models and model-relative verdicts are not part of v1;
  `HOLDS` is relative to these fixed built-ins and the printed bounds. The
  north-star and VM ISA designs under `design/` are future direction.
- **Derived terms decline multi-generator protocols.** On a protocol that
  declares more than one `group`, the A1 attacker still runs the strategy menu
  with distinct generators but skips the secrecy constant-delivery pass and the
  agreement derivation search, with a note. The derivation search's
  single-generator span remains a known limit.

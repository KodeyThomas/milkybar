# Milkybar v1 Language Specification

Milkybar is a statically typed, security-explicit DSL for specifying, statically analyzing, and executing cryptographic protocols.

## Design Goals
1. **Explicit security intent in syntax:** Secrets (`secret`), single-use randomness (`nonce`), public parameters (`public`), pre-shared trust assumptions (`knows Role.Var`), and intentional openings (`reveal A -> B: ...`) are first-class syntax.
2. **Strict static typing with local inference:** Algebraic types (`Scalar`, `Point`, `Bytes`, `Bool`) and security qualifiers (`Secret`, `Nonce`, `Public`) are checked statically before execution.
3. **Executable with real cryptography:** Protocols simulate over real primitives (Ristretto255, SHA-256) with optional fault/adversary injection.

## Core Grammar (v1)

```ebnf
protocol      := "protocol" IDENT "{" protocol_item* "}"
protocol_item := group_decl | role_decl | step_decl | verify_decl
               | threat_decl | goal_decl

group_decl    := "group" IDENT "=" IDENT ";"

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
| `network active;` | Default. The attacker may deliver honestly, replay an earlier session's copy, substitute its own value, add `1`/`G`, or send zero/identity, on every message. |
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
| `agreement V accepts with P on {a, b, ...}` | Every session in which `V` accepts has a `P` session that ran with the same concrete values for all listed variables. Injective by default: distinct accepting `V` sessions must match distinct `P` sessions. `non_injective` requires only that some match exists. |
| `soundness V accepts => knows P.x` | A rewinding extractor recovers `P.x` from two accepting transcripts that share `P`'s nonces but differ in the challenge `P` received. |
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
polynomials in the atoms; points are polynomials times `G`; hashes and inverses
are opaque atoms, except that a hash becomes recomputable once all of its
arguments are derivable.

**Knowledge for secrecy.** The attacker knows: every message sent and every
message delivered in every session (the wire is public), every `public` binding of
every role in every session, all values of corrupted roles, every leaked value,
and — with `forward` — every role-level binding of every role. It knows nothing
else: a `secret` or `nonce` declared inside a step stays hidden unless it is sent,
leaked, or corrupted.

**Derivability.** A value is derivable when it is in the closure of the knowledge
under: linear combinations (addition, subtraction, scalar/point
multiplication), pairwise products of observed values, and hashing/`inv` applied
to derivable arguments. A secrecy violation is reported with the derivation, which
is then applied to the concrete values and compared with the real secret — the
report says `(confirmed against concrete values)`; a mismatch would say
`(CONCRETE CHECK FAILED)`.

**Agreement** substitutes attacker strategies into every message, evaluates the
verifier's `verify` asserts per session, and compares the listed variables against
every peer session. Injective agreement is a bipartite-matching question (an
augmenting-path check); `non_injective` is only a non-empty match.

**Soundness** is a single deterministic rewind, not part of the strategy search:
two sessions run, the second reuses the prover's `random(...)` draws from the
first and programmes the random oracle for it, and every message delivered *to*
the prover in the second session is attacker-chosen. If the witness is derivable
from the resulting two transcripts the goal `HOLDS` (an extractor exists);
otherwise it is an `ATTACK` (no extractor). If the honest first session is not
accepted there is nothing to extract from and the goal is `UNKNOWN`. It is
unaffected by `--budget` and by `sessions`.

**Vacuous verdicts.** A goal whose subject is compromised cannot be decided:
`secrecy R.v` when `R` is corrupted, `agreement` when either role is corrupted,
`soundness` when the verifier is corrupted — each is reported `VACUOUS` with the
reason rather than `HOLDS` or `ATTACK`.

### Search bounds

Per message slot the strategy menu is *honest*, *replay of each earlier session*,
*attacker-chosen value*, *honest `+1`/`+G`*, and *zero/identity* — `4 + (sessions
- 1)` strategies, or exactly 1 under `network passive`. The total configuration
count is the product over all session slots.

- `--budget N` (default 20000) caps the configurations examined.
- If the total is within budget the search is **exhaustive**, and absence of an
  attack is `HOLDS`.
- Otherwise `N` configurations are sampled, and absence of an attack is
  `UNKNOWN` — never `HOLDS`.
- `UNSUPPORTED` (unimplemented goal) and `VACUOUS` (compromised subject) are
  reported before any search starts.

Traces label each delivery with the strategy used: `<honest>`,
`<REPLAYED from session j>`, `<ATTACKER-CHOSEN value>`, `<TAMPERED (+1 / +G)>`,
`<ATTACKER-CHOSEN zero/identity>`.

## Runtime Execution Model (`milkybar run`)

`run` plays every role once over real primitives. It is a single session and never
invents attacker behaviour: it is the reference execution the static analyzer and
the attack search are written against, plus optional fault injection.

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
  any other curve name and the runtime refuses to execute it.

## Commands and Exit Codes

| Command | Exit 0 | Exit 1 | Exit 2 |
|---|---|---|---|
| `milkybar parse` | parsed | lex/parse error | — |
| `milkybar check` | no errors (warnings allowed) | static error | — |
| `milkybar run` | every check passed | failed check, runtime error, or refused static errors | bad flag |
| `milkybar attack` | no goal reported `ATTACK` | some goal reported `ATTACK` | input error (unknown role, unknown goal variable, missing `verify` block) |

`run` refuses to execute a protocol with static errors unless `--unchecked` is
passed; `attack` runs anyway but prints a note pointing at `milkybar check`. A
protocol with no `goal` line is not an error: `attack` prints a note saying there
is nothing to check.

## Conformance

`design/spec-conformance.sh` replays every normative claim on this page against
the built binary — the grammar of `threat` and `goal`, the session and network
semantics, the verdicts and exit codes, the runtime phases, the fault table and
the primitives:

```
cargo build --release && design/spec-conformance.sh
```

Run it after touching the parser, the analyzer, the runtime or the attack engine.
A failure names the claim that no longer matches the implementation.

## Limits

These are properties of the current implementation, not of the language. Each one
bounds what a result means:

- **Product closure is capped.** Derivation forms products of observed values
  only while the number of single-observation rows is small (currently 14). On a
  longer transcript a value that is only reachable as a product may be reported
  underivable, which shows up as an `ATTACK` that was not found — a possible false
  `HOLDS`. The cap is not printed in the bounds line.
- **`leak ... after step S`** ignores `S`; the leak is global.
- **Sessions run in sequence.** Interleaving inside a session is not modelled.
- **`inv` and hashes are opaque symbolically**, so algebraic identities such as
  `a * inv(a) = 1` are invisible to the attack search even though `run` evaluates
  them exactly.
- **`soundness` is one rewind**, not a strategy search: a protocol whose
  extraction needs a different attacker behaviour is reported `ATTACK`.
- **`zero_knowledge` and `never` are unchecked.**

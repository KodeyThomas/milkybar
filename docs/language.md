# Language reference

A Milkybar program is a single `.mb` file containing one `protocol`. The language has no imports, loops, conditionals or user-defined types; protocol-scoped `fn` helper macros (Stage S1) expand hygienically before analysis and are restricted to pure expressions. Every construct is listed below with its syntax, a minimal example, and what `check`, `run` and `attack` do with it.

## Lexical rules

- **Comments** start with `//` and run to the end of the line.
- **Identifiers** are ASCII letters, digits and `_` and cannot start with a digit. The reserved words cannot be used as generator, role, step, `fn`, parameter, local, binding or `knows` target names: `Scalar`, `Point`, `Bytes`, `Bool`, `String`, `random`, `hash`, `hash_scalar`, `inv`, `Ristretto255`. Protocol names are not checked against this list, so `protocol Scalar { role A {} }` passes `check`.
- **Keywords** are `protocol`, `group`, `fn`, `role`, `step`, `verify`, `secret`, `public`, `nonce`, `let`, `knows`, `reveal`, `assert`, `true`, `false`. Words used by `threat` and `goal` (`threat`, `goal`, `sessions`, `network`, `active`, `passive`, `corrupt`, `leak`, `after`, `secrecy`, `agreement`, `soundness`, `zero_knowledge`, `never`, `forward`, `non_injective`, `accepts`, `with`, `on`) are recognised contextually by the parser.
- **Literals**: integer literals (unsigned 64-bit) evaluate to `Scalar`; double-quoted strings support `\"`, `\\`, `\n`, `\t` and are used as hash tags (not sendable); `true` and `false` are `Bool`.
- **Names**: role, step, group generator and `fn` names share a global namespace and must be distinct (and not collide with each other). Within a `fn`, parameter and local names must be distinct and cannot shadow each other, a generator or a `fn` name; protocol bindings and `knows` targets may not shadow a declared `fn` name. Binding names are unique per role across role-level and all step blocks of that role, and may not shadow a generator.

## Grammar

```text
protocol      := "protocol" IDENT "{" protocol_item* "}"
protocol_item := group_decl | fn_decl | role_decl | step_decl | verify_decl
               | threat_decl | goal_decl
group_decl    := "group" IDENT "=" IDENT ";"
fn_decl       := "fn" IDENT "(" param_list? ")" "->" IDENT "{" fn_let* expr "}"
param_list    := param ("," param)* ","?
param         := IDENT ":" IDENT
fn_let        := "let" IDENT (":" IDENT)? "=" expr ";"
role_decl     := "role" IDENT "{" role_item* "}"
role_item     := "knows" IDENT "." IDENT ";"
               | ("secret"|"public"|"nonce"|"let") IDENT (":" IDENT)? "=" expr ";"
step_decl     := "step" IDENT "{" step_item* "}"
step_item     := IDENT "{" local_stmt* "}"
               | "reveal"? IDENT "->" IDENT ":" IDENT ("," IDENT)* ";"
local_stmt    := ("secret"|"public"|"nonce"|"let") IDENT (":" IDENT)? "=" expr ";"
               | "assert" expr ";"
verify_decl   := "verify" IDENT? "{" assert_stmt* "}"
assert_stmt   := "assert" expr ";"
threat_decl   := "threat" "{" threat_setting* "}"
threat_setting:= "sessions" IDENT "=" INT ("," IDENT "=" INT)* ";"
               | "network" ("active"|"passive") ";"
               | "corrupt" IDENT ("," IDENT)* ";"
               | "leak" IDENT "." IDENT ("after" "step" IDENT)? ";"
goal_decl     := "goal" "secrecy" IDENT "." IDENT ("forward")? ";"
               | "goal" "agreement" IDENT "accepts" "with" IDENT "on"
                 "{" IDENT ("," IDENT)* "}" ("non_injective")? ";"
               | "goal" "soundness" IDENT "accepts" "=>" "knows" IDENT "." IDENT ";"
               | "goal" "zero_knowledge" IDENT "." IDENT ";"
               | "goal" "never" "{" expr "}" ";"
expr          := equality
equality      := additive (("==" | "!=") additive)*
additive      := multiplicative (("+" | "-") multiplicative)*
multiplicative:= unary ("*" unary)*
unary         := "-" unary | primary
primary       := IDENT "(" arg_list? ")" | IDENT "." IDENT | IDENT
               | INT | STRING | "true" | "false" | "(" expr ")"
arg_list      := expr ("," expr)* (",")?
```

Operator precedence from loosest to tightest is `==`/`!=`, `+`/`-`, `*`, unary `-`, then primary. All binary operators are left-associative; use parentheses to override. Call argument lists accept one optional trailing comma (`hash("t", 1,)` parses).

## `protocol`

```milkybar
protocol Example {
    role Alice { secret x = random(Scalar); }
}
```

Every file contains exactly one `protocol Name { ... }`. `check` checks all items (the protocol name itself is not restricted), `run` executes it, and `attack` parses it and runs goals. A protocol with no roles, steps or goals is accepted by `check`; `attack` prints ``note: no goals declared; add `goal ...;` lines to check something`` and exits 0.

## `group`

```milkybar
group G = Ristretto255;
```

Declares a generator name `G` for `Ristretto255`, the only curve in the analyzer's allowlist; `check` rejects any other curve name and `run` rejects an unsupported curve at runtime. There are no user-defined curves or group models on `main` (see [Execution layer](/execution-layer)). Group declarations are optional for protocols that only use hashes. Multiple group declarations are allowed and must have distinct generator names, but every generator maps to the same Ristretto255 basepoint in `run` and `attack` and to the same symbolic `1 * G` in the symbolic twin. `G` and `H` are therefore not independent generators in concrete runs. On a multi-generator protocol the A1 attacker refuses derived terms: the strategy menu still runs, while the secrecy constant-delivery pass and agreement derivation search are skipped with a note. Generator names are public `Point` values usable in expressions and verify blocks, cannot be shadowed, and cannot be sent as a message variable.

## `role`, `knows` and bindings

```milkybar
role Prover {
    secret x = random(Scalar);
    public X = x * G;
}
role Verifier {
    knows Prover.X;
}
```

A role block declares roles and their role-level items: `knows` imports and bindings. Role-level `knows Other.Var;` imports a binding only when `Other` is a declared role and `Var` is a **direct `public`** binding of `Other`; self-knows, transitive `knows`, non-public targets, unknown roles/vars and name collisions are errors in `check`. Role-level bindings are resolved before any step (independent of link order across roles and with forward-reference errors inside a role checked by `check`); `run` and `attack` evaluate them once per protocol run, with `attack` cloning them into each session (so role-level secrets persist across sessions while step-local randomness is fresh per session). A `knows` import is public and becomes visible to the receiving role and in its verify block.

### Binding kinds: `secret`, `public`, `nonce`, `let`

Every binding has the form `kind name (: Type)? = expr;`. The optional type annotation may be `Scalar`, `Point`, `Bytes` or `Bool` (not `String`); `check` rejects unknown annotations and mismatches between the annotation and the inferred type, and `run` checks the annotation against the runtime value.

| Kind | What it requires | How it is treated | Sending |
|---|---|---|---|
| `secret` | Any expression of a value type; the flow becomes `Secret` even if the RHS looks public | Base label `Secret`, affine terms cleared, nonce dependencies kept in the residue, marked as containing a secret term | Error without `reveal` unless the sent value is Affine-Masked or Hash-Masked |
| `public` | RHS must be **strictly public**: literals, public values, hashes of public data, or the generator carve-out `secret_scalar * G` | Base label `Public`; freely sendable | Always sendable; `reveal` is a redundant-reveal warning |
| `nonce` | RHS must be exactly `random(Scalar)` or `random(Bytes)` | A unique nonce id with a lifecycle (see below); cannot be composed directly (`nonce k = random(Scalar) + 1` is an error) | The `nonce` binding itself can **never** be sent without `reveal`; it is the masked binding derived from the nonce that is sendable without `reveal`. With `reveal`, an `Unused` nonce is allowed, a `HashBlinded` nonce passes residual checks, and a `LinearlyConsumed` nonce is rejected |
| `let` | Any expression; inherits the RHS flow | A bare `let r = random(Scalar)` gets a `Public` flow with `derived_from_random` set — it is **not** tracked as a single-use nonce even though the runtime and attack engine draw a fresh random value | Follows the inherited flow |

Bare `random(...)` is only allowed as the direct right-hand side of a binding; putting it inside a larger expression, assertion or verify block is an error in `check`. A nonce goes through a small state machine, and its transitions happen at **send** statements, not when a `let` binding is computed (writing `let masked = k + x;` does not consume `k` until that value is sent): `Unused → HashBlinded` (used as a direct argument to `hash`/`hash_scalar` together with a secret payload) or `Unused → LinearlyConsumed` (used in one affine-masked value with coefficient `+1` or `-1`); an `Unused` nonce can be revealed directly, a `HashBlinded` nonce can be revealed only after residual-nonce checks (and with an A-2 warning when committed secrets stay unrevealed), and a `LinearlyConsumed` nonce can never be revealed (`nonce ... is already linearly consumed and can never be revealed (key-recovery!)`). Trying to linearly consume the same nonce in two different bindings, hash-blind it twice, mix linear and hash use, or reveal a linearly consumed nonce is rejected with a key-recovery diagnostic. `let` derived values are checked for masking and reveal rules just like nonces, but inherit rather than create a nonce id.

Minimal protocol using all four labels (the two nonces are separate because one nonce cannot be both linearly consumed and hash-blinded):

```milkybar complete
protocol Labels {
    group G = Ristretto255;
    role Alice {
        secret x = random(Scalar);
        public X = x * G;
        nonce k1 = random(Scalar);
        let masked = k1 + x;
        nonce k2 = random(Scalar);
        let commit = hash("commit", x, k2);
    }
    role Bob {}
    step send {
        Alice -> Bob: X, masked, commit;
    }
}
```

`check` accepts this protocol: `X` uses the generator carve-out, `masked = k1 + x` is Affine-Masked, and `commit = hash("commit", x, k2)` is Hash-Masked. Without `reveal` or a mask, `check` reports ``error: secret `x` cannot be sent without `reveal` ``; a cancellation such as `let leaked = (k + x) - (k + 0);` loses the single-nonce affine form and is treated as a secret, as shown in [Masks that cancel](/examples/nonce-reuse#masks-that-cancel). A deterministic hash of a secret without a direct nonce argument is still secret-tainted and additionally emits the A-2 warning `sending a deterministic hash of a secret without nonce blinding — dictionary/brute-force risk (A-2)`.

## `step`, role blocks, sends and `assert`

```milkybar
step commit {
    Prover {
        nonce k = random(Scalar);
        let R = k * G;
        assert R == k * G;
    }
    Prover -> Verifier: R;
}
```

Steps execute in declaration order. A step contains role blocks (`Role { local_stmt* }`) and send statements, interleaved in the order written. Role blocks may declare `secret`, `public`, `nonce` or `let` bindings and `assert expr;` statements; step bindings join that role's persistent scope and cannot reuse a name already bound in that role in an earlier step (or at role level). An assertion in a role block must be `Bool` (not `String`), cannot contain `random(...)` or qualified `Role.var` references, and is evaluated at that point in the step: `run` prints `<step>::<Role> line N: PASS` or `FAIL` for each local assertion; a failed assertion makes `run` exit 1, and in `attack` a failed local assertion aborts that role for the rest of that session.

A send statement is `A -> B: v1, v2;` or `reveal A -> B: v1, v2;`. Both roles must exist, must differ (self-sends are rejected), the variables must be distinct within one statement, must exist in the sender's scope at that point, must not be a generator or `String`, and the receiver must not already have a binding with that name (``receiver `B` already has a binding named `v` — sending `v` would overwrite it``). Sending copies the sender's value into the receiver's environment under the same name; re-sending an unmasked secret/nonce variable to the same receiver must keep the same reveal mode. Without `reveal`, the analyzer requires the sent value to be public, Affine-Masked or Hash-Masked; `reveal` allows an unmasked secret or nonce but still applies the nonce-lifecycle and unsafe-reveal checks. In `run`, `--tamper VAR` corrupts the delivered copy of every message carrying `VAR` (`Scalar + 1`, `Point + G`, XOR 1 on the first byte for `Bytes` or single byte `1` if the bytes value is empty, negation for `Bool`) and prints `(TAMPERED, sent ...)`; `--drop VAR` drops it, and using a dropped variable later is a runtime error. `--trace` adds each role's final environment to the output. `--unchecked` skips the analyzer, allowing `run` to execute protocols that `check` would reject.

## `verify`

```milkybar
verify Verifier {
    assert s * G == R + c * X;
}
verify {
    assert Alice.shared_a == Bob.shared_b;
}
```

A `verify Role { ... }` block is role-scoped: its assertions are evaluated in that role's environment after all steps (with generators still visible), and the role **accepts** only if every assertion in its block holds. `verify { ... }` without a role is a global invariant: qualified `Role.var` references are allowed only there, and `run` evaluates it after all steps and prints `verify line N: PASS/FAIL`. In `attack`, only role-scoped `verify Role` blocks participate in acceptance; global `verify` blocks are ignored by the simulator (they are still statically checked and still run under `milkybar run`). Assertions must be `Bool`; `random(...)` is not allowed inside any assertion; qualified references are rejected in local verify blocks and role blocks. `agreement` and `soundness` goals require a role-scoped `verify` block for the named verifier (`attack` exits 2 otherwise with `` `B` has no `verify B` block, so it has no acceptance condition ``). `run` prints `PASS` or `FAIL` per assertion and exits 1 if any assertion fails.

## `threat`

```milkybar
threat {
    sessions Prover = 2, Verifier = 2;
    network active;
    corrupt Mallory;
    leak Prover.x after step commit;
}
```

The optional `threat` block configures the `attack` search; a second `threat` block is a parse error, and roles named in `sessions`, `corrupt` or `leak` must exist (attack validation exits 2 if not). Defaults when no block is given are one session, active network, no corrupted roles and no leaks.

- `sessions Role = N, ...;` — each `N` must be an integer from 1 to 8. `attack` uses the maximum `N` across all entries as the total number of sequential sessions for every role (it does not run different roles for different counts). The sessions are independent sequential runs: session 0 finishes before session 1 starts, so interleaving inside a session is not modelled. `run` ignores `threat` (it always runs one session).
- `network active;` / `network passive;` — active is the default. A passive network gives the attacker only the `Honest` option on every wire (1 strategy per slot); active gives `Honest`, `Replay(j)` for each earlier session, `Chosen`, `Offset` and `Identity` (see [How the attack engine works](/how-it-works#e-the-attack-engine-symbolic-and-concrete-twin-run)).
- `corrupt Role;` — gives the attacker all values of that role in the long-term and session environments. It also makes goals involving that role `VACUOUS`: `secrecy` when the owner is corrupt, `agreement` when the verifier or peer is corrupt, and `soundness` when the verifier is corrupt.
- `leak Role.var [after step Name];` — adds that binding to the attacker's initial knowledge in secrecy checks. The optional `after step` clause parses, but the attack engine currently ignores the step name and applies every leak to the whole run.

## `goal`

Goals are checked only by `milkybar attack` (and statically ignored by `check`/`run`). Empty `goal` list produces the no-goals note. Each goal is printed as `line N: <goal>  <VERDICT>`.

### Secrecy

```milkybar
goal secrecy Prover.x;
goal secrecy Alice.shared_a forward;
```

`goal secrecy Owner.var;` asks whether an attacker can derive `Owner.var` in the attack model. `attack` checks whether the target's symbolic value is in the attacker's span or recomputable-hash closure; if so it reports `ATTACK` with a derivation summary (for example `linear combination of {s1, s2}` or `recomputable: every input of dh-session-v1(..) is derivable`) and a wire trace, confirmed against the concrete values. The optional `forward` modifier adds every role-level binding to the attacker's knowledge, modelling compromise of long-term values; it does not add step-local bindings. A missing owner variable is a validation error (exit 2); a corrupt owner gives `VACUOUS`. `run` does not check secrecy; `check` rejects statically unmasked sends and nonce misuse related to the value.

### Agreement

```milkybar
goal agreement Verifier accepts with Prover on { X, R, c, s };
goal agreement Bob accepts with Alice on { m } non_injective;
```

`goal agreement Verifier accepts with Peer on { v1, ... };` asks whether every session in which `Verifier` accepts has a matching `Peer` session that holds equal concrete values for the listed variables. Matching is injective by default: two accepting verifier sessions must match two distinct peer sessions (checked with bipartite matching); adding `non_injective` after `}` drops only that distinctness requirement. If a verifier accepts without a matching peer session, `attack` reports `ATTACK`, prints the offending concrete tuple, and lists the wire trace. Every listed variable must exist in both roles' environments at the end of session 0, `Verifier` and `Peer` must exist, and `Verifier` must have a `verify Verifier` block; otherwise validation exits 2. A corrupted verifier or peer makes the goal `VACUOUS`.

### Soundness

```milkybar
goal soundness Verifier accepts => knows Prover.x;
```

`goal soundness Verifier accepts => knows Owner.var;` asks whether acceptance by `Verifier` implies knowledge of `Owner.var`. It runs in two stages: a structural gate, then a two-session rewind extraction.

**Gate.** The rewind extractor is only meaningful for a special-sound proof, so the goal first checks:

- the verifier has a role-scoped `verify Verifier` block with an assertion that actually constrains the proof (an empty block or `assert true` fails the gate);
- if the owner derives the challenge with `hash_scalar(...)` and ships it, the hash must bind the commitment, and — unless the verifier learns the statement through `knows Owner.X` — the statement.

When the gate fails the engine searches for a forger and rebuilds a transcript the verifier accepts without the witness: a confirmed forgery is `ATTACK`, and where no forger can be constructed the goal is `UNKNOWN` (`` soundness declined: <reason>; no forger could construct a confirming transcript ``). A weak challenge or a vacuous verifier is therefore never `HOLDS`.

**Extraction.** When the gate passes, the extractor reruns the protocol's own prover role over two sessions:

- The owner's direct `random(...)` draws in role blocks are cached in session 0 and reused in session 1, so the owner reuses nonces across the two transcripts.
- In session 1, messages delivered **to** the owner are attacker-chosen (the `Chosen` option on every send slot whose destination is the owner), and every `hash_scalar(...)` call evaluated while computing the owner's bindings in session 1 is replaced by a fresh attacker-known scalar. `hash_scalar` calls executed by the verifier and `hash` (Bytes) are not programmed.
- Before deciding anything, the engine requires three facts of the rewind run: both sessions are accepted by the verifier, the two challenges differ, and the response's nonce is the one session 1 replayed. Any missing or unequal fact is `UNKNOWN`: `the attacker-programmed session is not accepted by ...` when session 1 does not accept, and a message naming the challenge or nonce when those do not differ or match. The current rewind model never accepts its second session (the programmed challenge does not reach the verifier's `verify` block), so gate-pass soundness goals report `UNKNOWN` today.
- With all three facts established, it builds knowledge from both sessions' wire values and public bindings and checks whether `Owner.var` is derivable: if yes, `HOLDS` with `rewinding extractor recovers Owner.var: ...`; if no, `ATTACK` with `no extractor: two accepting transcripts that share ...`.

A corrupt verifier yields `VACUOUS`. The gate catches the common weak-Fiat-Shamir and vacuous-verifier mistakes (`examples/docs/weak_fiat_shamir.mb`, `examples/docs/constant_challenge.mb`, `examples/docs/vacuous_verify.mb` all report `ATTACK`). The extractor rewinds the given prover role and does not model an alternative prover strategy, so an OR-proof's disjunctive soundness is outside it — see [Weak Fiat-Shamir and soundness](/examples/fiat-shamir-limits) and [Known limits](/results#known-limits).

### Zero-knowledge and never (parsed only)

```milkybar
goal zero_knowledge Prover.x;
goal never { Prover.x == 0 };
```

Both forms parse and `check` accepts them, but `attack` does not implement them yet. They produce `UNSUPPORTED` with the messages `simulator construction is not implemented yet; the goal parses but is not checked` and `trace predicates are not implemented yet; the goal parses but is not checked`. They do not cause a non-zero exit status by themselves (`attack` exits 0 when no goal is `ATTACK`). Note that `never` takes an expression inside braces and the semicolon goes after the closing brace (`goal never { expr };`).

## `fn` helper macros (Stage S1)

```milkybar
fn pubkey(s: Scalar) -> Point { s * G }

fn tweak(m: Scalar) -> Scalar {
    let bumped = m + 1;
    bumped
}
```

A protocol-level `fn` declares a typed helper that is expanded hygienically before analysis. Parameters, local `let`s and the return value use `Scalar`, `Point`, `Bytes` or `Bool`; `hash`, `inv`, group generators and other `fn` calls are allowed, and the final expression must match the declared return type. Calls may appear in role-level and step bindings, step `assert` expressions, and other `fn` bodies. They are rejected in `verify` blocks and `goal never`.

Bodies are closed and pure: no `random`, `hash_scalar`, `secret`, `public`, `nonce`, `reveal`, `assert` or qualified `Role.var` references, no free-identifier capture, and no direct or mutual recursion. Calls are call-by-value (arguments evaluate once, including unused parameters) and typed at both declaration and call site. `random(...)` is rejected in any `fn` argument; `hash_scalar(...)` is rejected in a `fn` argument inside a step `assert` (it is allowed in a binding argument and runs once). Passing a `nonce` through a `fn` into `hash(...)` still counts as a direct nonce blinder and obeys the normal nonce-reuse checks, and literal `inv(0)` passed through a parameter (for example `my_inv(0)`) is rejected by `check`. Expansion is bounded by call depth 32 and 8192 emitted AST nodes; expanded `$fn_N` bindings are visible in `run --trace`.

`check` rejects malformed declarations, forbidden body constructs, shadowing/free captures, cycles, arity/type mismatches and expansion-limit overflows before running the analyzer on the expanded protocol. `run` evaluates the same expanded AST, and `attack` searches it like any hand-written protocol.

## Builtins

```milkybar complete
protocol Builtins {
    group G = Ristretto255;
    role Alice {
        nonce k = random(Scalar);
        let bytes = random(Bytes);
        let h = hash("demo", k, bytes);
        let c = hash_scalar("demo", k, bytes);
        let inv_k = inv(k);
        let identity_holds = k * inv_k == 1;
    }
}
```

The built-in calls are `random`, `hash`, `hash_scalar` and `inv`; user-defined `fn` calls expand before analysis. Any other call is ``unknown builtin `name` `` in `check` and `unknown function` at runtime.

| Builtin | Type | Constraints and behavior | `check` / `run` / `attack` |
|---|---|---|---|
| `random(Scalar)` | `Scalar` | Only allowed as the direct RHS of a binding (`secret`, `nonce`, `public` or `let`); not inside compound expressions, assertions or verify blocks | `check`: labels depend on binding kind (`secret` → Secret, `nonce` → tracked nonce, `public`/`let` → Public). `run`: draws a fresh scalar from `OsRng`. `attack`: fresh symbolic scalar atom per evaluation, with a fresh concrete scalar. |
| `random(Bytes)` | `Bytes` | Same placement rule; produces 32 random bytes | `check`: `nonce k = random(Bytes)` is supported; other kinds follow binding rules. `run`: 32 bytes from `OsRng`. `attack`: fresh symbolic bytes atom with 32 concrete bytes. |
| `hash(tag, args...)` | `Bytes` | Tag must be a non-empty string literal; at least one payload argument (`args` length ≥ 2 total); payloads must be `Scalar`, `Point` or `Bytes` | `run`: 32-byte SHA-256 over `milkybar-v1`, counter 0, tag length/tag and type-tagged length-prefixed payloads (domain-separated). `check`: opaque; a direct unused `nonce` argument plus secret payload is Hash-Masked, a secret payload without nonce is secret-tainted and triggers the A-2 warning on send. `attack`: opaque bytes atom whose dependencies are the payloads; it becomes derivable when all payloads are derivable; the symbolic value is interned so identical calls share an atom. |
| `hash_scalar(tag, args...)` | `Scalar` | Same tag/payload constraints as `hash` | `run`: two SHA-256 digests (counters 1 and 2) form a 64-byte wide value reduced modulo the Ristretto255 scalar order. `check`/`attack`: same opacity/masking rules as `hash`, with `Scalar` result; during the soundness rewind extraction, every `hash_scalar` call in the owner's session-1 bindings is replaced by a fresh attacker-known scalar (verifier calls are not programmed); that is why session 1 is not accepted by the verifier and gate-pass soundness reports `UNKNOWN`. The soundness gate separately requires a shipped challenge to bind the commitment and (unless the verifier holds it) the statement. |
| `inv(s)` | `Scalar` | `s` must be `Scalar`; `inv(0)` is rejected by `check` (`inv(0) is not allowed (division by zero in the group)`) and errors at runtime (`inverse of zero`); one argument only | `run`: real multiplicative inverse modulo the scalar order. `check`: `inv` is opaque; a nonce input makes the result nonce-tainted/secret (e.g. `let y = inv(k); reveal A -> B: y;` is rejected with ``secret `y` contains nonce `k`...`` while `k` is `Unused` or `LinearlyConsumed`; if `k` was already `Revealed`, the nonce-state check passes). `attack`: an opaque interned atom whose dependency is its input; identities such as `a * inv(a) == 1` are not simplified symbolically even though the concrete runtime evaluates them. |

On `main`, these are fixed native built-ins: SHA-256 for `hash` and `hash_scalar`, and Ristretto255 for scalars, points and group operations. User primitives and model declarations are design only; see [Execution layer](/execution-layer). Hash and `inv` are opaque to the symbolic engine (the random-oracle model), so attacks that require breaking SHA-256 or discrete log are outside the model. Tags are part of the hash input: `hash("a", x)` and `hash("b", x)` are different values.

## Types and operators

| Type | Values | Notes |
|---|---|---|
| `Scalar` | Field scalars modulo the Ristretto255 scalar order | Integer literals become `Scalar`; supports unary `-`, `+`, `-`, `*`, `==`, `!=` |
| `Point` | Ristretto255 group elements | Generators are `Point`s; supports unary `-`, `+`, `-` with another `Point`, scalar multiplication `Scalar * Point` / `Point * Scalar`, `==`, `!=` |
| `Bytes` | Byte strings (32 bytes from hashes or `random(Bytes)`) | No arithmetic or concatenation; comparable with `==`/`!=`; hashable |
| `Bool` | `true`, `false` | Result of `==`, `!=`; required type of assertions; hashing `Bool` payload is rejected |
| `String` | String literals | Hash tags only; not sendable, not hash payload, not comparable, and `String` cannot be used as a type annotation |

`check` enforces these typing rules and reports mismatches such as ``type mismatch: `+` is not defined for Bytes`` or ``type mismatch: `*` is valid for `Scalar * Scalar` or `Scalar * Point`, found ...``. `run` evaluates the same operator table on real values and errors on a type mismatch that slipped through `--unchecked`. `==`/`!=` require both operands to be the same comparable type.

## What `check` covers

`check` is a static dataflow analysis with source spans; it does not execute the protocol. It covers:

- structural validity: duplicate or reserved names, distinct global role/step/generator names, unique binding names per role, known roles in sends/blocks/verify/knows, no self-sends, no receiver overwrites, no forward references, no cycles;
- macro expansion: `fn` declaration/call validation (types, closed scope, forbidden body constructs, acyclicity, arity, depth/node limits, forbidden call-site forms) followed by the same checks on the expanded protocol;
- type checking and optional type annotations for the operator and builtin set above;
- role knowledge: a role may only use identifiers from its role-level and step bindings, `knows` imports for that role, or generators; qualified `Role.var` references only in global `verify`;
- security flow: strict-public RHS for `public`, secret/nonce confidentiality on sends unless `reveal` or a valid affine/hash mask, nonce lifecycle and linear/hash reuse rules, unsafe reveals of nonce-tainted secrets, and the A-2 warning for deterministic hashes of secrets;
- `assert`/`verify` expressions: `Bool`, no `random`, no qualified refs in local verify/role blocks.

It reports errors and warnings with file/line/column and exits 1 if there are any errors; warnings alone print diagnostics and a `0 error(s), N warning(s)` summary but exit 0. It does not check the semantic truth of goals, message ordering across roles, or cryptographic hardness. Those are the jobs of `run` and `attack`.

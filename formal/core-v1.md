# Milkybar Formal Semantic Core

| | |
|---|---|
| Spec version | `fsc-1.0.0` |
| Baseline | `main` at `17c1a76395c36e3caa73b568c9049bd5ed30c808` |
| Status | Normative description of the fragment implemented on the baseline. Not a mechanized proof, audit or completeness claim. |
| Rule registry | [`rules.json`](rules.json) |
| Consistency check | `python3 formal/check-rules.py` |

This document gives a precise, reviewable account of the part of Milkybar that
is currently implemented and traceable to `main`: the surface syntax, the static
well-formedness and typing judgments, the concrete execution machine, and the
obligations attached to each verdict. It exists so that a semantic change can be
reviewed against a named rule instead of against prose scattered across `SPEC.md`,
`docs/` and code comments.

It is deliberately smaller than the implementation. The boundary is stated in
§7 and the known gaps are listed in §9. A rule marked `covered` has a code anchor
and at least one cited test. A rule marked `traced` has a code anchor but no
dedicated test on the baseline; it is still normative, but its test coverage is
a recorded gap. A rule marked `boundary` names something this document does not
formalize.

Rule IDs are stable and are never reused. The registry at [`rules.json`](rules.json)
is the machine-readable form of every rule in this document; the two must agree.

## 1. Scope

### 1.1 Covered fragment

The covered fragment is a protocol that parses, passes `milkybar check` with no
static errors, and is evaluated by `milkybar run` or `milkybar attack` on the
baseline. It includes:

- the surface grammar of `protocol`, `group`, `role`, `step`, `verify`, `threat`
  and `goal` declarations, excluding `fn` declarations;
- static name resolution, expression typing, binding labels, the `public`
  strictness rule, the reveal discipline and the nonce lifecycle;
- the concrete runtime state, role-level initialization, step transitions, send
  transitions, fault injection, verification and the observation report;
- the obligation carried by each of the five verdicts and the attack command's
  exit status.

### 1.2 Non-claims

This document does not claim that the implementation is correct, that the rules
are complete for all programs, that `HOLDS` is a security proof, or that any
cryptographic primitive is secure. It does not audit the engine, the compiler,
the VM, the corpus or the CI. It is not a mechanized proof; nothing here has been
checked by a proof assistant.

Every statement about behavior is relative to the baseline commit. Behavior on
other commits is out of scope until the rule and its anchors are updated under
§8.

## 2. Notation

- `x`, `y`, `z` range over identifiers; `R`, `S`, `V`, `P` over roles; `G` over
  generators; `τ` over types; `e` over expressions; `b` over bindings.
- `f : A ⇀ B` is a partial map. `dom f` is its defined domain.
- `ρ` maps each role to its environment `Var ⇀ Val`; `Γ` maps generator names to
  points; `W` is the wire log; `C` is the check log.
- `fv(e)` is the set of free names of `e`.
- `type(v)` is the runtime type of a value `v`.
- `value(R, v, s)` is the value of name `v` in role `R`'s environment in
  simulated session `s`.
- `Check` is a pair `(scope, passed)`.
- `τ(e)` and `β(e)` are the static type and base label of `e` (§4).
- `D(e)`, `A(e)`, `H(e)` and `Res(e)` are the nonce dependency set, affine map,
  hash-blinding set and residue set of `e` (§4.4).
- `⊢ P wf` means `milkybar check` reports no error-severity diagnostic for `P`.
  Warnings do not affect well-formedness.
- `Acc(s, R)` means role `R` accepts in simulated session `s` (FSC-VER-01).
- Inference rules are written as premises over a horizontal line and a
  conclusion. A side condition in brackets restricts the rule.
- `Holds`, `Attack`, `Unknown`, `Unsupported` and `Vacuous` are the Rust
  `Verdict` variants. Their printed spelling is not part of this specification
  (BND-07).

## 3. Syntax

### FSC-SYN-01. Protocol declaration and top-level items

A program is one protocol declaration. Its body contains declarations in any
order. Groups, roles, steps, verify blocks and goals may repeat; a second
`threat` block is rejected.

```
P  ::= "protocol" Ident "{" D* "}"
D  ::= "group" Ident "=" Ident ";"
     | "role" Ident "{" I* "}"
     | "step" Ident "{" T* "}"
     | "verify" Ident? "{" A* "}"
     | "threat" "{" H* "}"
     | "goal" K ";"
     | "fn" ...        (excluded: BND-06)
```

`fn` declarations parse and are removed by expansion before checking. They are
not part of this specification's fragment.

**Code.** `crates/milkybar-core/src/parser.rs::parse_protocol`,
`::parse_threat_decl`.
**Tests.** `parser::tests::parses_schnorr_example`,
`parser::tests::parses_diffie_hellman_example`,
`design/spec-conformance.sh` (duplicate threat block).

### FSC-SYN-02. Role items and bindings

```
I  ::= "knows" Ident "." Ident ";"
     | ("secret" | "public" | "nonce" | "let") Ident (":" Ident)? "=" E ";"
```

The four binding kinds are syntactic. Their semantic difference is the label and
nonce rules in §4.3 and §4.4, not the grammar.

**Code.** `parser.rs::parse_role_decl`, `::parse_binding_stmt`,
`::parse_knows_stmt`, `::parse_role_block`.
**Tests.** `parser::tests::parses_schnorr_example`.

### FSC-SYN-03. Steps, sends and verify blocks

```
T  ::= Ident "{" L* "}"
     | "reveal"? Ident "->" Ident ":" Ident ("," Ident)* ";"
L  ::= ("secret" | "public" | "nonce" | "let") Ident (":" Ident)? "=" E ";"
     | "assert" E ";"
A  ::= "assert" E ";"
```

After an identifier inside a step, `{` starts a role block and `->` starts a
send. Anything else is a syntax error. The `reveal` prefix applies to the whole
send.

**Code.** `parser.rs::parse_step_decl`, `::parse_send_stmt`,
`::parse_verify_decl`.
**Tests.** `parser::tests::parses_commit_reveal_example`,
`parser::tests::reports_helpful_syntax_error`.

### FSC-SYN-04. Expressions and precedence

```
E       ::= Eq
Eq      ::= Add (("==" | "!=") Add)*
Add     ::= Mul (("+" | "-") Mul)*
Mul     ::= Unary ("*" Unary)*
Unary   ::= "-" Unary | Primary
Primary ::= Ident | Ident "." Ident
          | Ident "(" (E ("," E)*)? ")"
          | Int | String | "true" | "false" | "(" E ")"
```

Equality binds loosest, then additive, then multiplicative, then unary minus,
then primary. Binary operators associate to the left. There is no unary `+`.

**Code.** `parser.rs::parse_equality`, `::parse_additive`,
`::parse_multiplicative`, `::parse_unary`, `::parse_primary`.
**Tests.** `parser::tests::respects_operator_precedence`,
`parser::tests::parses_unary_negation_and_parens`.

### FSC-SYN-05. Lexical tokens

- Identifiers begin with an ASCII letter or `_` and continue with ASCII
  alphanumerics or `_`.
- Integers are decimal `u64` literals; overflow is a lexical error.
- Strings are double-quoted. Escape sequences are `\"`, `\\`, `\n` and `\t`.
  A newline before the closing quote is an error.
- `//` starts a comment that runs to the end of the line.
- Whitespace is ASCII whitespace.
- Any other character is an error. `!` alone is an error; `!=` is a token.

**Code.** `crates/milkybar-core/src/lexer.rs::lex`, `::tokenize`, `::lex_int`,
`::lex_string`, `::skip_whitespace_and_comments`.
**Tests.** `lexer::tests::lexes_punctuation_and_operators`,
`lexer::tests::lexes_keywords_idents_and_literals`,
`lexer::tests::reports_unterminated_string_and_unknown_char`,
`lexer::tests::lexes_all_example_protocols`.

## 4. Static semantics

### 4.1 Program well-formedness

`⊢ P wf` holds exactly when the analyzer returns no error-severity diagnostic.
The rules below are the necessary conditions this document formalizes. The
analyzer additionally emits warnings that do not affect `wf`.

#### FSC-WF-01. Reserved names and namespace uniqueness

The reserved set is:

```
{Scalar, Point, Bytes, Bool, String, random, hash, hash_scalar, inv, Ristretto255}
```

Role names, step names and generator names are pairwise distinct, and no
binding or knows target shadows a generator. A binding name is unique in its
role's scope: a second declaration of the same name in one role is an error.

**Code.** `crates/milkybar-core/src/analyzer.rs::RESERVED_NAMES`,
`::validate_global`, `::check_binding_name`.
**Tests.** none dedicated on the baseline. This is gap G-6.

#### FSC-WF-02. Curve allowlist and generator declaration

```
group G = C;
```

is accepted only for `C = Ristretto255`. The static check rejects every other
name, and the runtime refuses to execute a protocol that bypasses the check with
`--unchecked`.

**Code.** `analyzer.rs::CURVE_ALLOWLIST`, `::validate_global`,
`crates/milkybar-core/src/runtime.rs::run`.
**Tests.** `design/spec-conformance.sh` (curve allowlist).

#### FSC-WF-03. Role references resolve

Every role named by a `knows` import, step role block, send endpoint, verify
block, threat entry or goal resolves to a declared role. Unknown roles are input
errors.

**Code.** `analyzer.rs::process_send`, `::check_knows`,
`crates/milkybar-core/src/attack.rs::role_exists`.
**Tests.** `attack_deriv_tests::r3_b6_unknown_role_names_return_clean_errors`,
`design/spec-conformance.sh` (unknown role in threat and in a step).

#### FSC-WF-04. Send endpoint restrictions

A send `A -> B : x1, ..., xk;` requires:

1. `A` and `B` are declared roles and `A ≠ B`;
2. `x1, ..., xk` are pairwise distinct;
3. no `xi` is a group generator;
4. no `xi` has type `String`;
5. if the receiver already holds a binding named `xi`, the send is the same
   sender's same source binding to the same receiver (idempotent re-send);
   otherwise the send would overwrite the receiver's binding and is rejected.

**Code.** `analyzer.rs::process_send`, `::process_send_var`.
**Tests.** none dedicated on the baseline. This is gap G-6.

#### FSC-WF-05. Role-level declaration order

Within one role, a role-level binding or `knows` import may refer only to names
introduced earlier in that same role, to `knows` imports declared earlier, and to
generators. A same-role forward reference is an error. Cross-role `knows`
resolution is order-independent: the owner may be declared after the importing
role.

**Code.** `analyzer.rs::check_role_level_ordering`, `::process_step`.
**Tests.** `analyzer::tests::advisory3_same_role_forward_references_are_rejected`,
`analyzer::tests::new5_role_level_binding_references_knows_import`.

#### FSC-WF-06. Knows imports

`knows R.v;` in role `S` requires:

1. `R ≠ S`;
2. `R` is declared;
3. `v` is a binding declared directly by `R` with kind `public`;
4. `v` is not itself a `knows` import (no transitive knows);
5. `v` is not already bound in `S`, does not collide with a generator and is
   not reserved.

A `knows` import enters `S`'s scope as a public value.

**Code.** `analyzer.rs::check_knows`.
**Tests.** `design/spec-conformance.sh` (knows resolves across declaration order);
no negative-path unit test on the baseline. This is gap G-6.

#### FSC-WF-07. Verify scoping

In `verify R { ... }`, bare names resolve in `R`'s environment and qualified
`Role.var` names are rejected. In a role-less `verify { ... }`, only qualified
`Role.var` names and generator names resolve; a bare name is an error. The role
named by `verify R` must exist.

**Code.** `analyzer.rs::check_local_assert`, `::check_global_assert`,
`::expr_flow_global`.
**Tests.** `analyzer::tests::qualified_ref_in_local_verify_errors`,
`analyzer::tests::global_verify_qualified_refs_and_generators`.

#### FSC-WF-08. Type annotations

A binding annotation is one of `Scalar`, `Point`, `Bytes` or `Bool`, and must
equal the inferred type. `String` is not an annotation type in v1. A failed
annotation poisons the binding and does not cascade into a second type error.

**Code.** `analyzer.rs::check_type_annotation`.
**Tests.** `analyzer::tests::imp5_type_annotations_checked`.

#### FSC-WF-09. Goal and threat well-formedness

1. Every role named in a goal or threat entry resolves.
2. A `secrecy`, `soundness` or `zero_knowledge` goal names a value the owner
   holds in an honest baseline simulation.
3. Every `agreement` variable is held by both the verifier and the peer in that
   simulation.
4. An `agreement` or `soundness` goal requires at least one role-scoped
   `verify Verifier` block. A missing block is an input error, not a verdict.
5. A second `threat` block is a parse error (FSC-SYN-01).

Violations of 1-4 are input errors (exit 2 from `attack`), not verdicts.

**Code.** `attack.rs::attack`.
**Tests.** `attack::tests::goal_on_unknown_variable_is_an_error`,
`attack::tests::agreement_needs_a_verify_block`,
`attack_deriv_tests::r3_b6_unknown_role_names_return_clean_errors`.

### 4.2 Expression typing

Types are `Scalar`, `Point`, `Bytes`, `Bool`, `String`, plus the internal `Error`
poison type. `Error` propagates and suppresses cascades; it is not user-visible.

#### FSC-TYP-01. Literals and names

```
----------------       ----------------       ----------------
Γ ⊢ n : Scalar         Γ ⊢ s : String        Γ ⊢ b : Bool

Γ(x) = τ              Γ(G) = Point
--------              -------------
Γ ⊢ x : τ             Γ ⊢ G : Point
```

An unknown name is an error.

**Code.** `analyzer.rs::expr_flow`.
**Tests.** `analyzer::tests::bad_unknown_var_errors`,
`analyzer::tests::global_verify_qualified_refs_and_generators`.

#### FSC-TYP-02. Unary negation

```
Γ ⊢ e : τ     τ ∈ {Scalar, Point}
----------------------------------
Γ ⊢ -e : τ
```

Any other operand type is an error.

**Code.** `analyzer.rs::expr_flow`.
**Tests.** `analyzer::tests::imp6_unary_minus_type_check`.

#### FSC-TYP-03. Binary operator typing

| Operator | Left | Right | Result |
|---|---|---|---|
| `+`, `-` | Scalar | Scalar | Scalar |
| `+`, `-` | Point | Point | Point |
| `*` | Scalar | Scalar | Scalar |
| `*` | Scalar | Point | Point |
| `*` | Point | Scalar | Point |
| `==`, `!=` | τ | τ | Bool, where τ ∈ {Scalar, Point, Bytes, Bool} |

All other combinations are errors. `String` is not comparable and `Bytes`
supports neither arithmetic nor comparison other than `==`/`!=` with `Bytes`.

**Code.** `analyzer.rs::flow_binary`.
**Tests.** `analyzer::tests::schnorr_passes`,
`analyzer::tests::known_benign_multi_party_protocols`.

#### FSC-TYP-04. Builtin typing and arity

```
random(Scalar) : Scalar
random(Bytes)  : Bytes
inv(Scalar)    : Scalar          [argument is not a literal zero]
hash(tag, a1, ..., ak)         : Bytes
hash_scalar(tag, a1, ..., ak)  : Scalar
```

For both hash forms, `tag` is a non-empty string literal, `k ≥ 1`, and every
`ai` has type `Scalar`, `Point` or `Bytes`. A string payload, a dynamic tag, a
wrong arity, or `inv` of a literal zero is a static error. `inv(0)` at runtime
also aborts (FSC-CM-07).

`random(...)` is not a general expression. It is accepted only as the entire
right-hand side of a binding (FSC-TYP-06).

**Code.** `analyzer.rs::flow_call`, `::flow_inv`, `::flow_hash`,
`::validate_direct_random`.
**Tests.** `analyzer::tests::inv_of_zero_errors`,
`analyzer::tests::advisory5_random_wrong_arity_reports_arity_error`,
`analyzer::tests::bad_unblinded_hash_errors_and_warns`,
`analyzer::tests::imp2_inv_of_nonce_does_not_panic`.

#### FSC-TYP-05. Public bindings are strictly public

A `public` binding's right-hand side must satisfy the strict public predicate:
the type is not `Error`, the base label is `Public`, the affine nonce map is
empty, the hash-blinding set is empty, the residue nonce set is empty, there is
no secret term and there is no unblinded secret hash. Literals, hashes of public
data and `x * G` qualify. The `x * G` case is a deliberate DLog carve-out: the
result is Public regardless of `x`'s label, and a secret `x` that was not drawn
from `random(Scalar)` raises an advisory warning rather than an error. A
nonce-containing or secret-containing right-hand side otherwise requires `let`
plus a send-site rule, or `reveal`.

**Code.** `analyzer.rs::compute_binding_flow`, `::Flow`.
**Tests.** `analyzer::tests::public_rejects_affine_masked_rhs`.

#### FSC-TYP-06. Nonce bindings are direct randomness

```
e = random(Scalar)          e = random(Bytes)
-------------------         -------------------
nonce x = e  ok             nonce x = e  ok
```

A `nonce` cannot be derived, composed or annotated with a different type. Any
other right-hand side is a static error.

**Code.** `analyzer.rs::compute_nonce_flow`, `::validate_direct_random`.
**Tests.** none dedicated on the baseline. This is gap G-6.

#### FSC-TYP-07. Assertions are Bool

An `assert` in a step role block or a verify block must have type `Bool`.
`random` and qualified names are rejected inside step and role-scoped asserts;
qualified names are allowed only in role-less verify blocks. A non-`Bool` assert
is a static error.

**Code.** `analyzer.rs::check_local_assert`, `::check_global_assert`.
**Tests.** `analyzer::tests::schnorr_passes`,
`analyzer::tests::advisory2_local_verify_preserves_dlog_warning_suppression`.

### 4.3 Knowledge labels

Every binding and expression carries a static label. This document formalizes
the base label and the consumer predicates for the nonce bookkeeping. The full
affine/residue/hash transfer function is cited but not reproduced rule by rule
(gap G-1).

#### FSC-SEC-01. Base labels and join

Base labels are `Public`, `Secret`, `Nonce` and `Error`.

```
join(Public, Public) = Public
join(Error, _)       = Error
join(_, Error)       = Error
join(τ, σ)           = Secret        otherwise
```

A binding's base label is fixed by its kind and right-hand side: `public` is
`Public` after the strictness rule; `secret` is `Secret`; `nonce` is `Nonce`;
`let` inherits the right-hand side's computed flow. A bare `random(...)` right-hand
side is special-cased: it makes `public` and `let` bindings `Public`, and `secret`
bindings `Secret`. A received value is `Public` in the receiver's scope: the wire
is public even when the value originated in a secret.

**Code.** `analyzer.rs::join_base`, `::Flow`,
`::register_receiver_binding`.
**Tests.** `analyzer::tests::bad_secret_leak_errors`,
`analyzer::tests::new4_public_resend_different_reveal_mode_allowed`.

### 4.4 Reveal discipline and nonce lifecycle

Let `D(e)` be the set of nonce identifiers that `e` depends on, `A(e)` its
affine nonce map, `H(e)` its hash-blinding set and `Res(e)` its residue nonce set.
`e` is *affine-masked on n* when `τ(e) ≠ Error`, `β(e) ≠ Error`,
`A(e) = {n ↦ c}` with `|c| = 1`, `n ∉ Res(e)`, `H(e) = ∅` and `e` contains a
secret term. `e` is *hash-masked on N* when `τ(e) ≠ Error`, `β(e) ≠ Error`,
`H(e) = N ≠ ∅`, `A(e) = ∅` and `e` contains a secret term.

#### FSC-SEC-02. Reveal is required for Secret and Nonce sends

```
β(e) = Nonce  ∨  (β(e) = Secret ∧ e unmasked)
---------------------------------------------
send A -> B: e  error
```

An unmasked binding whose base label is `Secret`, or any binding whose base
label is `Nonce`, cannot be sent without `reveal`. Affine-masked and hash-masked
values may be sent without reveal; their nonce transitions are FSC-SEC-03. Public
values may be sent freely. Marking an already-public or masked value as reveal is
a warning, not an error.

**Code.** `analyzer.rs::process_send_var`.
**Tests.** `analyzer::tests::bad_secret_leak_errors`,
`analyzer::tests::imp3_hash_of_nonce_without_secret_reveal_errors`.

#### FSC-SEC-03. Nonce lifecycle

Each nonce has one of four states:

```
Unused
HashBlinded { commitment: BindingId, committed_secrets: Set<BindingId> }
LinearlyConsumed { binding: BindingId }
Revealed
```

The transitions available at a send are:

| Trigger | From | To | Condition |
|---|---|---|---|
| send affine-masked value on `n` | `Unused` | `LinearlyConsumed(b)` | first consumption by binding `b` |
| send affine-masked value on `n` | `LinearlyConsumed(b)` | `LinearlyConsumed(b)` | same binding `b`; otherwise error |
| send hash-masked value with direct nonce `n` | `Unused` | `HashBlinded(b, S)` | commitment binding `b`, committed set `S` |
| send hash-masked value with direct nonce `n` | `HashBlinded(b, S)` | unchanged | same `b`; otherwise error |
| `reveal` a direct nonce | `Unused` | `Revealed` | |
| `reveal` a direct nonce | `HashBlinded(b, S)` | `Revealed` | residual check passes |
| `reveal` a direct nonce | `Revealed` | `Revealed` | idempotent |
| `reveal` a direct nonce | `LinearlyConsumed` | error | key-recovery risk |

A `LinearlyConsumed` nonce can never be revealed or blinded. A `Revealed` nonce
can never be consumed or blinded. A nonce blinded in one commitment cannot be
blinded in a different commitment.

The residual check for revealing a hash-blinded nonce requires that no other
nonce in the same commitment is `Unused` or `LinearlyConsumed`.

**Code.** `analyzer.rs::NonceState`, `::compute_nonce_flow`,
`::process_send_var`.
**Tests.** `analyzer::tests::new1_hash_with_linearly_consumed_direct_nonce_errors`,
`analyzer::tests::new1_hash_with_residual_nonce_reveal_errors`,
`analyzer::tests::imp1_transitive_cancellation_errors`.

#### FSC-SEC-04. Secret reveal dependencies

Revealing a value whose base label is `Secret` and which is neither
affine-masked nor hash-masked requires every nonce in its dependency set to be
`Revealed`, or `HashBlinded` in a commitment with no other `Unused` or
`LinearlyConsumed` nonce. An `Unused` or `LinearlyConsumed` dependency blocks the
reveal.

```
reveal A -> B: e    ∀n ∈ D(e). state(n) = Revealed
                    ∨ (state(n) = HashBlinded(b, S) ∧ no residual U/L in b)
--------------------------------------------------------------------------
ok
```

The fallback branch (a flow that is neither strictly public, affine-masked,
hash-masked, `Nonce` nor `Error`) requires every dependency to be `Revealed` or
`HashBlinded`; an `Unused` or `LinearlyConsumed` dependency blocks it, and the
residual check is not applied on this branch.

**Code.** `analyzer.rs::process_send_var`.
**Tests.** `analyzer::tests::imp1_secret_bound_nonce_reveal_errors`,
`analyzer::tests::imp2_inv_of_nonce_reveal_errors`,
`analyzer::tests::imp3_hash_of_nonce_without_secret_reveal_errors`.

#### FSC-SEC-05. Hash-masked commitments

A hash of a direct `nonce` argument with a secret payload is hash-masked: it has
no affine coefficient, records the blinding nonces in `H`, and records the
secret bindings reachable from its payload in `committed_secrets`. A hash with
secret payload but no direct nonce is unblinded: it carries
`has_unblinded_secret_hash` and produces an advisory warning when sent.

**Code.** `analyzer.rs::flow_hash`, `::finish`.
**Tests.** `analyzer::tests::imp4_compound_secret_hash_masks`,
`analyzer::tests::new2_recursive_committed_secrets_warnings`,
`analyzer::tests::advisory4_partial_reveal_of_derived_commitment_still_warns`.

#### FSC-SEC-06. Re-send reveal-mode consistency

Re-sending the same binding to the same receiver is idempotent. If the value is
an unmasked `Secret` or `Nonce`, the second send must use the same reveal mode as
the first. Public and masked values may flip mode; a redundant reveal produces a
warning.

**Code.** `analyzer.rs::process_send_var`.
**Tests.** `analyzer::tests::advisory1_secret_resend_still_requires_matching_reveal_mode_and_nonce_stays_consumed`,
`analyzer::tests::new4_public_resend_different_reveal_mode_allowed`.

## 5. Concrete machine

The runtime is a single-session interpreter used by `milkybar run`. It has no
attacker and no symbolic state. `milkybar attack` uses a separate multi-session
symbolic machine; that machine is covered only by the verdict obligations in §6.

### FSC-CM-01. Machine state and initial values

```
Val = Scalar | Point | Bytes | Bool | String
Env = Var ⇀ Val
State = (Γ, ρ, W, C)
  Γ : Generator ⇀ Point
  ρ : Role ⇀ Env
  W : List<WireMessage>
  C : List<Check>
```

Initialization:

1. For every `group G = Ristretto255;`, `Γ(G) = generator_point(index, G)`. The
   first declared group is the Ristretto255 basepoint `B`. Each later group is a
   distinct point derived by SHA-512 hash-to-group over a fixed domain prefix,
   the declaration index, the curve name and the generator name. Consequently
   `G ≠ H` for distinct declarations with overwhelming probability, and the
   discrete logs of the derived points are unknown.
2. Every declared role has `ρ(R) = ∅`.
3. A group whose curve is not `Ristretto255` aborts the run.

**Code.** `runtime.rs::run`, `::Runtime`, `::RunReport`, `::generator_point`.
**Tests.** `runtime::tests::schnorr_verifies`,
`runtime::tests::commit_reveal_verifies`,
`attack_deriv_tests::kod36_distinct_generators_are_not_aliased`.

### FSC-CM-02. Role-level initialization fixpoint

Role items are applied in declaration order to a least fixpoint. An item of role
`R` is enabled when every earlier item of `R` has been applied and:

- for `knows Q.v`, `v ∈ dom(ρ(Q))`;
- for a binding `b = e`, `fv(e) ⊆ dom(ρ(R)) ∪ dom(Γ)`.

Applying a `knows` import copies the owner's current value into `ρ(R)`. Applying
a binding evaluates its right-hand side in `ρ(R)` plus `Γ`, checks its annotation
if present (FSC-CM-03), and inserts the result.

If a full pass applies no item while items remain, the run aborts with a circular
or unresolved role-level dependency error.

**Code.** `runtime.rs::init_roles`.
**Tests.** `runtime::tests::knows_resolved_independent_of_role_order`,
`runtime::tests::schnorr_verifies`.

### FSC-CM-03. Role-block bindings and assertions

A role block runs its statements in source order.

```
Σ = (Γ, ρ, W, C)     v = eval(ρ(R), e)     [annotation τ absent or τ = type(v)]
---------------------------------------------------------------------------- (CM-BIND)
Σ → (Γ, ρ[R := ρ(R){x ↦ v}], W, C)

Σ = (Γ, ρ, W, C)     eval(ρ(R), e) = Bool(b)     [S is the enclosing step]
-------------------------------------------------------- (CM-ASSERT)
Σ → (Γ, ρ, W, C ⧺ ⟨S::R, b⟩)
```

A binding with a mismatched annotation aborts the run. An assert records its
result with scope `<step-name>::<role>`; a false result does not abort later
statements. A non-`Bool` assert aborts.

**Code.** `runtime.rs::bind`, `::eval_assert`.
**Tests.** `runtime::tests::schnorr_verifies`,
`runtime::tests::commit_reveal_verifies`.

### FSC-CM-04. Send transition

For `(reveal)? A -> B : x1, ..., xk;` in step `S`, each `xi` is processed in
order. Let `F` be the run's set of injected faults.

```
v = ρ(A)(xi)                          [required; unbound aborts]
d = corrupt(v)     if Tamper(xi) ∈ F
d = ⊥              if Drop(xi) ∈ F
d = v              otherwise
ρ(B)(xi) := d      if d ≠ ⊥ and B is declared
W := W ⧺ ⟨S, A, B, xi, reveal?, v, d⟩
```

A present delivery overwrites any existing binding of the same name in the
receiver environment. An absent delivery installs nothing; a later read fails
with an unbound-name error (FSC-CM-07). The reveal flag is recorded on the wire
and has no runtime effect.

**Code.** `runtime.rs::send`, `::WireMessage`.
**Tests.** `runtime::tests::schnorr_verifies`,
`runtime::tests::diffie_hellman_agrees`.

### FSC-CM-05. Fault injection

Faults are external to the protocol language and are applied by `run` flags. A
tamper fault applies to every message carrying the named variable:

| Value | Tampered result |
|---|---|
| `Scalar(s)` | `Scalar(s + 1)` in the scalar field |
| `Point(p)` | `Point(p + B)` |
| `Bytes(b)` | first byte XOR `0x01`; if `b` is empty, `Bytes([0x01])` |
| `Bool(b)` | `Bool(¬b)` |
| `String(s)` | `String(s + "!")` |

A drop fault withholds every delivery of the named variable.

**Code.** `runtime.rs::corrupt`, `::send`.
**Tests.** `runtime::tests::schnorr_tampered_response_fails`,
`runtime::tests::schnorr_tampered_commit_fails`,
`runtime::tests::commit_reveal_tampered_opening_fails`,
`runtime::tests::diffie_hellman_mitm_disagrees`,
`runtime::tests::schnorr_dropped_message_errors`.

### FSC-CM-06. Verify transition

After the last step, every verify block runs in declaration order.

- `verify R { a1; ...; ak; }` evaluates each `ai` in `ρ(R)`.
- `verify { a1; ...; ak; }` evaluates each `ai` with bare names resolving only
  in `Γ` and qualified names resolving in the named role's environment.
- Each assert must evaluate to `Bool`. The run appends a check with scope
  `verify R` or `verify`.

The runtime does not compute a role acceptance set; it only records checks. The
attack machine's acceptance rule is FSC-VER-01.

**Code.** `runtime.rs::run`, `::eval_assert`.
**Tests.** `runtime::tests::schnorr_verifies`,
`runtime::tests::diffie_hellman_agrees`.

### FSC-CM-07. Abort and check failure

The following abort the whole run with an error:

- an unbound name;
- a runtime type mismatch, including a binding annotation mismatch;
- `inv(0)`;
- a non-`Bool` assert;
- an unsupported curve;
- an unresolved or circular role-level dependency.

A false assert does not abort. It is recorded with `passed = false`, later
statements and steps still run, and `all_passed` becomes false. The `run`
command refuses a protocol with error-severity static diagnostics unless
`--unchecked` is passed.

**Code.** `runtime.rs::unwrap_fatal`, `::fatal`,
`crates/milkybar-cli/src/main.rs::run_cmd`.
**Tests.** `runtime::tests::schnorr_dropped_message_errors`,
`expand::tests::unused_parameter_is_still_evaluated_and_type_checked`.

### FSC-CM-08. Observation report

```
RunReport = (W, C, ρ)
```

`W` is the wire log in execution order, one entry per sent variable. `C` is the
check log in execution order: step role-block asserts first, then verify asserts.
`ρ` is the final environment of every role. `all_passed` is true exactly when
every check in `C` has `passed = true`.

**Code.** `runtime.rs::RunReport`, `::CheckResult`.
**Tests.** `runtime::tests::schnorr_verifies`,
`runtime::tests::diffie_hellman_agrees`.

## 6. Verdict obligations

This section states what each verdict is allowed to claim. It does not formalize
how the engine computes the claim; see BND-01 for that boundary. The obligations
are normative for the attack engine and are the part a reviewer should check
when a verdict changes.

### FSC-VER-01. Verdict domain, attack-machine abort, and acceptance

Every declared goal receives exactly one verdict from:

```
Holds | Attack | Unknown | Unsupported | Vacuous
```

The attack machine's abort is per role and per session, not the concrete
runtime's whole-run abort:

- A role `R` aborts in session `s` when a binding in one of its role blocks
  evaluates to an unbound name, or when a step `assert` evaluates to anything
  other than `Bool(true)` (including an unbound evaluation). The current role
  block stops and later role blocks for `R` in `s` are skipped. A send from an
  aborted `R` is handled by the aborted-sender path.
- A fatal symbolic error (for example an ill-typed symbolic operation) aborts
  the whole attack call; no verdict is produced.
- A false or unbound assert in a `verify R` block does not abort `R`; it fails
  acceptance below.

A role `R` accepts in simulated session `s` exactly when:

1. at least one `verify R` block exists in the protocol;
2. `R` did not abort in `s`; and
3. every assert in every `verify R` block evaluates to `true` in `s`.

A false step assert makes `R` aborted, so `Acc(s, R)` is false even when every
`verify R` assert would pass. Step asserts in other roles and role-less verify
blocks do not affect `Acc(s, R)`.

**Code.** `attack.rs::Verdict`, `::simulate`.
**Tests.** `attack::tests::schnorr_secrecy_and_soundness_hold`,
`attack_deriv_tests::r4_aborted_sender_still_delivers_attacker_values`,
`attack_deriv_tests::a_step_level_assert_is_out_of_fragment`,
`attack_deriv_tests::kod36_distinct_generators_are_not_aliased`.

There is no dedicated test for the false-step-assert exclusion itself on the
baseline; see gap G-10.

### FSC-VER-02. Holds is bounded-search evidence

`Holds` carries only this claim: no attack was found by the procedures that ran,
within the printed bounds. Its side conditions depend on the goal kind:

- **`secrecy`:** the strategy menu was exhaustive, no product-closure cut and no
  secrecy constant-delivery cap cut applies to the goal, the closure is
  complete, and no target was derived.
- **`agreement`:** the strategy menu was exhaustive and every examined
  configuration found no violation under FSC-VER-04. A cut in the best-effort
  derivation search is a note only and does not block `Holds`.
- **`soundness`:** the soundness gate passed and the extractor derived the
  witness with concrete confirmation. Soundness uses its own two-session rewind
  check, so menu sampling, the session count and the menu budget do not enter
  this condition.

`Holds` does **not** assert the absence of all attacks. A strategy outside the
menu, or a derivation-search miss, can leave `Holds` standing. This is the
existing limit recorded in `SPEC.md` §Limits and is not a defect this document
introduces.

**Code.** `attack.rs::attack`, `::analyze_soundness`.
**Tests.** `attack::tests::schnorr_secrecy_and_soundness_hold`,
`attack::tests::a_cut_product_closure_downgrades_holds_to_unknown`,
`attack_deriv_tests::b4_out_of_fragment_and_budget_cuts_keep_menu_verdict`,
`attack_deriv_tests::kod33_bound_challenge_still_holds`.

### FSC-VER-03. Attack for secrecy

`Attack` for `secrecy R.v` requires all of:

1. a target value for `R.v` in the simulated run;
2. the target is derivable in the attacker knowledge closure;
3. `explain` returns a derivation and the concrete confirmation succeeds;
4. the trace is the trace of the simulated run that produced the knowledge.

If the symbolic check says derivable but the concrete confirmation fails, or no
derivation can be confirmed, the verdict must be `Unknown`, never `Attack`.

**Code.** `attack.rs::check_secrecy`, `::build_knowledge_with_budget`.
**Tests.** `attack::tests::nonce_reuse_leaks_key`,
`attack::tests::mask_cancellation_leaks_key`,
`attack_deriv_tests::b6_rejected_derivation_is_not_reported_as_confirmed`.

### FSC-VER-04. Attack for agreement

`Attack` for `agreement V accepts with P on {v1, ..., vk}` requires a concrete
simulated configuration and a session in which:

1. `Acc(s, V)` holds;
2. for a non-injective goal, no peer session `p` satisfies
   `∀i. value(V, vi, s) = value(P, vi, p)`;
3. for an injective goal, there is no injective assignment from the accepting
   `V` sessions to peer sessions that preserves all listed values.

A derivation-search attack is reported only after replaying the derived
deliveries on the target session and re-checking that the target session accepts
and violates agreement. A failed replay is recorded as an internal stop and
does not produce `Attack`.

**Code.** `attack.rs::check_agreement`, `::agreement_violated_target`.
**Tests.** `attack::tests::unbound_acceptance_breaks_agreement`,
`attack::tests::schnorr_agreement_attack_names_a_derivation`,
`attack_deriv_tests::r4_b1_injective_target_confirmation_branches`.

### FSC-VER-05. Attack for soundness

The soundness path first classifies the proof structure with a gate:

```
SoundnessGate =
    Pass
  | VacuousVerify
  | ChallengeNotBoundToCommitment
  | CommitmentUnknown
  | StatementNotBound
  | ChallengeUnreadable
  | ConstantChallenge
```

`Attack` is produced by one of two paths.

**(A) Gate failure.** When the gate is not `Pass`, the engine attempts to forge a
concrete accepting transcript that does not need the witness. `Attack` requires
that forged transcript and its confirmation. If no forger succeeds, the verdict
is `Unknown`. A gate failure never yields `Holds`.

**(B) Gate pass.** When the gate is `Pass`, `Attack` asserts that the rewind
extractor found no derivation of the witness:

1. the first session is accepted by `V`;
2. the run has two sessions that share `P`'s `random(...)` draws, and every
   delivery to `P` in the second session is attacker-chosen;
3. `w` is not derivable from the two sessions' values;
4. the extractor's closure is complete, so the non-derivability is not a budget
   artifact.

On path B the code does not check that the second session is accepted by `V`,
and it does not check that the attacker-chosen challenge differs from the first.
The printed summary's "two accepting transcripts that ... differ in its
challenge" is stronger than the checked condition; see gap G-8. If the closure is
truncated, or the honest run is not accepted, the verdict is `Unknown`, never
`Attack`.

**Code.** `attack.rs::attack`, `::analyze_soundness`, `::forge_soundness`,
`::SoundnessGate`.
**Tests.** `attack_deriv_tests::kod33_vacuous_verify_is_attack`,
`attack_deriv_tests::kod33_wrapped_challenge_is_read_as_a_weak_challenge`,
`attack_deriv_tests::kod33_bound_challenge_still_holds`,
`attack::tests::proof_without_challenge_is_not_sound`,
`attack::tests::schnorr_secrecy_and_soundness_hold`.

### FSC-VER-06. Unknown

`Unknown` is the required verdict when any of the following holds.

For menu-decided goals (`secrecy`, `agreement`):

1. the strategy menu was sampled because the configuration product exceeded the
   budget;
2. for `secrecy`, the product closure or secrecy constant-delivery pass for the
   goal was cut, or symbolic derivability was not confirmed against concrete
   values, or no derivation was available.

For `soundness` (which does not use the menu):

3. the soundness gate declined and no forger confirmed an attack;
4. the honest first session was not accepted, there was no extractor target, the
   extractor closure was truncated, or symbolic derivability failed concrete
   confirmation or had no derivation to confirm.

`Unknown` is never treated as `Holds` by the command. The product-closure cut is
tracked per goal. The secrecy constant-delivery pass has a single shared cap
(`min(--budget, 512)` deliveries), so hitting it can leave several unresolved
secrecy goals `Unknown` together; that is a shared resource, not a per-goal
independence claim. Soundness is unaffected by the menu budget, the configured
session count and the network mode.

**Code.** `attack.rs::attack`.
**Tests.** `attack_deriv_tests::b12_verifier_feedback_never_reports_holds`,
`attack::tests::a_cut_product_closure_downgrades_holds_to_unknown`,
`attack_deriv_tests::r4_b3_budget_cuts_are_notes_and_do_not_weaken_main`.

### FSC-VER-07. Unsupported and Vacuous

`Unsupported` is emitted for `zero_knowledge` and `never` goals before any
search. For `zero_knowledge` this precedence is independent of a corrupted
owner.

`Vacuous` is emitted for:

- `secrecy R.v` when `R` is corrupted;
- `agreement` when either participant is corrupted;
- `soundness` when the verifier is corrupted.

A vacuous or unsupported goal is not searched.

**Code.** `attack.rs::attack`, `::Verdict`.
**Tests.** `attack::tests::corrupted_owner_makes_secrecy_vacuous`,
`design/spec-conformance.sh` (zero_knowledge is UNSUPPORTED).

### FSC-VER-08. Command exit status

Status has two stages.

Before evaluation:

```
exit 1     on missing arguments, a file-read failure, or a lex/parse error
exit 2     on an attack input/setup error: unknown role, unknown goal variable,
           missing required verify block, or a bad attack flag
```

After evaluation, with a report in hand:

```
exit 1     iff some goal has verdict Attack
exit 0     iff every goal has Holds, Unknown, Unsupported or Vacuous
```

`Unknown` does not fail the command. Static-analyzer errors do not block `attack`
and do not change this status; they only produce a note. The printed text of a
verdict is not part of this rule (BND-07).

**Code.** `crates/milkybar-cli/src/main.rs::main`, `::attack_cmd`,
`crates/milkybar-core/src/attack.rs::attack`.
**Tests.** `scripts/check-examples.sh`, `design/spec-conformance.sh`.

### FSC-VER-09. Threat model parameters

```
threat {
  sessions R = n;
  network active | passive;
  corrupt R;
  leak R.v after step S;
}
```

- The session count is `max(1, max{n})` over all `sessions` entries; each `n` is
  an integer from 1 to 8 and the default is 1. Every role runs in every session
  of the menu. Soundness always runs two sessions, independent of this count.
  There is no per-role session count.
- The network mode defaults to `active`. `passive` restricts each strategy-menu
  slot to honest delivery and skips the secrecy constant-delivery pass; `active`
  permits the menu, whose exact shape is BND-01. The soundness rewind check uses
  its own two-session delivery set and is not constrained by the network mode.
  `corrupt` and `leak` default to empty.
- `corrupt R` makes every role-level and per-session value of `R` attacker-known,
  and makes the `secrecy`, `agreement` and `soundness` goals listed in
  FSC-VER-07 vacuous.
- `leak R.v` makes `v` attacker-known. The optional `after step S` is parsed but
  has no temporal effect on the baseline: the value is known in every session from
  the start. This is gap G-9.
- `goal secrecy R.v forward` additionally makes every role-level binding of every
  role attacker-known. It does not expose step-level bindings.

**Code.** `attack.rs::attack`, `::build_knowledge_with_budget`,
`::options_for`, `crates/milkybar-core/src/ast.rs::LeakDecl`.
**Tests.** `attack::tests::goals_syntax_roundtrips_through_parser`,
`attack::tests::corrupted_owner_makes_secrecy_vacuous`,
`design/spec-conformance.sh`.

## 7. Boundaries

These are regions this specification deliberately does not formalize. They are
not gaps in the implementation; they are limits on what this document claims.

| ID | Boundary | Authority / anchor |
|---|---|---|
| FSC-BND-01 | Symbolic value representation, scalar product closure, strategy menu, derivation search, soundness gate and forger, work accounting and closure caps. This document states verdict obligations only. | `SPEC.md` §Attack Semantics and §Closure caps; `attack.rs::in_fragment`, `::MAX_ATTACK_WORK`, `::SoundnessGate` |
| FSC-BND-02 | Cryptographic assumptions: discrete-log hardness, hash behaviour, Ristretto255, SHA-256/SHA-512 and OS randomness, including the hash-to-group derivation of later generators. No hardness or random-oracle result is proved here. | `SPEC.md` §Values and Primitives; `runtime.rs::hash_values`, `::generator_point` |
| FSC-BND-03 | Gas, traps, memory/stack profiles and the `vm-isa-1` machine. The VM is a separate reference implementation, not wired into the verdict path. | `design/vm-isa-spec.md`; `milkybar-vm/src/profile.rs::Profile`, `outcome.rs::Outcome` |
| FSC-BND-04 | Benchmarks, corpus acceptance, ProVerif cross-checks and conformance vectors. These are empirical results about particular runs, not semantic rules. | `design/conformance-tiers.md`, `conformance/README.md`, `scripts/check-conformance.sh` |
| FSC-BND-05 | The zero-knowledge checker. `Simulatable` is a finite shape/replay/statistical check, not a proof. It is not reachable from the CLI on the baseline; `zero_knowledge` goals are `Unsupported`. | `zk.rs::check_zero_knowledge`, `::ZkVerdict`; `SPEC.md` |
| FSC-BND-06 | `fn` macro expansion: substitution, hygiene, capture avoidance, recursion rejection and expansion bounds. This specification starts from the expanded AST. | `expand.rs::expand`; `SPEC.md` §Protocol-Scoped fn Macros |
| FSC-BND-07 | Diagnostic messages, note text, printed verdict wording, and the VM instruction set, gas schedule and artifact format. None is changed by this document. | `span.rs::Diagnostic`; `design/vm-isa-spec.md` |

## 8. Upkeep contract

### 8.1 When a rule must change

A pull request changes *covered semantics* when it changes any behavior named by
a `covered` or `traced` rule: parser acceptance, analyzer diagnostics that gate
`check`, typing, labels, reveal or nonce rules, runtime transitions, observation
fields, verdict side conditions or exit status.

Such a PR must, in the same PR:

1. update the affected rule statement in this document;
2. update its entry in [`rules.json`](rules.json), including code and test
   anchors;
3. add or update a test anchor that exercises the changed behavior, or record a
   deferred gap under 8.3;
4. keep the rule ID unchanged. IDs are never renumbered for a semantic edit.

A PR that only changes diagnostics wording, documentation, formatting, an
uncited private helper, or a boundary region does not change covered semantics.
A review that cannot decide whether a change is covered must treat it as covered.

### 8.2 Versioning and rule IDs

The spec version is `fsc-MAJOR.MINOR.PATCH` and appears in three places:
`formal/README.md`, the header of this document, and `rules.json`
(`spec_version`). The checker fails if they differ.

- `MAJOR`: a rule is removed, renumbered, or its obligation is weakened.
- `MINOR`: a rule or family is added, or an obligation is strengthened.
- `PATCH`: anchors, tests, wording or formatting change without changing a rule.

Adding or correcting a test anchor, or changing a rule from `traced` to `covered`
because a new test exercises an unchanged statement, is PATCH. A test-anchor edit
does not require a rule-statement change and does not trigger a minor bump.

Rule IDs are `FSC-<FAMILY>-<NN>`. They are stable across versions. A retired rule
stays in the registry with `"status": "retired"` and `"retired_in": "<version>"`
so that old review comments and PR references still resolve. Retired IDs are
never reused. The baseline for this document is
`17c1a76395c36e3caa73b568c9049bd5ed30c808`.

### 8.3 Deferred gaps

If a covered change cannot update a rule in the same PR, the PR must add an entry
to `deferred_gaps`:

```json
{
  "rule": "FSC-SEC-03",
  "reason": "one sentence on what is not yet reflected",
  "pr": "owner/repo#123",
  "reviewed_by": "reviewer who accepted the deferral"
}
```

The gap is part of the registry, not a comment in the PR. It must be closed or
carried forward by the next PR that touches the rule. The checker accepts an
entry only when the rule exists and the fields are non-empty. This document does
not ship any deferred gap at `fsc-1.0.0`.

### 8.4 Consistency check

```
python3 formal/check-rules.py
```

The check is local and has no network access. It verifies:

- `rules.json` parses and every rule ID is unique and well-formed;
- the version agrees across `README.md`, this document and `rules.json`;
- every rule in the registry appears in this document, and every rule ID in this
  document appears in the registry;
- every `covered` and `traced` rule has at least one code anchor, and every
  `covered` rule has at least one test anchor;
- every cited path exists; every code symbol and unit-test name is present in the
  cited file;
- every `deferred_gaps` entry names an existing rule and has non-empty fields;
- no rule is marked `retired` while still normative in this document.

It reads the spec files and checks anchors; it does not build, run or inspect the
semantics of the engine. It is not wired into CI: adding it to a workflow is a
CI change owned elsewhere. The check is useful as a pre-review step and can be
run by any reviewer with Python 3.

## 9. Coverage, gaps, and next formalizations

Status counts on the baseline are 40 `covered`, 4 `traced`, and 7 `boundary`
rules out of 51. `covered` means at least one cited test exercises the rule; it
does not mean every branch has a negative test.

### 9.1 Recorded gaps

| ID | Gap | Consequence | Next step |
|---|---|---|---|
| G-1 | The `Flow` algebra (affine map, residue set, hash-blinding set, secret-term flag) is cited but not derived rule by rule. The consumer predicates in FSC-SEC-03/04 are formalized; the transfer functions in `flow_binary`, `flow_hash` and `compute_binding_flow` are not. | A reviewer cannot check nonce-dependency completeness from this document alone. | Formalize `Flow` as a labeled algebra with a rule per operator and per binding kind; add negative tests for cancellation and residual cases. |
| G-2 | The engine's symbolic closure and search are unformalized (BND-01). | The verdict obligations are claims about the engine's outputs, not theorems about a model. | Define an abstract knowledge closure and menu relation, then prove FSC-VER-02..06 relative to it. |
| G-3 | The VM is outside the fragment (BND-03). | No small-step semantics for `vm-isa-1` here; `design/vm-isa-spec.md` is the normative text. | Formalize the VM separately, with gas and trap rules, and link the two documents. |
| G-4 | The zero-knowledge checker is outside the fragment (BND-05). | `Simulatable` remains a bounded empirical check, not a verdict with a formal obligation here. | Define the sigma-protocol shape and simulator obligations, then connect or reject the CLI path explicitly. |
| G-5 | `fn` macro expansion is outside the fragment (BND-06). | Rules for hygienic substitution and expansion bounds are absent. | Add a separate expansion calculus and a preservation argument for the expanded AST. |
| G-6 | Several negative paths have no dedicated test: reserved names (FSC-WF-01), send endpoint restrictions (FSC-WF-04), knows restrictions (FSC-WF-06), nonce direct randomness (FSC-TYP-06). | The rules are code-traced, not test-traced on the baseline. | Add focused analyzer tests; each test becomes a registry anchor without a spec version bump if the rule statement is unchanged. |
| G-7 | No mechanization. | The rules are pen-and-paper. | Encode CM and the verdict obligations in a proof assistant or a property-based executable model. |
| G-8 | On the gate-pass soundness path, the `Attack` check verifies the first session's acceptance but not the second session's acceptance, and it does not check that its attacker-chosen challenge differs from the first (FSC-VER-05). | The printed summary claims two accepting transcripts with different challenges; the checked condition is weaker. Collision probability is about `1/|F|`, but the claim should not be read as checked. | Decide whether to check both sessions and challenge distinctness, or weaken the printed summary in a separate owner-approved change. This document does not change either. |
| G-9 | `threat { leak R.v after step S; }` parses the step qualifier but the attack engine exposes `v` from the start. The qualifier has no temporal effect (FSC-VER-09). | A leak is stronger than the source text suggests; a goal can be `Attack` earlier than the written timing intends. | Enforce the timing or reject/validate the qualifier in a separate change; this document records the current behavior only. |
| G-10 | The false-step-assert exclusion in FSC-VER-01 has no dedicated acceptance test on the baseline; the cited tests cover abort handling and step asserts as an out-of-fragment construct. | That subcase of FSC-VER-01 is code-traced, not test-traced. | Add a test with a false step assert and a passing `verify` block, expecting the role not to accept. |

### 9.2 Rule families to formalize next

In dependency order:

1. **`Flow` algebra and nonce dependencies (G-1).** Highest value: the reveal
   discipline is the analyzer's main security judgment and the current rules stop
   at its consumer side.
2. **Attacker knowledge closure and configuration menu (G-2).** Needed before the
   verdict obligations can become theorems rather than checks on engine output.
3. **VM core semantics (G-3).** Separate from this document; useful only once a
   consumer depends on VM outcomes.
4. **`fn` expansion (G-5).** Needed before the covered fragment can include any
   protocol that uses helper macros.
5. **Zero-knowledge checker (G-4).** Lowest priority for the core because it is
   not on the CLI path.
6. **Threat timing and soundness evidence (G-8, G-9).** Decide whether `after
   step` is enforced and whether soundness checks both sessions and challenge
   distinctness before its summary is treated as a checked obligation.

Each of these is a proposal for future work, not a description of implemented
behavior.

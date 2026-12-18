# Milkybar Formal Semantic Core

| | |
|---|---|
| Spec version | `fsc-1.2.0` |
| Baseline | `main` at `9c4c34052d114a410c795568c7cea13ee7c8d564` |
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
§7 and the known gaps are listed in §12. A rule marked `covered` has a code anchor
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

- the surface grammar of `protocol`, `group`, `role`, `step`, `verify`, `threat`,
  `goal` and `fn` declarations, with protocol-scoped `fn` macros validated and
  expanded before analysis (§10);
- static name resolution, expression typing, binding labels, the `public`
  strictness rule, the reveal discipline and the nonce lifecycle;
- the concrete runtime state, role-level initialization, step transitions, send
  transitions, fault injection, verification and the observation report;
- the obligation carried by each of the five verdicts and the attack command's
  exit status;
- the separate `milkybar-vm` `vm-isa-1` verifier and execution contract,
  including `REVERT` versus `TRAP` and resource exhaustion mapping to `UNKNOWN`
  (§9), and the `milkybar-lower` lowering contract for scalars, flat scalar
  arrays, `bytes` values, aggregate calls and the entry aggregate ABI (§11).
  Neither the VM nor the lowering crate is wired into the attack verdict path on
  the baseline.

### 1.2 Non-claims

This document does not claim that the implementation is correct, that the rules
are complete for all programs, that `HOLDS` is a security proof, or that any
cryptographic primitive is secure. It does not audit the engine, the compiler,
the VM, the corpus or the CI. It is not a mechanized proof; nothing here has been
checked by a proof assistant. Compiled Keccak-256 acceptance results are
empirical evidence at a recorded head and VM profile (BND-04), not a proof of
lowering correctness or of compiled/interpreter equivalence.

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
     | "fn" ...        (FSC-FN-01)
```

`fn` declarations parse and are removed by expansion before checking. Section 10
formalizes declaration validation and call-by-value expansion; the preservation
proof remains out of scope (BND-06).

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
under the side conditions below. Where a printed summary names bounds, the claim
is limited to those bounds; soundness prints no bounds and rests on its side
conditions. The side conditions depend on the goal kind:

- **`secrecy`:** the strategy menu was exhaustive, no scalar product-closure
  cut and no secrecy constant-delivery cap cut applies to the goal, the affine
  closure can be shown complete for the goal (no fragment gap: target degree is
  at most 2 in attacker-unknown values, every observed scalar row reduces to
  degree at most 1, and no row is the target times another observed row), the
  closure is complete, and no target was derived.
- **`agreement`:** the strategy menu was exhaustive, the agreement coverage
  predicate finds no gap, and every examined configuration found no violation
  under FSC-VER-04. The predicate reports a gap when any of:
  - an agreement tuple variable is a plain binding copy of a received wire that
    the delivery menu cannot move to another wire;
  - an agreement tuple value delivered on a wire is a `hash` or `hash_scalar`
    tag over values the predicate finds attacker-computable from wire values,
    generators and public bindings, which the menu cannot synthesise on that
    wire;
  - an agreement tuple value delivered on a wire is an `inv` call over values
    the predicate finds attacker-computable from wire values, generators and
    public bindings, which the menu cannot synthesise on that wire;
  - two wire-delivered tags from distinct roles, at least one an agreement
    tuple variable, share a hash label and have the same payload arity with no
    argument position where two string, integer or boolean literals differ or
    two role-qualified bindings differ, so the menu cannot copy a tag between
    roles (reflection); or
  - an agreement tuple value is a hash tag and the verifier's acceptance asserts
    reference, directly or through bindings, a public value owned by another
    role, delivered on a wire to the verifier and not trusted with `knows`
    (unknown key share).
  A cut in the best-effort derivation search is a note only and does not block
  `Holds`.
- **`soundness`:** the soundness gate passed, the two-session facts hold (both
  the honest first session and the attacker-programmed second session are
  accepted by the verifier; when the response names a nonce binding both
  sessions hold equal nonce values; the challenge is a named binding with
  different values in the two sessions), and the extractor derived the witness
  with concrete confirmation. Soundness uses its own two-session rewind check,
  so menu sampling, the session count and the menu budget do not enter this
  condition.

`Holds` does **not** assert the absence of all attacks. A strategy outside the
menu, or a derivation-search miss, can leave `Holds` standing. This is the
existing limit recorded in `SPEC.md` §Limits and is not a defect this document
introduces.

**Code.** `attack.rs::attack`, `::analyze_soundness`, `::fragment_gap`,
`::agreement_coverage_gap`, `::two_session_facts`.
**Tests.** `attack::tests::schnorr_secrecy_and_soundness_hold`,
`attack::tests::a_cut_product_closure_downgrades_holds_to_unknown`,
`attack_deriv_tests::b4_out_of_fragment_and_budget_cuts_keep_menu_verdict`,
`attack_deriv_tests::r9_b1_multi_goal_sessions_do_not_starve_soundness`,
`attack_deriv_tests::kod52_product_row_outside_the_fragment_is_unknown`,
`attack_deriv_tests::kod52_product_target_outside_the_fragment_is_unknown`,
`attack_deriv_tests::kod52_quotient_target_outside_the_fragment_is_unknown`,
`attack_deriv_tests::kod52_affine_secrecy_still_holds`,
`attack_deriv_tests::blinding_reflection_coverage_is_not_holds`,
`attack_deriv_tests::agreement_without_a_wire_copy_is_unchanged`,
`attack_deriv_tests::agreement_hash_tag_gaps_are_not_holds`,
`attack_deriv_tests::supported_agreement_holds_are_unchanged`,
`attack_deriv_tests::reflection_gate_requires_distinct_roles_and_direction_literal`,
`attack_deriv_tests::wire_computable_inv_gap_is_unknown_but_secret_inverse_holds`.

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
extractor found no derivation of the witness, after checking the facts the
printed summary claims:

1. the honest first session is accepted by `V`;
2. the attacker-programmed second session is also accepted by `V`;
3. the response binding referencing the witness is identifiable; if it names a
   nonce binding, both sessions hold equal values for that nonce; and the
   challenge must be a named binding whose values differ between the two
   sessions;
4. `w` is not derivable from the two sessions;
5. the extractor's closure is complete, so non-derivability is not a budget
   artifact.

If any of 1-3 cannot be established, or the closure is truncated, or the honest
run is not accepted, the verdict is `Unknown`, never `Attack`. When the response
names no nonce binding the nonce equality check is skipped; a challenge that is
not a named binding fails closed. On path B the summary's "two accepting
transcripts that ... differ in its challenge" is checked for the conditions in
1-3; the previous G-8 gap is resolved on the baseline (retained in §12 for
traceability).

**Code.** `attack.rs::attack`, `::analyze_soundness`, `::forge_soundness`,
`::two_session_facts`, `::SoundnessGate`.
**Tests.** `attack_deriv_tests::kod33_vacuous_verify_is_attack`,
`attack_deriv_tests::kod33_wrapped_challenge_is_read_as_a_weak_challenge`,
`attack_deriv_tests::kod33_bound_challenge_fails_closed`,
`attack_deriv_tests::kod33_interactive_challenge_fails_closed`,
`attack::tests::proof_without_challenge_is_not_sound`,
`attack::tests::schnorr_secrecy_and_soundness_hold`,
`attack_deriv_tests::r9_b1_multi_goal_sessions_do_not_starve_soundness`.

### FSC-VER-06. Unknown

`Unknown` is the required verdict when any of the following holds.

For menu-decided goals (`secrecy`, `agreement`):

1. the strategy menu was sampled because the configuration product exceeded the
   budget;
2. for `secrecy`, the product closure or secrecy constant-delivery pass for the
   goal was cut, the affine closure cannot be shown complete for the goal
   (target degree at least 3 in attacker-unknown values, an observed scalar row
   above degree 1, or a row equal to the target times another observed row), or
   symbolic derivability was not confirmed against concrete values, or no
   derivation was available;
3. for `agreement`, the agreement coverage predicate finds a gap (FSC-VER-02:
   a tuple variable is a plain binding copy of a received wire the menu cannot
   move to another wire; a wire-delivered tuple value is a `hash` or
   `hash_scalar` tag or an `inv` call over values attacker-computable from wire
   values, generators and public bindings; two wire-delivered tags from
   distinct roles, at least one an agreement tuple variable, share a hash label
   and the same payload arity with no argument position where two string,
   integer or boolean literals differ or two role-qualified bindings differ
   (reflection); or an agreement tuple value is a hash tag and the verifier's
   acceptance asserts reference, directly or through bindings, a public value
   owned by another role, delivered on a wire to the verifier and not trusted
   with `knows` (unknown key share)), and no concrete attack was found.

For `soundness` (which does not use the menu):

4. the soundness gate declined and no forger confirmed an attack;
5. the honest first session was not accepted, the attacker-programmed second
   session was not accepted, the response names no challenge binding to
   compare, a named response nonce differs between sessions, the challenge is
   not a named binding or repeats between sessions, there was no extractor target, the
   extractor closure was truncated, or symbolic derivability failed concrete
   confirmation or had no derivation to confirm.

`Unknown` is never treated as `Holds` by the command. The product-closure and
affine-fragment cuts are tracked per goal, and the agreement coverage gap is
computed per agreement goal. The secrecy constant-delivery pass has a single shared cap
(`min(--budget, 512)` deliveries), so hitting it can leave several unresolved
secrecy goals `Unknown` together; that is a shared resource, not a per-goal
independence claim. Soundness is unaffected by the menu budget, the configured
session count and the network mode.

**Code.** `attack.rs::attack`, `::fragment_gap`, `::agreement_coverage_gap`,
`::two_session_facts`.
**Tests.** `attack_deriv_tests::b12_verifier_feedback_never_reports_holds`,
`attack::tests::a_cut_product_closure_downgrades_holds_to_unknown`,
`attack_deriv_tests::r4_b3_budget_cuts_are_notes_and_do_not_weaken_main`,
`attack_deriv_tests::kod52_product_row_outside_the_fragment_is_unknown`,
`attack_deriv_tests::kod52_product_target_outside_the_fragment_is_unknown`,
`attack_deriv_tests::kod52_quotient_target_outside_the_fragment_is_unknown`,
`attack_deriv_tests::blinding_reflection_coverage_is_not_holds`,
`attack_deriv_tests::r9_b1_multi_goal_sessions_do_not_starve_soundness`,
`attack::tests::fiat_shamir_extractor_needs_programmed_oracle`,
`attack_deriv_tests::agreement_hash_tag_gaps_are_not_holds`,
`attack_deriv_tests::supported_agreement_holds_are_unchanged`,
`attack_deriv_tests::reflection_gate_requires_distinct_roles_and_direction_literal`,
`attack_deriv_tests::b7_step_level_hash_is_seen_as_nonlinear`,
`attack_deriv_tests::r2_b1_nested_hash_is_out_of_fragment`,
`attack_deriv_tests::r2_b2_prover_side_hash_or_inv_is_out_of_fragment`,
`attack_deriv_tests::wire_computable_inv_gap_is_unknown_but_secret_inverse_holds`.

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
- `leak R.v` makes `v` attacker-known from the start in the knowledge basis.
  The optional `after step S` is parsed and is not enforced as timing. In
  addition, any non-empty threat leak (including a named-step leak) makes the
  agreement derivation search out of fragment: `in_fragment` rejects the
  threat model with "the threat model leaks a value", the "derivation search
  not applied" note is recorded and the leak is never used. This is gap G-9.
- `goal secrecy R.v forward` additionally makes every role-level binding of every
  role attacker-known. It does not expose step-level bindings.

**Code.** `attack.rs::attack`, `::build_knowledge_with_budget`,
`::options_for`, `::in_fragment`, `crates/milkybar-core/src/ast.rs::LeakDecl`.
**Tests.** `attack::tests::goals_syntax_roundtrips_through_parser`,
`attack::tests::corrupted_owner_makes_secrecy_vacuous`,
`attack_deriv_tests::r2_b4_leak_after_step_is_out_of_fragment`,
`design/spec-conformance.sh`.

## 7. Boundaries

These are regions this specification deliberately does not formalize. They are
not gaps in the implementation; they are limits on what this document claims.

| ID | Boundary | Authority / anchor |
|---|---|---|
| FSC-BND-01 | Symbolic value representation, scalar product closure, strategy menu, derivation search, soundness gate and forger, work accounting and closure caps. This document states verdict obligations only. | `SPEC.md` §Attack Semantics and §Closure caps; `attack.rs::in_fragment`, `::MAX_ATTACK_WORK`, `::SoundnessGate` |
| FSC-BND-02 | Cryptographic assumptions: discrete-log hardness, hash behaviour, Ristretto255, SHA-256/SHA-512 and OS randomness, including the hash-to-group derivation of later generators. No hardness or random-oracle result is proved here. | `SPEC.md` §Values and Primitives; `runtime.rs::hash_values`, `::generator_point` |
| FSC-BND-03 | Per-opcode arithmetic and bit-level semantics, instruction encodings, the full numeric gas table, certificate replay, paged admission, operational aborts and ISA evolution. FSC-VM-01..10 cover the implemented verifier, execution, outcome, gas-formula and profile rules; the VM is not wired into the verdict path. | `design/vm-isa-spec.md`; `milkybar-vm/src/profile.rs::Profile`, `outcome.rs::Outcome` |
| FSC-BND-04 | Benchmarks, corpus acceptance, ProVerif cross-checks, conformance vectors and the compiled Keccak-256 acceptance arm (`milkybar-keccak-acceptance`: configured lowering and reference-VM execution of the pinned 256 KAT and 8 multi-block vectors at a printed head and default profile). These are empirical results about particular runs, not semantic rules, not a proof of lowering correctness or compiled/interpreter equivalence, and compiled gas is not comparable to interpreter fuel. | `design/conformance-tiers.md`, `conformance/README.md`, `scripts/check-conformance.sh`, `crates/milkybar-keccak-acceptance/README.md` |
| FSC-BND-05 | The zero-knowledge checker. `Simulatable` is a finite shape/replay/statistical check, not a proof. It is not reachable from the CLI on the baseline; `zero_knowledge` goals are `Unsupported`. | `zk.rs::check_zero_knowledge`, `::ZkVerdict`; `SPEC.md` |
| FSC-BND-06 | A preservation proof for `fn` expansion: FSC-FN-01..08 describe the implemented validation, hygiene, call-by-value expansion and cited analyzer/attack interactions, but this document does not prove that expansion preserves all labels, nonce states or attack semantics. | `expand.rs::expand`; `design/phase3-s1-fn-macro.md` |
| FSC-BND-07 | Diagnostic messages, note text, printed verdict wording, and the VM instruction set, gas schedule values and artifact format. None is changed by this document. | `span.rs::Diagnostic`; `design/vm-isa-spec.md` |
| FSC-BND-08 | Lowering outside the supported slice: structured aggregates (structs and fields, nested arrays and arrays of aggregates), `bytes` slices/concatenation/equality/indexed mutation, non-scalar aggregate constants, test drivers, a CLI surface, a compiled cost model, the Keccak path decision beyond the empirical compiled acceptance arm (BND-04), and a proof of compiled/interpreter equivalence beyond the cited differential tests. Compiled gas and memory are not a semantic oracle. | `crates/milkybar-lower/README.md`; `design/lang-subset.md` |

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
`9c4c34052d114a410c795568c7cea13ee7c8d564`.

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
not ship any deferred gap at `fsc-1.2.0`.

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
- every cited path exists; every code symbol and test name is present in the
  cited file (`unit` for tests inside `src/`, `integration` for files under
  `tests/`, `script` for shell checks);
- every `deferred_gaps` entry names an existing rule and has non-empty fields;
- no rule is marked `retired` while still normative in this document.

It reads the spec files and checks anchors; it does not build, run or inspect the
semantics of the engine. It runs in the `formal` CI job on pull requests and
pushes to `main`; the PR-only anchor-path heuristic in
`scripts/check-formal-upkeep.py` is advisory (`continue-on-error: true`) until
promoted to required. The check is useful as a pre-review step and can be run by
any reviewer with Python 3.


## 9. VM core: `vm-isa-1` verifier and execution

The `milkybar-vm` crate is the reference implementation of `vm-isa-1`. On the
baseline it is a standalone crate: it is not wired into the analyzer, runtime
or attack engine, so the rules below are the crate's contract and the ISA
specification's obligations, not a claim about existing attack verdicts.
`design/vm-isa-spec.md` remains normative for the per-opcode table, instruction
encodings and the full numeric gas schedule; the rules here cover the
implemented verifier, execution, outcome mapping, gas formulas and resource
limits.

Notation for this section: `pc` is the bytecode program counter; a frame holds a
private operand stack of 32-byte words, private linear memory and a private
return-data buffer; `L` is total live memory across all live frames. A trap is
sticky if it aborts the whole invocation and never returns to a caller.

### FSC-VM-01. Verifier inputs, container format and function table

`verify(bytes, profile, top_entry)` is the only constructor of
`VerifiedArtifact`. It rejects malformed input before any instruction executes.
The container must be 24 to `MAX_ARTIFACT_BYTES` bytes long with exact length
`24 + 16*func_count + code_len`, magic `MBVM`, `isa_version = 1`, flags zero,
`gas_schedule_id = 1`, reserved header zero, `code_len` in
`1..=MAX_CODE_BYTES` and `func_count` in `1..=MAX_FUNC_COUNT`. Each function
table entry has reserved field zero, `entry_pc < code_len`, function 0 at
`entry_pc = 0`, strictly increasing `entry_pc` values, `entry_pc` on an
instruction boundary, and `nargs`, `nrets` and `declared_max_stack` no greater
than the profile's `stack_words_per_frame`. When `top_entry` is supplied it must
be in range and declare `nrets = 0`.

**Code.** `crates/milkybar-vm/src/verifier.rs::verify`, `::RejectReason`,
`::VerifiedArtifact`.
**Tests.** `verifier::rejects_header_lies`,
`verifier::rejects_function_table_lies`,
`verifier::rejects_top_level_entry_that_returns_values`.

### FSC-VM-02. Verifier code decode, control flow and stack-height analysis

The verifier decodes linearly using exact instruction lengths, rejects truncated
instructions and unassigned or reserved opcodes (including `0x5A`), and requires
every `JUMP`/`JUMPI` target to be an instruction boundary in the same function
region whose opcode is `JUMPDEST`. A function region's last instruction must be
terminal or an unconditional `JUMP`, and control flow may not fall through the
region. Per-function dataflow starts at height `nargs`; every instruction
boundary must be reachable; joins must agree on height; minimum stack height is
checked; `CALL` requires an in-range function index and has effect
`-nargs + nrets + 1`; `RET` requires exact height `nrets`; heights must stay
within the profile stack limit; and `declared_max_stack` must equal the computed
maximum. A rejected artifact never executes.

**Code.** `verifier.rs::verify`, `::stack_after`,
`crates/milkybar-vm/src/opcode.rs::insn_len`, `::is_terminal`.
**Tests.** `verifier::accepts_valid_artifacts_including_reassigned_slots`,
`verifier::rejects_truncated_and_invalid_opcodes`,
`verifier::rejects_jump_violations`, `verifier::rejects_unreachable_code`,
`verifier::rejects_stack_protocol_violations`.

### FSC-VM-03. Verified-only execution, host preconditions and admission

Execution is available only through a `VerifiedArtifact`. `execute` returns a
`HostError` without running an instruction when the entry is out of range, the
argument count differs from `nargs`, the profile stack limit is below the
artifact's verified stack requirement, the profile gas schedule id differs from
the artifact's, or the profile is invalid. `execute_admitted` first performs the
in-memory admission check: `memory_bytes + HOST_OVERHEAD_BYTES +
MAX_ARTIFACT_BYTES` must fit the available bytes, else it refuses before
execution with `HostError::Admission`. The ISA specification maps that
pre-execution refusal to an operational `UNKNOWN`, not a semantic `Outcome`. If
the initial frame's live memory already exceeds `memory_bytes`, `execute`
returns `Trap(MemoryLimit)` at `pc = entry_pc` with `gas_used = 0`.

**Code.** `crates/milkybar-vm/src/vm.rs::execute`, `::execute_admitted`,
`::HostError`, `crates/milkybar-vm/src/profile.rs::admit`.
**Tests.** `profiles::execution_under_a_smaller_stack_profile_is_refused`,
`profiles::gas_schedule_mismatch_is_refused`,
`profiles::admission_refuses_before_execution_as_memory_unavailable`,
`profiles::admission_refusal_never_starts_execution`.

### FSC-VM-04. Outcome taxonomy and verdict-class mapping

Every top-level invocation ends in exactly one `Outcome`:

```
Success { output, gas_used }     -- STOP, RETURN, or top-level RET
Revert  { output, gas_used }     -- an executing top-level REVERT
Trap    { kind, pc, gas_used }   -- sticky structural or resource failure
OutOfGas { gas_used }            -- sticky gas exhaustion
```

`Outcome::class()` maps `Success` to `Accept`, `Revert` to `NormalRejection`,
and `Trap` and `OutOfGas` to `Unknown`. A top-level `REVERT` is therefore a
decidable non-accept, not `UNKNOWN`; it is never synthesized from a sticky
failure. `TrapKind::is_exhaustion` is true only for `StackOverflow`,
`CallDepth` and `MemoryLimit`; `Outcome::is_exhaustion` is also true for
`OutOfGas`. Any trap or gas exhaustion aborts the whole invocation with no
catch, stipend, status word or caller continuation, and can never be reported as
an accept or converted to a normal rejection. The VM crate is not wired into
`milkybar attack` on the baseline (BND-03, G-11).

**Code.** `crates/milkybar-vm/src/outcome.rs::Outcome`, `::OutcomeClass`,
`::TrapKind`, `::is_exhaustion`.
**Tests.** `gas::trap_and_exhaustion_classes`,
`limits::every_limit_outcome_maps_to_unknown`,
`calls::top_level_revert_is_a_decidable_non_accept`,
`calls::nested_revert_returns_status_zero_placeholders_and_returndata`.

### FSC-VM-05. Instruction step order, trap gas and out-of-gas accounting

Each step reads the instruction at the current `pc`; an invalid or truncated
opcode traps `InvalidOpcode`. A defensive minimum-stack-height check runs before
gas is charged and traps `StackUnderflow` with the previous gas total. Base gas
is charged next; an insufficient balance returns `OutOfGas` with `gas_used =
gas_limit`. Structural and limit preconditions run before dynamic gas, then
dynamic gas is charged and state is committed. A trap records the `pc` and the
gas used so far (including the base charge when the trap occurs after it).
`Success` and `Revert` report `gas_limit - remaining`; neither failures nor
reverts refund gas.

**Code.** `crates/milkybar-vm/src/vm.rs::step`, `::charge`, `::trap_out`,
`::oog`, `::gas_used`.
**Tests.** `gas::base_gas_is_charged_before_a_limit_trap`,
`gas::revert_is_not_refunded`, `gas::out_of_gas_at_exact_boundary`,
`gas::out_of_gas_at_the_dynamic_gas_boundary`,
`invariants::nested_revert_traps_at_step_two_with_base_gas_only`,
`invariants::returndatacopy_reports_source_bounds_before_destination_memory`.

### FSC-VM-06. Calls, returns, REVERT and sticky-failure propagation

Each frame owns a private operand stack and private linear memory; frames share
no memory. `CALL` passes the top `nargs` words in order as the callee stack,
clears the caller's return-data buffer and pushes a new frame. A nested `RET`
destroys the callee frame, pushes its `nrets` return words followed by status
word `1`, and clears caller return data. A nested `REVERT` destroys the callee
frame, pushes `nrets` zero placeholders and status word `0`, and installs the
rejection bytes as the caller's return data so the caller continues. A top-level
`RET` or `STOP`/`RETURN` is `Success`; a top-level `REVERT` is `Revert` with its
bytes. `TRAP` produces `Trap(User(reason))`. Any sticky `Trap` or `OutOfGas`
inside a callee aborts the whole invocation: no status word, return data or
caller continuation is produced. A nested `REVERT` whose caller stack after
return would exceed the profile stack limit traps `StackOverflow`, and one whose
output or caller state would exceed the memory limit traps `MemoryLimit`;
neither returns a normal rejection.

**Code.** `vm.rs::step`, `::Frame`, `::frame_total`.
**Tests.** `calls::success_return_sets_status_one_and_clears_returndata`,
`calls::call_clears_stale_returndata`,
`calls::sticky_trap_in_a_callee_aborts_the_whole_invocation`,
`calls::gas_exhaustion_in_a_callee_never_returns_to_the_caller`,
`calls::callee_cannot_read_the_callers_memory`,
`calls::stop_inside_a_callee_ends_the_invocation_successfully`,
`calls::arguments_are_passed_in_order`,
`limits::nested_revert_output_over_the_cap_traps_instead_of_rejecting`,
`invariants::nested_revert_still_installs_returndata_when_it_fits`.

### FSC-VM-07. Gas schedule and dynamic formulas

The gas schedule is id 1 with the fixed base costs in `opcode::base_gas`.
The dynamic formulas are:

```
EXP                     total 10 + 50 * ceil(bit_length(exp) / 8)
                        (base 10 plus 50 per exponent byte)
memory expansion        C_mem(w) = 3*w + floor(w*w/512),  w = ceil(bytes / 32)
                        incremental cost = C_mem(new_w) - C_mem(old_w)
copy                     3 * ceil(len / 32)
```

Zero-length memory and copy operations ignore offsets and charge no expansion or
copy gas. Gas is host-visible only: no opcode reads gas, and `0x5A` is rejected
by the verifier. The schedule constants are unmeasured defaults carried from
`design/vm-isa-spec.md`; changing any value requires a new schedule id.

**Code.** `crates/milkybar-vm/src/gas.rs::c_mem`, `::memexp`, `::copy_gas`,
`::exp_gas`, `crates/milkybar-vm/src/opcode.rs::base_gas`.
**Tests.** `gas::per_instruction_gas`,
`gas::memory_expansion_formula_and_incremental_charge`,
`gas::memory_expansion_quadratic_term`,
`gas::exp_gas_scales_with_exponent_bytes`, `gas::copy_gas_rounds_up_by_word`,
`gas::zero_length_carve_outs_ignore_offsets`.

### FSC-VM-08. Resource profiles, validation and hard ceilings

A `Profile` records `name`, `base_profile`, `stack_words_per_frame`,
`call_depth`, `memory_bytes`, `gas_limit`, `gas_schedule_id`,
`hard_cap_override` and `overridden_caps`. The default and researcher presets use
the specification's unmeasured defaults; `custom` overrides fields on a base.
Validation rejects zero limits, an unknown gas schedule, and `gas_limit` above
`2^63 - 1`; it rejects stack, call-depth or memory values above their hard
ceilings unless `allow_over_hard_cap` was requested, in which case the override
and affected caps are recorded. The gas ceiling is never overridable. The
profile record is the canonical recorded string with effective values and
overrides.

**Code.** `crates/milkybar-vm/src/profile.rs::Profile`, `::validate`, `::custom`,
`::record`.
**Tests.** `profiles::default_profile_matches_the_spec`,
`profiles::researcher_profile_matches_the_spec`,
`profiles::custom_overrides_are_recorded_against_their_base`,
`profiles::hard_ceilings_refuse_without_the_recorded_override`,
`profiles::hard_ceiling_override_is_recorded`,
`profiles::gas_ceiling_is_never_overridable`,
`profiles::zero_limits_are_refused`.

### FSC-VM-09. Runtime stack, memory and call-depth limits

The runtime enforces the profile's per-frame stack limit, call depth (the
top-level frame counts as frame 1) and total live memory across frames:

```
L = sum over live frames of
      FRAME_OVERHEAD_BYTES + 32 * stack_height + linear_memory_bytes
      + returndata_bytes
```

Push, call, return, memory growth, output copies and return-data copies check
exact `offset + len` without 256-bit wrap and the combined post-operation live
memory before committing growth. A would-be stack overflow, over-depth call or
memory overflow traps `StackOverflow`, `CallDepth` or `MemoryLimit` at the
current `pc` with the gas already charged; it never partially grows memory and
never becomes `REVERT`. Zero-length operations do not touch the memory limit.

**Code.** `crates/milkybar-vm/src/vm.rs::ensure_push`, `::end_offset`,
`::plan_mem`, `::live_mem`, `::size_u64`.
**Tests.** `limits::total_live_memory_limit_across_frames`,
`limits::call_depth_limit`, `limits::call_depth_of_one_forbids_any_call`,
`limits::linear_memory_limit`,
`limits::returning_an_output_larger_than_the_memory_cap`,
`limits::memory_limit_counts_the_destination_of_a_copy`,
`limits::zero_length_operations_do_not_touch_the_memory_limit`,
`invariants::call_checks_post_return_live_memory_not_only_the_current_state`.

### FSC-VM-10. Deterministic execution and defensive runtime traps

For fixed artifact bytes, entry, arguments, profile and gas schedule, execution
is deterministic in outcome, output bytes, gas used and trap kind/`pc`. The VM
has no ambient IO, host randomness or program-visible gas; memory is big-endian,
byte-addressed (unaligned offsets allowed) and zero-initialized per frame;
arguments pass in order. The
runtime also traps defensively on conditions the verifier should have rejected,
including stack overflow, invalid jump, invalid opcode, invalid call target and
wrong-height `RET`.

**Code.** `crates/milkybar-vm/src/vm.rs::execute`, `::step`, `::Machine`,
`crates/milkybar-vm/src/verifier.rs::verify`.
**Tests.** `differential::randomized_programs_agree_with_the_reference_interpreter`,
`differential::reference_interpreter_matches_hand_written_edges`,
`differential::per_opcode_gas_matches_the_reference_interpreter`,
`opcodes::arithmetic_bit_and_comparison_vectors`,
`vm::tests::defensive_stack_overflow`,
`vm::tests::defensive_call_target_and_return`,
`vm::tests::defensive_invalid_opcode_and_jump`.

## 10. `fn` macro expansion

Protocol-scoped `fn` declarations are validated and expanded at the end of
`parser::parse` / `parser::parse_str`, before the analyzer, runtime and attack
engine. After a successful expansion `Protocol.fns` is empty and no call
expression names a `fn`. The rules describe the implemented algorithm and its
cited tests; a general preservation proof is not claimed (BND-06).

### FSC-FN-01. Fn declaration syntax and expansion pipeline

A protocol may contain protocol-level items of the form:

```
fn NAME ( param ("," param)* ","? )? "->" Type "{" let* expr "}"
param ::= Ident ":" Type
let   ::= "let" Ident (":" Type)? "=" Expr ";"
Type  ::= "Scalar" | "Point" | "Bytes" | "Bool"
```

Only `let` statements may precede the final result expression, which has no
trailing semicolon. `secret`, `public`, `nonce`, `reveal` and `assert` inside a
`fn` body are parse errors. `parse` and `parse_str` run expansion before
returning; an expansion error is returned as diagnostics and no partially
expanded protocol escapes.

**Code.** `crates/milkybar-core/src/parser.rs::parse_str`, `::parse_fn_decl`,
`crates/milkybar-core/src/expand.rs::expand`.
**Tests.** `expand::tests::expands_basic_fn_with_lets_nested_calls_and_clears_fns`,
`expand::tests::parser_parse_entrypoint_also_expands`,
`expand::tests::rejects_forbidden_body_constructs`.

### FSC-FN-02. Fn and local name uniqueness and shadowing

Every `fn` name must be non-reserved, unique, and distinct from every declared
group generator, role and step. Parameter and local `let` names inside a `fn`
must be non-reserved, distinct from each other without shadowing, and must not
equal a generator or `fn` name. Protocol role bindings, `knows` targets and step
role-block bindings must not shadow a `fn` name.

**Code.** `expand.rs::expand`, `::check_no_fn_shadowing_in_protocol`.
**Tests.** `expand::tests::rejects_fn_shadowing_and_name_collisions`.

### FSC-FN-03. Fn body scope, purity and callee restrictions

Inside a `fn` body, bare identifiers resolve only to parameters, earlier local
`let`s or declared generators; free identifiers and qualified `Role.var`
references are errors. String literals are allowed only as the non-empty tag of
`hash`. The only callable names are declared `fn`s, `inv` and `hash`:
`random` and `hash_scalar` are rejected at declaration, `inv` requires one
`Scalar` argument and rejects a literal zero, `hash` requires a non-empty string
literal tag and at least one `Scalar`, `Point` or `Bytes` payload, and calls to
declared `fn`s must match arity and parameter types. Every declared `fn` body is
validated, including uncalled ones.

**Code.** `expand.rs::check_fn_body`, `::check_fn_expr`, `::is_zero_literal`.
**Tests.** `expand::tests::rejects_forbidden_body_constructs`,
`expand::tests::type_mismatch_does_not_cascade_into_fn_body`.

### FSC-FN-04. Fn body static typing

`fn` body expressions use only `Scalar`, `Point`, `Bytes` and `Bool`. Integer
literals are `Scalar`; booleans are `Bool`; unary minus requires `Scalar` or
`Point`; `+`/`-` require both `Scalar` or both `Point`; `*` accepts
`Scalar*Scalar`, `Scalar*Point` or `Point*Scalar`; `==`/`!=` require matching
types and yield `Bool`. A local annotation must match the inferred type and the
final expression must match the declared return type. An unannotated local whose
inference fails is stored with no type, so later uses do not emit a spurious
free-identifier error. A local with a well-formed annotation takes the
annotation type even when inference fails or mismatches, so later uses are typed
by the annotation and may produce further type errors. An error in any declared
`fn` rejects expansion even if the `fn` is never called.

**Code.** `expand.rs::check_fn_body`, `::check_fn_expr`.
**Tests.** `expand::tests::rejects_forbidden_body_constructs`.

### FSC-FN-05. Acyclic call graph and expansion bounds

The call graph over declaration bodies, local `let`s and call arguments must be
acyclic; direct or mutual recursion is rejected with a diagnostic naming the
cycle. Expansion enforces `MAX_EXPAND_DEPTH = 32` on call nesting and
`MAX_EXPAND_NODES = 8192` on cumulative emitted AST nodes and hoisted bindings
across the protocol. Both bounds are checked incrementally during expansion so
a doubling chain fails without exponential work.

**Code.** `expand.rs::check_acyclic`, `::collect_fn_callees`, `::bump_nodes`.
**Tests.** `expand::tests::rejects_recursion_direct_and_mutual`,
`expand::tests::enforces_node_and_depth_expansion_bounds`.

### FSC-FN-06. Call-by-value hygienic expansion

For a call `f(a0, ..., an-1)`:

1. expand the arguments left to right (innermost first);
2. bind each parameter to a fresh protocol-wide `$fn_N` `let` carrying the
   parameter type annotation and the argument's span;
3. expand the body's `let` bindings in order, renaming parameters and earlier
   locals to their fresh names and emitting fresh `let`s with the original
   annotations;
4. expand the result expression and bind it to a fresh `let` with the declared
   return type.

All hoisted `let`s are inserted immediately before the enclosing role-level
binding, step binding or step assert, and the call expression is replaced by the
result identifier. Every argument is evaluated exactly once, including unused
parameters. Because `$` cannot occur in source identifiers, fresh names cannot
collide with or capture source names; body spans are preserved.

**Code.** `expand.rs::expand_expr`, `::fresh_name`, `::expand_protocol`.
**Tests.** `expand::tests::call_by_value_evaluates_argument_once_and_blocks_oracle_duplication`,
`expand::tests::hygiene_prevents_caller_collision_and_capture`,
`expand::tests::unused_parameter_is_still_evaluated_and_type_checked`.

### FSC-FN-07. Call-site positions, arity and forbidden arguments

A `fn` call is accepted only inside a role-level binding, a step role-block
binding or a step `assert`. Calls in `verify` blocks and `goal never`
expressions are rejected with a help hint to bind the result in a step block
first. A call with the wrong argument count is rejected at the call span. Bare
`random` anywhere inside a `fn` argument is rejected, including in nested
arguments. `hash_scalar` inside a `fn` argument of a step `assert` is rejected
because hoisting would change oracle programming; it remains allowed in a
binding argument and is evaluated once.

**Code.** `expand.rs::check_forbidden_in_fn_arg`, `::reject_fn_calls_in`,
`::expand_expr`.
**Tests.** `expand::tests::rejects_random_in_fn_arg_and_hash_scalar_in_assert_fn_arg`,
`expand::tests::rejects_fn_in_verify_and_goal_never`.

### FSC-FN-08. Expansion interaction with analyzer labels and attack semantics

Expansion emits only `BindingKind::Let` bindings and runs before analysis, so
labels and nonce flows carry through: a secret cannot be laundered to `public`
through a `fn`, nonce aliases remain affine and direct-nonce tracked, and hash
blinding through a `fn` resolves to the originating nonce binding. The analyzer
looks through `$fn_*` bindings for alias roots, literal `inv(0)`,
assert warning suppression and committed-secret roots. Expanded protocols match
their hand-expanded forms in the cited diagnostics and attack verdicts. This
records the implemented interactions and tests, not a general preservation proof
(BND-06).

**Code.** `expand.rs::expand`,
`crates/milkybar-core/src/analyzer.rs::is_expansion_binding`,
`::expansion_alias_root`, `::is_zero_literal_through_expansion`,
`::collect_secret_binding_ids`.
**Tests.** `expand::tests::labels_no_secret_laundering_and_nonce_hygiene_preserved`,
`expand::tests::nonce_through_fn_into_hash_rejected_as_nonce_reuse_like_hand_expansion`,
`expand::tests::inv_zero_through_fn_param_rejected_like_hand_expansion`,
`expand::tests::fn_calls_inside_assert_match_hand_expansion_diagnostics`,
`expand::tests::hash_committed_secret_roots_match_hand_expansion`,
`expand::tests::named_macro_results_match_hand_expansion_in_commit_tracking`,
`expand::tests::schnorr_with_fn_holds_in_attack_engine`.

## 11. Lowering contract: scalars, arrays, aggregate calls, bytes values and entry ABI

`milkybar-lower` connects the VM-independent typed IR of `milkybar-lang` to
the reference `vm-isa-1` VM. On the baseline it covers scalars, flat scalar
arrays, `bytes` values, aggregate parameters and results across internal calls
with value-copy semantics, scalar and flat scalar-array constants, and entry
`bytes`/fixed-byte-array parameters and results with a manifest and typed
codecs. Structs, nested arrays, arrays of aggregates and `bytes`
slices/concatenation/equality/indexed mutation are still rejected with spans,
and the crate is not wired into the CLI or attack verdict path (BND-08). The
rules below describe the merged lowering contract and its differential tests
against the reference interpreter. The interpreter remains the semantic oracle;
compiled gas and memory are deterministic but are not claimed to equal
interpreted accounting. The compiled Keccak-256 acceptance arm is recorded as
an empirical boundary (BND-04), not a proof.

### FSC-LOW-01. Supported slice, entry shapes and reachable-graph validation

`lower_program(program, entry, profile)` and
`lower_program_with_shape(program, entry, profile, shape)` resolve `entry`,
traverse only the transitive call graph, and validate every reachable function
and statement before emission. All unsupported reachable constructs are
reported with a source span; unused functions and `test` blocks are ignored.
The slice accepts:

- scalar parameters and results of `u8..u256` or `bool`, with a result also
  allowed to be `()`;
- direct calls between functions with scalar, flat scalar-array `[T; N]`,
  `bytes` or unit results, and matching scalar, flat scalar-array and `bytes`
  arguments (recursion is already rejected by the front end);
- entry parameters and results of scalars plus the manifest ABI types `bytes`
  (via `EntryShape` capacities) and fixed byte arrays `[u8; N]`: a `bytes`
  parameter needs a declared message-word capacity `k` and consumes `k + 1`
  entry words; a `bytes` result needs a declared capacity `r`; missing
  capacities are `MissingEntryCapacity`, and invalid or oversized shapes are
  `InvalidEntryShape` or `EntryWordsTooLarge`; non-byte arrays such as
  `[u64; 4]` are not entry types;
- scalar and `bytes` locals, assignment, `return`, `assert`, `if`/`else`,
  nested blocks and bounded `for` loops;
- fixed-size arrays of scalars as locals, parameters, results, call arguments
  and temporaries (literals, repeats, whole-array copies, indexed reads and
  writes, `len`), plus `bytes` literals, parameters, results, locals, copies
  and value assignments, `len(bytes)` and read-only bytes indexing;
- scalar constants and flat scalar-array constants, unsigned integer
  operators, casts, comparisons and short-circuit `&&`/`||`.

It rejects with spans: structs and field access; nested arrays, arrays of
aggregates and arrays of `bytes`; `bytes` slices, concatenation, equality and
indexed writes; non-scalar aggregate constants; indexed assignment through a
non-local base or `bytes` value; unit-valued calls outside statement or
unit-return positions; unknown entries/functions/constants; frame layouts above
`MAX_LAYOUT_WORDS`; and internal (non-entry) function signatures above
`u16::MAX` stack words (`FunctionWordsTooLarge`). `lower_program` uses an empty
`EntryShape` and therefore rejects entries with `bytes` parameters or results
as `MissingEntryCapacity`.

**Code.** `crates/milkybar-lower/src/lib.rs::lower_program`,
`::lower_program_with_shape`,
`crates/milkybar-lower/src/validate.rs::reachable_functions`, `::check_expr`,
`::check_stmt`, `::check_const_value`, `crates/milkybar-lower/src/emit.rs::FunctionSig`,
`crates/milkybar-lower/src/abi.rs::entry_plan`.
**Tests.** `rejections::unreachable_function_and_test_block_are_ignored`,
`rejections::missing_entry_is_rejected`,
`rejections::array_parameter_is_rejected`,
`rejections::array_return_type_is_rejected`,
`rejections::nested_array_local_is_rejected`,
`rejections::array_of_bytes_local_is_rejected`,
`rejections::array_of_structs_local_is_rejected`,
`rejections::array_constant_is_rejected`,
`rejections::struct_parameter_and_field_are_rejected`,
`rejections::aggregate_equality_is_rejected`,
`rejections::unit_call_in_operand_position_is_rejected_before_emission`,
`rejections::layout_overflow_is_rejected_without_panicking`,
`rejections::bytes_and_len_are_rejected`,
`rejections::bytes_return_and_slice_are_rejected`,
`abi::bytes_index_write_is_rejected_with_a_span`,
`abi::lowering_rejects_missing_shape_and_internal_aggregates_with_spans`,
`abi::entry_fixed_byte_array_over_packed_word_limit_is_rejected`,
`crates/milkybar-lower/src/abi.rs::entry_fixed_bytes_word_limit_boundary`,
`internal::internal_signature_over_word_limit_is_rejected`,
`crates/milkybar-lower/src/emit.rs::internal_signature_word_limit_boundary`,
`internal::internal_array_arguments_and_returns_differential`,
`internal::bytes_locals_and_internal_bytes_calls_differential`,
`internal::aggregate_constants_differential`,
`internal::keccak_library_keccak_256_lowers_and_matches_interpreter`.

### FSC-LOW-02. Width-typed scalar operations, masking, casts and ordering

All scalars lower to 256-bit VM words. Every narrower unsigned result is masked
with `PUSH` + `AND` to its width; `u256` needs no mask. Casts mask to the target
width. Division and remainder use the VM's total `DIV`/`MOD` semantics with no
emitted zero-divisor branch. Comparisons use unsigned `LT`/`GT`/`EQ` on masked
values. `&&` and `||` lower with `JUMPI` so the right operand is not evaluated
when the result is decided. Operands, call arguments, array literal elements
and repeat elements are evaluated left to right, and a repeat element is
evaluated once.

**Code.** `crates/milkybar-lower/src/emit.rs::eval_binary`, `::mask`,
`::eval_expr`, `::lower_call`.
**Tests.** `differential::mix_u64_differential`,
`differential::narrow_u8_differential`, `differential::divmix_u32_differential`,
`differential::cast_and_u128_differential`,
`differential::comparison_and_mutable_local_differential`,
`differential::bool_short_circuit_and_not_differential`,
`differential::calls_and_argument_order_differential`,
`differential::u256_differential`,
`arrays::evaluation_order_and_repeat_once_differential`.

### FSC-LOW-03. Assert lowers to tagged REVERT and rejection propagation

A source `assert` evaluates its condition and on false executes `REVERT` with a
32-byte big-endian rejection tag, never `TRAP`. Tags start at 1 and are assigned
deterministically per source assert site; `Lowered::rejection_tags` records the
tag, function name and span, and `rejection_tag` decodes the returned word. A
`REVERT` from a callee is re-emitted byte-for-byte unchanged by its caller using
`RETURNDATASIZE`, `RETURNDATACOPY` and `REVERT`. Sticky traps are never
converted into rejections.

**Code.** `emit.rs::lower_stmt`, `::lower_call`, `::revert_with_returndata`,
`crates/milkybar-lower/src/lib.rs::rejection_tag`.
**Tests.** `differential::assert_tags_and_propagation_differential`,
`artifact::assert_tags_have_source_map_entries`.

### FSC-LOW-04. Array and bytes layout, value semantics and sticky trap reasons

A fixed-size scalar array local or temporary reserves `N` consecutive 32-byte
words in its frame layout, one word per scalar element; `alloc_words` rejects a
layout above `MAX_LAYOUT_WORDS` with `LayoutTooLarge` before any artifact is
returned. Array literals evaluate their elements left to right and store them;
repeats evaluate the element once, including length zero, and fill the
remaining words with a runtime loop so emitted code does not grow with `N`.
Whole-array reads, assignments and copies copy words rather than aliasing. A
flat scalar-array parameter or result crosses an internal call as `N` element
words on the VM stack; the callee prologue copies them into its own frame, and
a returned array is materialized into a fresh caller temporary or local, so no
array base address crosses a call, a return or a whole-array copy. Flat
scalar-array constants (`[u64; 24]`, `[u32; 25]`, ...) are accepted and
materialized into a fresh frame region on each read, so assigning one to a
mutable local does not alias it.

A `bytes` value in frame memory is a length word followed by packed data bytes
in memory order. Internal `bytes` slots (locals, internal parameters and
results) use a static capacity of `K` message words (`32 * K` bytes) and
occupy `1 + K` frame words; `K` is the program-wide maximum over the entry
`bytes` parameter and result capacities and every `bytes` literal's
`ceil(len / 32)` in the reachable functions (`internal_bytes_capacity`). A
`bytes` literal allocates its own `1 + ceil(len / 32)`-word region, and an
entry `bytes` parameter allocates `1 + k` words from its declared shape
capacity `k` (`entry_prologue`); these literal and entry-parameter regions are
sized to their own capacity, not to `K`.

`bytes` literals construct this layout; `len(bytes)` loads the length word;
`b[i]` checks the index against that dynamic length and reads one byte with
`MLOAD8`. Entry `bytes` arguments are copied into their `1 + k` layout by the
entry prologue; an oversized entry input is rejected earlier by
`Manifest::encode_args` word-count matching (`ceil(len / 32) == k`), and the
entry prologue emits no overflow trap. Entry `[u8; N]` parameters are unpacked
into element words and `[u8; N]` results are packed by the source entry.
`bytes` locals, local initialization and assignment copy the length and packed
data into the destination's `1 + K` slot (`copy_bytes_value_into`). Across an
internal call a `bytes` value travels as `K` packed data words plus its length
word on top; the callee prologue copies the words into its own `1 + K`-word
slot and a returned `bytes` value is re-packed as `K` data words plus the
length word, then materialized in the caller's frame. `bytes` remains
read-only: slices, concatenation, equality and indexed writes are rejected.

Array indexed reads and writes, and `bytes` indexed reads, compare the index
with the static or dynamic length using unsigned `LT` before the indexed element
access: a `bytes` read first `MLOAD`s the header length word (and evaluating a
`bytes`-literal base stores its layout), then compares before the element
`MLOAD8`. Out of bounds executes `TRAP` with reason `TRAP_INDEX_OUT_OF_BOUNDS`
(`2`), which is sticky and never a `REVERT`, mapped to the index-expression
span. A `bytes` value longer than its capacity executes sticky `TRAP` with
reason `TRAP_ENTRY_BYTES_OVERFLOW` (`3`) before the copy, argument packing or
return, never a truncation, with its span recorded in the source map: internal
copies and argument packing check against `32 * K` bytes, and a return checks
against its conversion capacity (`32 * K` for an internal return, `32 * r` for
an entry result whose declared shape capacity is `r` words). `len(array)`
returns the static word count.

**Code.** `emit.rs::alloc_words`, `::bounds_check_read`, `::bounds_check_write`,
`::bounds_check_bytes_read`, `::copy_words`, `::copy_bytes_value_into`,
`::push_array_arg_words`, `::push_bytes_arg_words`, `::function_prologue`,
`::push_const_scalar`, `::encode_return_value`, `::internal_bytes_capacity`,
`crates/milkybar-lower/src/lib.rs::TRAP_INDEX_OUT_OF_BOUNDS`,
`::TRAP_ENTRY_BYTES_OVERFLOW`.
**Tests.** `arrays::construction_read_and_len_differential`,
`arrays::copy_and_value_semantics_differential`,
`arrays::bounds_traps_map_to_the_source_site`,
`arrays::len_of_array_expressions_differential`,
`arrays::literal_index_shadowing_and_loop_local_differential`,
`arrays::arrays_in_callees_and_nested_loops_differential`,
`artifact::array_bounds_trap_resolves_to_the_index_span`,
`abi::bytes_parameter_and_fixed_byte_result_differential`,
`abi::bytes_and_fixed_array_arguments_mix_in_parameter_order`,
`abi::fixed_byte_arrays_as_parameters_and_results_differential`,
`abi::bytes_results_and_literals_differential`,
`abi::bytes_result_over_capacity_traps_and_does_not_truncate`,
`abi::bytes_index_bounds_traps_map_to_source_site`,
`abi::bytes_literals_support_len_and_index_differential`,
`differential::calls_and_argument_order_differential`,
`internal::internal_array_arguments_and_returns_differential`,
`internal::bytes_locals_and_internal_bytes_calls_differential`,
`internal::aggregate_constants_differential`.

### FSC-LOW-05. Structured control flow and bounded loops

`if`/`else` and nested blocks lower to static labels and `JUMPI` inside the
function region, tracking diverging branches so no path falls off the function.
A bounded `for` loop evaluates its start and end expressions once into frame
slots, checks `counter < bound` with unsigned `LT` to exit to a done label,
declares the loop variable in the body scope, preserves block scoping inside the
body, and increments the counter with width masking after a falling-through
body; a diverging body skips the increment. Functions end at an epilogue `RET`,
and a non-unit function with no reachable return is an internal lowering error.

**Code.** `emit.rs::lower_if`, `::lower_for`, `::lower_function`.
**Tests.** `differential::bounded_loop_differential`,
`differential::control_flow_shapes_differential`,
`differential::unit_call_positions_are_preserved`,
`differential::unit_entry_differential`.

### FSC-LOW-06. Entry wrapper, entry ABI manifest and verified artifact output

The VM function table lists reachable source functions in source order followed
by one synthetic wrapper at `Lowered::entry` with `nrets = 0`;
`Lowered::source_entry` is the selected source function's VM index. The
wrapper's `nargs` equals the entry ABI's total word count. It calls the source
entry using those initial stack words (the source entry consumes the same ABI
words in its prologue), re-emits a callee `REVERT` unchanged through its return
data, and on success encodes the result: `STOP` for unit; one 32-byte big-endian
word for a scalar; packed `ceil(N/32)` words stored in memory order with
`RETURN(0, N)` for `[u8; N]`; or, for `bytes`, the source entry returns
`capacity_words` packed data words plus a length word over `RET`, and the
wrapper stores the data words at offset 0 and the length word in a separate
slot before emitting `RETURN(0, length)` so the returned bytes are exactly the
first `length` data bytes (not the length word).

`Lowered::manifest` binds `symbol`, `function_index` (the wrapper),
`source_function`, `nargs`, `nrets` (0), per-argument `name`/`ty`/`layout` /
`first_word`/`words`, result `ty`/`layout`/`stack_words`, `rejection_tags` and
`artifact_hash`. `Manifest::rejection_tag` and `rejection_tag_from_output`
resolve tags. `Manifest::encode_args` validates typed values and encodes the
initial stack words: scalar one word; `[u8; N]` packed words zero-padded in the
last word's low bytes; `bytes` `ceil(len/32)` message words followed by a length
word. It rejects arity, type, range and `bytes` word-count mismatches.
`Manifest::decode_result` checks exact unit/scalar/fixed-array output lengths,
scalar ranges and `bytes` capacity.

Because a `bytes` parameter's word count varies with input length while VM
`nargs` is static, `EntryShape` specializes artifacts to a declared
message-word capacity (`with_bytes_arg(name, k)`) or result capacity
(`with_bytes_result(r)`). One artifact serves all lengths in a word-count class
(`k = 1` serves `1..=32`; `k = 0` serves length 0), and `encode_args` rejects a
`bytes` input whose word count does not match. This per-word-count artifact
specialization needs no VM or ISA change. Lowering builds through the VM
assembler and `verify` with `top_entry = Some(wrapper)`, exposing the exact
verified bytes in `Lowered::bytes`; a profile too small for the generated stack
fails verification and is returned as a `LowerError`.

Only non-entry functions are planned with the internal stack-word convention.
The source entry has no internal `FunctionSig`; its `nargs`/`nrets` come from
`entry_plan` and `RetConv::entry_ret`, so a fixed byte array entry larger than
`u16::MAX` elements is valid while its packed word count `ceil(N / 32)` fits
`u16::MAX` (guarded by `EntryWordsTooLarge`); internal signatures are guarded by
`FunctionWordsTooLarge`.

**Code.** `emit.rs::lower_wrapper`, `::lower`, `::encode_return_value`,
`::FunctionSig`, `::RetConv`, `crates/milkybar-lower/src/abi.rs::Manifest`,
`::EntryShape`, `::encode_args`, `::decode_result`,
`crates/milkybar-lower/src/lib.rs::Lowered`, `::lower_program_with_shape`.
**Tests.** `abi::bytes_parameter_and_fixed_byte_result_differential`,
`abi::bytes_and_fixed_array_arguments_mix_in_parameter_order`,
`abi::fixed_byte_arrays_as_parameters_and_results_differential`,
`abi::bytes_results_and_literals_differential`,
`abi::manifest_reports_entry_layout_and_rejection_tags`,
`abi::manifest_encode_and_decode_reject_untyped_or_misshapen_values`,
`abi::entry_fixed_byte_arrays_over_65535_elements_use_packed_words`,
`abi::entry_fixed_byte_array_over_packed_word_limit_is_rejected`,
`crates/milkybar-lower/src/abi.rs::entry_fixed_bytes_word_limit_boundary`,
`crates/milkybar-lower/src/emit.rs::internal_signature_word_limit_boundary`,
`internal::internal_signature_over_word_limit_is_rejected`,
`internal::keccak_library_keccak_256_lowers_and_matches_interpreter`,
`artifact::wrapper_is_the_zero_result_entry`,
`artifact::functions_cover_the_vm_table_in_order`,
`artifact::exposed_bytes_are_the_verified_artifact`,
`rejections::a_profile_below_the_generated_stack_fails_verification`.

### FSC-LOW-07. Deterministic emission and source map

For the same IR, entry, profile and `EntryShape`, lowering produces identical
bytes, artifact hash, rejection tags, source map and manifest.
`Lowered::source_map` records function and statement starts, call and repeat
sites, every bounds `TRAP` pc and every `TRAP_ENTRY_BYTES_OVERFLOW` site (entry
result, bytes copy, bytes argument packing and bytes return) as
`(function, pc, span)`, sorted by function and `pc` and checked to lie inside the
corresponding VM function region; its function index indexes
`Lowered::functions`. `span_at(pc)` resolves to the recorded or nearest
preceding entry in the same function, so a bounds or overflow trap resolves
exactly to its recorded span. `Lowered::rejection_tags` (mirrored in the
manifest) maps unique tags to function names and spans in deterministic
assignment order; `Manifest::rejection_tag` and `rejection_tag_from_output`
decode returned words and `REVERT` outputs.

**Code.** `emit.rs::record`, `crates/milkybar-lower/src/lib.rs::span_at`,
`::SourcePos`, `::RejectTag`, `crates/milkybar-lower/src/abi.rs::rejection_tag_from_output`.
**Tests.** `artifact::lowering_is_deterministic`,
`artifact::array_lowering_is_deterministic`,
`artifact::source_map_entries_are_sorted_and_inside_their_regions`,
`artifact::array_bounds_trap_resolves_to_the_index_span`,
`abi::manifest_reports_entry_layout_and_rejection_tags`.

## 12. Coverage, gaps, and next formalizations

Status counts on the baseline are 65 `covered`, 4 `traced`, and 8 `boundary`
rules out of 77. `covered` means at least one cited test exercises the rule; it
does not mean every branch has a negative test. The previous minor version added the VM, FN
and LOW families and the revised verdict rules for the fail-closed changes
landed after the previous baseline: the affine-closure fragment check, the
agreement coverage check and the strict two-session soundness check.
`fsc-1.2.0` re-anchors to `main` at `9c4c3405`: it extends the LOW rules for
internal aggregate calls, `bytes` locals/copies, flat scalar-array constants
and the entry-versus-function word limits (#56), records the compiled
Keccak-256 acceptance arm as empirical boundary BND-04, and extends the
agreement coverage obligation to the wire-computable hash/`inv` tags, reflection
and unknown-key-share gaps reported as `Unknown` (#55, #60).

### 12.1 Recorded gaps

| ID | Gap | Consequence | Next step |
|---|---|---|---|
| G-1 | The `Flow` algebra (affine map, residue set, hash-blinding set, secret-term flag) is cited but not derived rule by rule. The consumer predicates in FSC-SEC-03/04 are formalized; the transfer functions in `flow_binary`, `flow_hash` and `compute_binding_flow` are not. | A reviewer cannot check nonce-dependency completeness from this document alone. | Formalize `Flow` as a labeled algebra with a rule per operator and per binding kind; add negative tests for cancellation and residual cases. |
| G-2 | The engine's symbolic closure and search are unformalized (BND-01). | The verdict obligations are claims about the engine's outputs, not theorems about a model. | Define an abstract knowledge closure and menu relation, then prove FSC-VER-02..06 relative to it. |
| G-3 | FSC-VM-01..10 now cover the implemented `vm-isa-1` verifier, execution, outcomes, gas formulas and profiles, but the per-opcode semantics table, full numeric gas constants, certificate replay, paged admission and operational aborts remain in `design/vm-isa-spec.md` (BND-03), and no mechanized small-step semantics is given. | Reviewers can check verifier/execution invariants against §9, but opcode-by-opcode behaviour and certificate replay still require the ISA document. | Formalize opcode semantics and certificate replay only if a consumer depends on them; link versions explicitly. |
| G-4 | The zero-knowledge checker is outside the fragment (BND-05). | `Simulatable` remains a bounded empirical check, not a verdict with a formal obligation here. | Define the sigma-protocol shape and simulator obligations, then connect or reject the CLI path explicitly. |
| G-5 | FSC-FN-01..08 describe the implemented `fn` validation, hygienic call-by-value expansion and cited analyzer/attack interactions, but there is no preservation proof for all programs (BND-06). | Expansion behaviour is checkable against rules and tests, not proved equivalent to hand expansion for every analyzer and attack judgment. | State and prove a preservation argument for labels, nonce states and attack semantics in a separate formalization. |
| G-6 | Several negative paths have no dedicated test: reserved names (FSC-WF-01), send endpoint restrictions (FSC-WF-04), knows restrictions (FSC-WF-06), nonce direct randomness (FSC-TYP-06). | The rules are code-traced, not test-traced on the baseline. | Add focused analyzer tests; each test becomes a registry anchor without a spec version bump if the rule statement is unchanged. |
| G-7 | No mechanization. | The rules are pen-and-paper. | Encode CM and the verdict obligations in a proof assistant or a property-based executable model. |
| G-8 | Resolved on the baseline (retained for traceability). The strict soundness check now verifies both sessions are accepted, a named response nonce is shared, and a named challenge differs (FSC-VER-05). The nonce equality check is skipped when no response nonce binding is identifiable, and an unnamed challenge fails closed to `Unknown`. | The gate-pass soundness summary is now backed by `two_session_facts`; existing gate-pass examples report `Unknown` rather than `Holds` because their second session is not accepted. | No action for the original gap. Add a positive gate-pass two-session test if the soundness `Holds` branch is intended to be exercised (G-13). |
| G-9 | `threat { leak R.v after step S; }` parses the step qualifier but does not enforce timing: the leak is exposed from the start in the knowledge basis, and any non-empty threat leak puts the agreement derivation search out of fragment (`in_fragment` rejects "the threat model leaks a value"), so the "derivation search not applied" note is recorded and the leak is never used (FSC-VER-09); the named-step-specific stopped branch inside the derivation search is shadowed by that earlier rejection. | The qualifier has no temporal effect on exposure, so a menu search can use the leaked value earlier than the written timing intends; the derivation search does not run for any leaking threat model. | Enforce the timing or reject/validate the qualifier in a separate change; this document records the current behavior only. |
| G-10 | The false-step-assert exclusion in FSC-VER-01 has no dedicated acceptance test on the baseline; the cited tests cover abort handling and step asserts as an out-of-fragment construct. | That subcase of FSC-VER-01 is code-traced, not test-traced. | Add a test with a false step assert and a passing `verify` block, expecting the role not to accept. |
| G-11 | The VM crate is not wired into the attack/verdict path on the baseline; FSC-VM-04's `REVERT`/`TRAP`/exhaustion mapping is a crate contract tested through `Outcome::class` and limits tests, not an observed attack verdict. | The VM verdict mapping is not exercised end to end through the engine. | Add an integration surface only when a verdict consumer uses VM outcomes; keep the crate contract as the specification until then. |
| G-12 | The lowering slice covers scalars, flat scalar arrays, `bytes` values and locals/copies, internal aggregate calls with value-copy semantics, flat scalar-array constants and the entry ABI manifest with typed codecs, but has no CLI surface or test-block driver and is not wired into the verdict path; structs, nested aggregates, `bytes` slices/concatenation/equality/mutation and non-scalar aggregate constants are rejected; its correctness evidence is the cited differential tests and the empirical compiled Keccak-256 acceptance arm (BND-04), not a proof or a complete language corpus. | Compiled execution can be checked on the cited slice only; structs/nested aggregates, a compiled cost model, CLI/test drivers and the Keccak path decision remain outside (BND-08). | Add structs/nested aggregates, `bytes` mutation/slices, test drivers and a CLI in separate changes, and keep the acceptance arm empirical until an equivalence proof exists. |
| G-13 | After the strict soundness check, no cited test exercises the positive gate-pass soundness `Holds` branch: existing gate-pass examples assert `Unknown` because the attacker-programmed second session is not accepted. | FSC-VER-02's soundness `Holds` side is code-traced by `r9_b1_multi_goal_sessions_do_not_starve_soundness` and the fail-closed tests, not by a positive `Holds` test. | Add a constructive two-session accepted witness test that reaches `Holds` when the extractor recovers the witness. |

### 12.2 Rule families to formalize next

In dependency order:

1. **`Flow` algebra and nonce dependencies (G-1).** Highest value: the reveal
   discipline is the analyzer's main security judgment and the current rules stop
   at its consumer side.
2. **Attacker knowledge closure and configuration menu (G-2).** Needed before the
   verdict obligations can become theorems rather than checks on engine output.
3. **Zero-knowledge checker (G-4).** Lowest priority for the core because it is
   not on the CLI path.
4. **Threat timing (G-9) and soundness evidence (G-13).** Decide whether `after
   step` is enforced and add a positive test for the gate-pass soundness `Holds`
   branch; G-8 is closed on the baseline.
5. **VM opcode table and certificate replay (G-3, G-11).** Only once a verdict or
   harness consumer depends on VM outcomes; the merged verifier/execution core is
   already in §9.
6. **Lowering beyond the current slice (G-12, BND-08).** Structs and nested
   aggregates, `bytes` slices/concatenation/equality/mutation, test drivers, a
   CLI, a compiled cost model and the Keccak path decision are separate
   owner-scoped steps; scalar/array/bytes lowering, internal aggregate calls,
   aggregate constants and the entry ABI manifest with per-word-count
   `EntryShape` specialization are covered in §11, the compiled Keccak-256
   acceptance arm is empirical only (BND-04), and `fn` expansion has a rule
   family in §10 and needs a preservation argument rather than new syntax
   rules.

Each of these is a proposal for future work, not a description of implemented
behavior.

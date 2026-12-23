# 01c · Retire the legacy frontends

[Plan](README.md) / [Baseline](01-baseline.md) / [Migration order](09-migration.md) / [Release criteria](10-release.md)

**Owner** — frontend, with protocol and engine reviewers. **Depends on** — P11 for integers, arrays, structures and fields.

Nothing outside this repository depends on the old syntax, so it does not have to stay accepted. Convert the examples to the unified syntax, then delete the old frontends. Where another plan page still promises unchanged legacy output or a compatibility wrapper, this page replaces it.

| No longer required | Still required |
|---|---|
| Old syntax, commands and wrappers | No verdict becomes weaker, and no `HOLDS` appears that the old root did not have |
| Identical output bytes, check JSON v1, gas and artifact identity | Every secrecy error is still reported, for the same flow |
| | A converted example keeps its [meaning](#convert-an-example) |

Readers for old artifacts stay until the maintainer decides otherwise ([O7](SPEC.md#persistent-artifact-compatibility), C60).

## What is missing

A family is one or two reviewable changes. They are listed in the recommended order. Numbered rules cover every family.

### Modules

The implementation checker, interpreter and lowering already handle everything here. The work is to parse these forms in a unified file and to resolve them across imports. All five families have landed.

| Family | Adds | Needs | Main risk | Rules |
|---|---|---|---|---|
| Types | Integers, arrays, structures and fields. This is P11. | — | See P11 | T1–T4, X1–X6, R6 |
| Statements | `const`, `table`, `let mut`, assignment, `if`, `for`, functions without a result | Types | Early `return` and scoping differ from the current single-`return` body | G3, X4–X6, E1 |
| Buffers | `bytes`, `b"..."`, slices, `len`, joining | Statements | Confusing `bytes` with `[u8; N]`. A byte literal without an expected type is a `Bytes<N>`. A role can compute with a buffer inside a block, but not bind or send one. | T2, L3, L4, X2, X10–X12 |
| Labels | `secret` and `public` types, `declassify` | Statements | A dropped label hides a leak. A role cannot write a label in a type or a `declassify`. It can bind a value with a label from a function or a structure, and sends it with `reveal`. | E3, E9–E12 |
| Builtins | The compiler's own functions, such as `checked_add` and `select` | Types | A user function shadowing one. A role cannot bind a `Checked<T>`. | X7–X9, M22 |

### Protocols

| Family | Adds | Needs | Main risk | Rules |
|---|---|---|---|---|
| Setup | Role bodies: `secret`, `public`, `nonce`, `let`, `random(T)` and `knows` | Types | Available in unified files for `bool`, integers of at most 512 bits, field values and `[u8; N]`. Draw order. | R3, R4, E7 |
| Group | The `group` line, `Scalar`, `Point`, their operators and `inv` | Setup and all module families, since the arithmetic is in `std/` | Available in unified files, first in the protocol. The library modules of M21 can be imported, and a role can pass its values to a function over any `Group`. An array cannot hold a scalar or a point in a role. A product with a generator can be sent whatever its scalar is. `inv` of a secret is refused unless the secret is a draw, or a copy, negation or inverse of one. Invalid encodings and `inv(0)` must still reject | M16, M19, M21, M25 |
| Secrecy | `reveal`, and the errors and warnings M0501–M0509 for leaked secrets, reused nonces and unsafe masks | Setup, Group | Available in unified files. The highest in this list: a missed flow is a lost check. The existing analyzer runs on the [engine input](#scan). Do not write a second set of rules. Helpers must keep the `$fn_` names of inlined bindings, since the analyzer uses them to see that a nonce was passed to `hash` by name. | [E3](SPEC.md#labels-in-sequential-protocols), K1, K2 |
| Goals | `threat` and `goal`: parse, resolve, type-check | Secrecy | Available in unified files. A declaration that is parsed and then ignored. Every setting and goal is in the engine input. | [J1–J7](SPEC.md#threats-and-goals), C115–C124 |
| Scan | [`milkybar scan` on a unified root](#scan) | Goals | Available in unified files. Input that differs silently from what the engine gets today. Goals of a protocol with a construct outside the engine input are `UNSUPPORTED`. | O2, J2, J7, K2 |
| Bytes | `Bytes<N>`, `++`, slices of fixed width | Buffers, Setup | Available in unified files. Wrong width accepted at a delivery. The conversions to and from `[u8; N]` are `Codec` functions of M25 | T2, L3, L4, X2, X3, R6, M25 |
| Hash | `hash`, `hash_scalar`, the `hash` line | Bytes, Group | Available in unified files. A changed tag or framing changes every digest. | Y1–Y4, M21 |
| Shapes | `verify { ... }` over all roles, `Role.name` inside it, a protocol with no steps, an empty `verify` | Setup | Available in unified files. Losing the vacuous-verdict examples by padding them. | R3, R7–R9 |
| Helpers | Functions over `Scalar`, `Point` and `Bytes`, called from roles | Group, Bytes | Available in unified files. The engine must see the inlined expression, as it does today. A function with a `let` whose result is public only through products with a generator, such as `let P = k * G; return P;`, needs a release if `k` is secret (E3), where the legacy frontend needs none. No tracked root depends on it. | N3, N4, M21. The `group` line names the two types in its module, and any other module imports them. Functions inside a role (N5) came with [state and effects](05-effects.md). |
| Secp256k1 | The second curve | Group | Available in unified files. The identity has no encoding, so sending or hashing it rejects the role (M0903). | M21, M25, V1 |
| Symmetric | `mac`, `kdf`, `aead`, `psk` | Bytes, Hash | Available in unified files. `expand` and `dec` give no `Bytes<N>` but the one of 32 bytes, since the engine has no other. A failed decryption must abort the role | Y5–Y8, V1 |
| Asymmetric | `sig`, then `kem` | Bytes, Hash | Available in unified files. ML-KEM and ECDSA must stay unavailable on the VM, not fail: they pass `check`, and a build or a run reports M1001. | Y5, Y9–Y11, O1 |
| State | `state`, `set`, `Counter`, `be_bytes` | Hash | Available in unified files, for fields of every type that a role can bind, also inside a conditional. A rejected entry must not commit. A nonce kept by a `set` is refused (K1), which the legacy frontend missed. | R4, E5, E6, T3, V1, Y12 |
| Timed | `after step`, `forward`, `healing` | Goals, Scan | Available in unified files. Corruption at the wrong step. The five roots wait for Scan. | [J8–J10](SPEC.md#compromise-after-a-step), C125–C129 |
| Tools | `run` with `--trace`, `--tamper` and `--drop`, gas reports for tests, `fuzz` and `lower ct` on unified roots | Scan | Available on unified roots. Scripts silently test less, so a fault that changes nothing is an error, and `fuzz` refuses a protocol that its reference runtime cannot run. | O1. No example waits for it, but the [deletions](#what-can-be-deleted) do. |

Groups do not have to wait for the generic `Group` trait. M21 fixes what the `group` line means, and its types can implement the trait once traits exist.

## Why this order

- **Modules first.** Every group, hash and primitive operation is written in `lib/lang`. A unified program can only import those files once they parse as unified modules.
- **Group before Bytes and Hash.** Almost every root declares a group. With Group, Secrecy, Goals and Scan in place, the first batch of examples converts together with its verdicts.
- **Scan before Hash.** Later families then convert their examples in the same change and compare verdicts at once. Converting without `scan` would leave the verdicts untested.

### Goals and Timed

Three rules are stricter than the legacy frontend. No tracked root depends on the difference.

| Decision | Legacy behaviour | Rules and cases | Family |
|---|---|---|---|
| `check` reports a goal without an acceptance condition and a `healing` value that is already bound | Only `scan` reports M0802 | J3, C118, C127 | Goals, Timed |
| Reject a repeated setting, a goal of a role with itself, and an agreement on two types | Accepted | J1, J3, C116, C118 | Goals |
| A role without a session count has the largest one, also for M0502 | `scan` does this, `check` assumes one session | J2, C123 | Goals |

The threat block must reach the secrecy stage, because M0502 depends on it. `milkybar-proto-manifest-5` has no field for `interleave`, `rom`, a timed corruption, the step of a timed goal or the expression of `never`. A unified build that contains one stays unsupported until a nested format can record it. `run` and `scan` do not need the manifest for this.

## Figures

A root is listed until the unified frontend accepts it, or rejects it for a reason other than syntax or a missing feature. Needs are read from the root's syntax tree. *Unlocked in order* counts the roots for which that family is the last one missing. A rejected example counts as unlocked once its real error can be reported.

Regenerate with this command. The test fails without `MILKYBAR_BLESS` when the figures are out of date.

```sh
MILKYBAR_BLESS=1 cargo test --release --locked -p milkybar-cli --test legacy_families
```

<!-- figures: begin -->

0 protocol roots (0 accepted, 0 rejected on purpose) and 0 modules.

| Family | Protocols that need it | Unlocked in order | Modules that need it | Unlocked in order |
|---|---:|---:|---:|---:|
| Types | 0 | 0 | 0 | 0 |
| Statements | 0 | 0 | 0 | 0 |
| Buffers | 0 | 0 | 0 | 0 |
| Labels | 0 | 0 | 0 | 0 |
| Builtins | 0 | 0 | 0 | 0 |
| Setup | 0 | 0 | 0 | 0 |
| Group | 0 | 0 | 0 | 0 |
| Secrecy | 0 | 0 | 0 | 0 |
| Goals | 0 | 0 | 0 | 0 |
| Scan | 0 | 0 | 0 | 0 |
| Bytes | 0 | 0 | 0 | 0 |
| Hash | 0 | 0 | 0 | 0 |
| Shapes | 0 | 0 | 0 | 0 |
| Helpers | 0 | 0 | 0 | 0 |
| Secp256k1 | 0 | 0 | 0 | 0 |
| Symmetric | 0 | 0 | 0 | 0 |
| Asymmetric | 0 | 0 | 0 | 0 |
| State | 0 | 0 | 0 | 0 |
| Timed | 0 | 0 | 0 | 0 |

<details><summary>Every root, by the families it needs</summary>

| Families | Roots |
|---|---|

</details>

<!-- figures: end -->

## Scan

`scan` takes a `milkybar_core::ast::Protocol` with every helper already inlined. This is frontend work only. The engine and its verdicts do not change.

1. **Build the same input.** `Plan::engine_input` in `milkybar-proto` translates the checked program into that `Protocol`: `group` lines, roles, steps, sends and verification. It inlines module functions with the limits of [expand.rs](../../crates/milkybar-core/src/expand.rs) and keeps source positions. A value without a counterpart, such as an integer or the result of a loop, is an opaque value that lists what it depends on. The secrecy stage reads this input. It holds the `threat` block and every goal. If it does not hold a construct exactly, `scan` runs no engine and reports every goal as `UNSUPPORTED`, naming the construct. A secrecy error does not stop `scan`.
2. **Replay on the compiled program.** The replay of a `VIOLATED`, and `--engine vm`, read the generator's `Generated` record. `Program::for_replay` provides the same entries, messages, assertion sites and positions from [direct lowering](09c-lowering.md). It also lowers a program with a secrecy error, because this code only shows the attack and is never published.

While the old parser exists, the first part has an exact test. A converted root must produce the same `Protocol` as the old one, apart from positions, split sends and `: Scalar` on a binding of literals.

## Convert an example

| Old form | Converted form |
|---|---|
| `A -> B: x, y;` | `A -> B: x; A -> B: y;` |
| No `group` line, but scalars, points or a hash without a `hash` line | Add `group G = Ristretto255;`, or the form without a name if `G` is taken |
| `0x0102` as bytes, `Bool`, `Bytes` | `b"\x01\x02"`, `bool`, `Bytes<32>` |
| `fn` inside the protocol, ending in an expression | Module function with `return` |
| Any declaration order | Roles, steps, verification, then threat and goals |

[`milkybar-convert`](../../crates/milkybar-convert/README.md) prints a legacy file in the converted form, with its comments, and lists the choices this table leaves open. Its tests read the output back with the legacy parser and compare the syntax trees.

Splitting the sends leaves the output of `run` and `scan` unchanged on every example that has such a send.

Every module in `lib/lang` and `examples/lang` is converted in place. The text is valid in both languages, because generated code still reads it with the old parser. [`preview_library.rs`](../../crates/milkybar-lang/tests/preview_library.rs) requires the same typed program from both frontends. The only changes were `let x: bytes = b"..";` where the type was left out, and another name for a local called `pub`.

A protocol root is converted in place by the change that lands the last family it needs. All 177 are converted, and 82 of them needed no change. The legacy parser cannot read a function outside a protocol, so the tests of that parser read the old text of the 21 that have one. `unified_roots.rs` in `milkybar-cli` converts each root that still waits in memory. The unified frontend must accept it, reject it with a paired code, or lack a family that the root needs. A small protocol for each family shows whether the frontend has it, so no root stays skipped after its families land. A root that no longer waits gets checks 2 to 5 below.

`conversion.rs` in `milkybar-cli` checks every root that is converted in place:

1. Replace the example in place, and keep the old text under `crates/milkybar-cli/tests/conversion/` with the same relative path. The test pairs the two files and fails if either is missing. An example that the unified frontend reads without a change needs its old text too.
2. **Check.** Both are accepted, or both are rejected with the same code at the corresponding statement. Where the two frontends use different codes for one error, list the pair with a reason.
3. **Secrecy.** The same M05xx errors and warnings, and the same M0801 and M0803, in the same order, for the same names at the corresponding statements. Parentheses that a name does not need do not count, since a converted text has only those that it needs. If the unified frontend stops at an earlier error, only that error is compared.
4. **Run.** With one seed, the same outcome, the same failing assertion, and the same step, sender, receiver, name and value for each delivery. This is repeated with a changed bit in each message, so that assertions fail, and without each message, so that its receiver waits. The unified side runs on the interpreter and on the VM, each against the old session.
5. **Scan.** The same engine input. The input includes the threat block and the goals. With one seed, `scan` on the converted text also gives the exit code and the report for each goal that the legacy `scan` gave for the old one, apart from its line and the gas and identity of the replayed program. A `HOLDS` or `VIOLATED` that becomes `UNKNOWN` fails as well. A root with a secrecy error has no accepted program, so only its reports are compared.
6. Change a sent value and a `reveal` in a copy, and show that each one fails with the root and the stage. Do the same with a setting of the threat block and a goal, if it has them.

The legacy results of `scan`, `run`, `fuzz` and `compile` are kept in [tests/frozen](../../crates/milkybar-cli/tests/frozen/provenance.txt), since no command gives them any more. `sessions.txt` keeps what the generator gives for each root and for the protocols of [tests/inline](../../crates/milkybar-cli/tests/inline), which hold what no example combines: the order of the entries, messages and draws, the check over all roles, and the session without a fault, with each message changed and with each message withheld. The interpreter and the VM are each compared with it. `leaks.txt` keeps the statement behind each secrecy error that stopped `compile`. Do not write any of them again. The files `expected*.txt` do not change. `examples/checks/paired_echo.mb` is pinned by a [certificate](../../certs/README.md). It needed no change.

## What can be deleted

The commands `compile`, `vm-run`, `lex`, `parse`, `lang`, `lower compile`, `lower run` and `lower run-tests`, the option `--unified` and check JSON v1 are gone since the [default switch](10-release.md#retired-commands). What is left are libraries.

Delete a part once everything in the second column has moved. The last column names the final family it waits for.

| Part | Still used by | After |
|---|---|---|
| Protocol lexer and parser, `milkybar-core` `lexer.rs`, `token.rs`, `parser.rs` | `milkybar-convert`, the generator, and the tests below | Those tests |
| Helper expansion, `expand.rs` | The parser. Its inlining moves into the code that builds the engine input. | Helpers |
| Generator, `milkybar-proto` `generate.rs`, `emit.rs`, `prims.rs`, `gaps.rs`, and the text path in `artifact.rs` and `drive.rs` | The tests of `milkybar-cli` that end the list below. [Texts that it gave](../../crates/milkybar-proto/tests/expected/provenance.txt) are kept for `milkybar-proto`. | Those tests |
| Plan translation, `plan/legacy.rs` | The conversion checks in `milkybar-cli` | With the generator |
| Implementation lexer and parser, `milkybar-lang` `lexer.rs`, `token.rs`, `parser.rs` | Generated code, `schemes.rs`, `audit.rs` and tests. The unified parser already calls it for numbers, so keep that part. | All module families and the generator |
| Loader, `module.rs` `compile_root` and `compile_bundle` | The same. Path handling stays. | With that parser |

`milkybar-lower-manifest-4`, `milkybar-lower-map-2` and `milkybar-proto-manifest-5` stay, because unified builds contain them. The readers of `milkybar-lower-manifest-2`, `milkybar-lower-manifest-3` and `milkybar-lower-map-1` stay for older builds ([O7](SPEC.md#persistent-artifact-compatibility)). Their writers went with `compile` and `lower compile`, and unit tests of the readers keep a copy. [Artifacts that earlier compilers wrote](../../crates/milkybar-cli/tests/fixtures/artifacts) are kept as files, so their tests need no writer. Do not regenerate them.

These tests and tools read or write old syntax and must be converted with the family they exercise, not dropped:

- Protocols written inside Rust tests. List them with `grep -rlE 'protocol [A-Za-z]+ *\{' crates conformance --include='*.rs'`. Most are in the attack engine, `expand.rs` and `analyzer.rs`. [`core_inputs.rs`](../../crates/milkybar-proto/tests/core_inputs.rs) compares the engine input and the verdicts of each protocol in the tests of `milkybar-core`, and of each that `false_holds_gen.rs` writes, with those of its converted text.
- `false_holds_gen.rs`, which writes random protocols, and `measure-scaling.sh`, which writes large ones.
- `conformance/tests/support/protocol.rs`. The vectors themselves do not change.
- `shared_expressions.rs` and `frontend_smoke.rs`. Keep their malformed inputs as unified cases.
- `legacy_families.rs`, `unified_roots.rs` and `common/parsed.rs`, which go with the parsers and the converter. `conversion.rs` and `inline_protocols.rs` stay. They need no legacy parser, since they read the [saved trees](../../crates/milkybar-core/tests/trees/provenance.txt), the old texts, and `refusals.txt` for the errors of a text without a tree. Only their tests named `the_legacy_generator_still_...` go with the generator, with the one of `unified_builds.rs` and `common/generated.rs`.

### Keep as an independent reference

- **`milkybar-core` `runtime.rs`.** It runs a protocol on separate curve libraries without the generator, the lowering or the VM. Feed it the engine input. It is the only independent answer for whole sessions.
- **`analyzer.rs` and `ast.rs`.** The analyzer becomes the secrecy stage. The syntax tree remains the input of the engine.
- **The language interpreter**, compared with the VM.
- **`milkybar-cert`**, the conformance vectors, and the ProVerif and Tamarin models with their expected results.

The generator is not independent, since it shares the checker and lowering with the direct path. It is still the best check on direct lowering while families are landing, so delete it after the last one.

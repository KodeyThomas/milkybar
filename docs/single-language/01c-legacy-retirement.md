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
| Group | The `group` line, `Scalar`, `Point`, their operators and `inv` | Setup and all module families, since the arithmetic is in `std/` | Available in unified files, first in the protocol. Another module can import the two types of the library module of M21 and nothing else of it, and an array cannot hold a scalar or a point in a role. A product with a generator can be sent whatever its scalar is. `inv` of a secret is refused unless the secret is a draw, or a copy, negation or inverse of one. Invalid encodings and `inv(0)` must still reject | M16, M19, M21, M25 |
| Secrecy | `reveal`, and the errors and warnings M0501–M0509 for leaked secrets, reused nonces and unsafe masks | Setup, Group | Available in unified files. The highest in this list: a missed flow is a lost check. The existing analyzer runs on the [engine input](#scan). Do not write a second set of rules. Commitments, M0507 and M0508 wait for Hash, and the warning of M0502 about AEAD nonces for Symmetric. Helpers must keep the `$fn_` names of inlined bindings, since the analyzer uses them to see that a nonce was passed to `hash` by name. | [E3](SPEC.md#labels-in-sequential-protocols), K1, K2 |
| Goals | `threat` and `goal`: parse, resolve, type-check | Secrecy | Available in unified files, without `after step`, `forward` and `healing`, which wait for Timed. A declaration that is parsed and then ignored. Every setting and goal is in the engine input, but no command decides a goal of a unified root before Scan. | [J1–J7](SPEC.md#threats-and-goals), C115–C124 |
| Scan | [`milkybar scan` on a unified root](#scan) | Goals | Input that differs silently from what the engine gets today | O2, J2, J7 |
| Bytes | `Bytes<N>`, `++`, slices of fixed width | Buffers, Setup | Available in unified files. Wrong width accepted at a delivery. The conversions to and from `[u8; N]` are `Codec` functions of M25 and wait for traits | T2, L3, L4, X2, X3, R6, M25 |
| Hash | `hash`, `hash_scalar`, the `hash` line | Bytes, Group | A changed tag or framing changes every digest | Y1–Y4, M21 |
| Shapes | `verify { ... }` over all roles, `Role.name` inside it, a protocol with no steps, an empty `verify` | Setup | Available in unified files. Losing the vacuous-verdict examples by padding them. Their verdicts (C113, C114) and M0802 (C112, C114) wait for Goals and Scan. | R3, R7–R9 |
| Helpers | Functions over `Scalar`, `Point` and `Bytes`, called from roles | Group, Bytes | Available in unified files. The engine must see the inlined expression, as it does today. A function with a `let` whose result is public only through products with a generator, such as `let P = k * G; return P;`, needs a release if `k` is secret (E3), where the legacy frontend needs none. No tracked root depends on it. | N3, N4, M21. The `group` line names the two types in its module, and any other module imports them. Functions inside a role (N5) wait for [state and effects](05-effects.md). |
| Secp256k1 | The second curve | Group | Available in unified files. The identity has no encoding, so sending it rejects the sender (M0903). The error for hashing it waits for Hash. | M21, M25, V1 |
| Symmetric | `mac`, `kdf`, `aead`, `psk` | Bytes, Hash | A failed decryption must abort the role | Y5–Y8, V1 |
| Asymmetric | `sig`, then `kem` | Bytes, Hash | ML-KEM and ECDSA must stay unavailable on the VM, not fail | Y5, Y9–Y11, O1 |
| State | `state`, `set`, `Counter`, `be_bytes` | Hash | A rejected entry must not commit | R4, E5, E6, T3, V1, Y12 |
| Timed | `after step`, `forward`, `healing` | Goals, Scan | Corruption at the wrong step | [J8–J10](SPEC.md#compromise-after-a-step), C125–C129 |
| Tools | `run` with `--trace`, `--tamper` and `--drop`, gas reports for tests, `fuzz` and `lower ct` on unified roots | Scan | Scripts silently test less | O1. No example waits for it, but the [deletions](#what-can-be-deleted) do. |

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

162 protocol roots (132 accepted, 30 rejected on purpose) and 0 modules.

| Family | Protocols that need it | Unlocked in order | Modules that need it | Unlocked in order |
|---|---:|---:|---:|---:|
| Types | 0 | 0 | 0 | 0 |
| Statements | 0 | 0 | 0 | 0 |
| Buffers | 0 | 0 | 0 | 0 |
| Labels | 0 | 0 | 0 | 0 |
| Builtins | 0 | 0 | 0 | 0 |
| Setup | 162 | 0 | 0 | 0 |
| Group | 159 | 0 | 0 | 0 |
| Secrecy | 162 | 0 | 0 | 0 |
| Goals | 144 | 0 | 0 | 0 |
| Scan | 144 | 52 | 0 | 0 |
| Bytes | 96 | 2 | 0 | 0 |
| Hash | 89 | 61 | 0 | 0 |
| Shapes | 15 | 10 | 0 | 0 |
| Helpers | 13 | 13 | 0 | 0 |
| Secp256k1 | 4 | 2 | 0 | 0 |
| Symmetric | 5 | 5 | 0 | 0 |
| Asymmetric | 9 | 9 | 0 | 0 |
| State | 3 | 3 | 0 | 0 |
| Timed | 5 | 5 | 0 | 0 |

<details><summary>Every root, by the families it needs</summary>

| Families | Roots |
|---|---|
| Setup, Group, Secrecy, Goals, Scan | `examples/checks/`: paired_echo<br>`examples/corpus/`: blind_otp_secure, blinding_inv, chaum_pedersen, elgamal_exchange, linear_secret_relation_leak, multiple_generators_distinct, nonce_bias_two_equations, nonce_fixed_zero, nonce_reuse, nonce_reuse_cross_session_role, okamoto, pedersen_commitment_rerandomize, pedersen_hiding, pedersen_opening, prod3_leak, product_row_single, product_rows_unknown_factor, ratio_composite_divisor, schnorr_interactive, trap_nonce_point_reuse, trap_point_dlog, trap_two_fresh_nonces, vacuous_corrupt_goal<br>`examples/docs/`: chaum_pedersen, elgamal_exchange, pedersen_hiding, pedersen_opening<br>`examples/goals/`: bad_ecdh_leak, bad_mask_cancel, bad_nonce_reuse, schnorr, unbound_echo, unsound_no_challenge<br>`examples/heldout/`: p01_inv_mask, p02_product, p03_related_nonce, p05_shares, p08_point_secret_scalar_mult, p09_cross_session_nonce, p10_inv_eq, p11_square, q01_inv_plus, q02_inv_sum, q06_point_secret, q08_xor_like, q09_point_dl, r01_public_dh_tag, r03_linear_tag, r04_point_tag, r05_mult_tag, r06_inv_tag |
| Setup, Secrecy, Goals, Scan, Bytes | `examples/bytes/`: halves, short_nonce |
| Setup, Group, Secrecy, Goals, Scan, Bytes, Hash | `examples/bytes/`: half_key<br>`examples/concurrent/`: blind_schnorr, musig_2of2, nonce_fold, response_sum, unblind_offset<br>`examples/corpus/`: commit_reveal, commit_reveal_trusted_ok, fs_challenge_binds_decoy, interleaving_dual_confirmation, kex_identity_point_attack, kex_static_auth_fix_ok, key_confusion_unknown_key_share, multiple_generators_mask_trap, nonce_deterministic_reuse, or_proof, or_proof_hvzk_inexpressible, reflection_role_bound_fix_ok, reflection_symmetric, reflection_tag_confirmation, replay_fiat_shamir, replay_fs_verifier_nonce_ok, schnorr_fiat_shamir, trap_salted_commit, vacuous_verify_commuted_tautology, vacuous_verify_tautology, weak_fiat_shamir, weak_fs_alias_challenge, weak_fs_challenge_before_commit, weak_fs_constant_challenge, weak_fs_missing_message_binding, weak_fs_random_mask, weak_fs_statement_not_bound_random, weak_fs_wrapped_challenge<br>`examples/docs/`: constant_challenge, replay_fiat_shamir, trap_salted_commit, vacuous_verify, weak_fiat_shamir<br>`examples/goals/`: blind_schnorr, commit_reveal, half_aggregate, musig_2of2, schnorr_fiat_shamir, two_signers<br>`examples/heldout/`: p04_kdf_public, p06_mitm_dh, p07_hash_of_wire_secret, q03_ecdsa_nonce_reuse, q04_seed_reveal, q05_hash_pad_dh, q07_double_hash, q10_challenge_resp_auth, q11_no_nonce_auth, r02_unbound_field, r07_two_step_relay, r08_dh_mac_bound_tag<br>`examples/primitives/`: hash_commit_group |
| Setup, Group, Secrecy, Bytes, Hash | `examples/`: bad_unblinded_hash, commit_reveal |
| Setup, Secrecy, Goals, Scan, Bytes, Hash | `examples/primitives/`: hash_commit |
| Setup, Group, Secrecy, Goals, Scan, Bytes, Hash, Shapes | `examples/bytes/`: split_key<br>`examples/corpus/`: dh_mac_hash, dh_unauth<br>`examples/docs/`: dh_mac_hash |
| Setup, Group, Secrecy, Goals, Scan, Shapes | `examples/corpus/`: generator_basis_difference_leak, generator_basis_sum_leak, vacuous_empty_verify<br>`examples/docs/`: corrupt_goal, unsupported_goals |
| Setup, Group, Secrecy, Bytes, Hash, Shapes | `examples/`: diffie_hellman |
| Setup, Group, Secrecy, Bytes, Hash, Shapes, Helpers | `examples/`: bad_fn_hash_scalar |
| Setup, Group, Secrecy, Bytes, Hash, Helpers | `examples/`: bad_fn_nonce_hash_blinded, bad_fn_nonce_hash_double, bad_fn_nonce_hash_linear, bad_fn_nonce_hash_revealed, fn_macro, fn_macro_combine_alias, fn_macro_commit_named_arg, fn_macro_hash_dlog_gen, fn_macro_hash_secret_tweak, fn_macro_named_result_reveal, fn_macro_named_result_unrevealed, fn_macro_nonce_hash_blind |
| Setup, Group, Secrecy, Bytes, Hash, Shapes, Secp256k1 | `examples/groups/`: diffie_hellman_secp256k1 |
| Setup, Group, Secrecy, Bytes, Hash, Secp256k1 | `examples/groups/`: commit_reveal_secp256k1 |
| Setup, Group, Secrecy, Goals, Scan, Bytes, Symmetric | `examples/primitives/`: kdf_confusion, kdf_labels, nonce_reuse, psk_channel, psk_corrupt |
| Setup, Group, Secrecy, Goals, Scan, Secp256k1, Asymmetric | `examples/primitives/`: signed_dh_bip340, unbound_dh_bip340 |
| Setup, Group, Secrecy, Goals, Scan, Asymmetric | `examples/primitives/`: kem_static, kem_static_mlkem, kem_unsigned, signed_dh, signed_kem, signed_kem_ecdsa, unbound_dh |
| Setup, Group, Secrecy, Goals, Scan, Bytes, Hash, State | `examples/state/`: ratchet, sequence, sequence_unchecked |
| Setup, Group, Secrecy, Goals, Scan, Bytes, Hash, Shapes, Timed | `examples/corpus/`: dh_static_key<br>`examples/goals/`: diffie_hellman<br>`examples/timed/`: forward_secrecy |
| Setup, Group, Secrecy, Goals, Scan, Bytes, Hash, Timed | `examples/timed/`: corrupt_after, healing |

</details>

<!-- figures: end -->

## Scan

`scan` takes a `milkybar_core::ast::Protocol` with every helper already inlined. This is frontend work only. The engine and its verdicts do not change.

1. **Build the same input.** `Plan::engine_input` in `milkybar-proto` translates the checked program into that `Protocol`: `group` lines, roles, steps, sends and verification. It inlines module functions with the limits of [expand.rs](../../crates/milkybar-core/src/expand.rs) and keeps source positions. A value without a counterpart, such as an integer or the result of a loop, is an opaque value that lists what it depends on. The secrecy stage reads this input. It holds the `threat` block and every goal. What remains for `scan`: report every goal as `UNSUPPORTED` if the input has an opaque value, naming the construct. Never leave it out.
2. **Replay on the compiled program.** The replay of a `VIOLATED`, and `--engine vm`, read the generator's `Generated` record. Provide the same entries, messages, assertion sites and positions from [direct lowering](09c-lowering.md).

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

Every module in `lib/lang` and `examples/lang` is converted in place. The text is valid in both languages, because generated code and the `lang` commands still read it with the old parser. [`preview_library.rs`](../../crates/milkybar-lang/tests/preview_library.rs) requires the same typed program from both frontends. The only changes were `let x: bytes = b"..";` where the type was left out, and another name for a local called `pub`.

A protocol root is converted in place by the change that lands the last family it needs. The seven that need only Setup, Group, Secrecy and Secp256k1 are converted. Six of them needed no change. The eight that also need only Shapes and Helpers are converted too. The legacy parser cannot read a function outside a protocol, so the tests and scripts of the legacy tools read the old text of these. For the roots that still wait, `unified_roots.rs` in `milkybar-cli` converts each one in memory. The unified frontend must accept it, reject it with a paired code, or lack a family that the root needs. A small protocol for each family shows whether the frontend has it, so no root stays skipped after its families land. A root that no longer waits gets checks 2 to 5 below.

A root with a threat block or a goal waits for Scan. Many of them already read the same in both languages. They stay in the [figures](#figures) and need no old text until a `scan` can compare their verdicts.

`conversion.rs` in `milkybar-cli` checks every root that is converted in place:

1. Replace the example in place, and keep the old text under `crates/milkybar-cli/tests/conversion/` with the same relative path. The test pairs the two files and fails if either is missing. An example that the unified frontend reads without a change needs its old text too.
2. **Check.** Both are accepted, or both are rejected with the same code at the corresponding statement. Where the two frontends use different codes for one error, list the pair in `meaning.rs`. The pairs so far are an unknown name, a duplicate name, a draw in a function, recursion, a wrong type and a wrong number of arguments. The unified frontend finds these with the checker of the language, which has its own codes.
3. **Secrecy.** The same M05xx errors and warnings, and the same M0801 and M0803, in the same order, for the same names at the corresponding statements. Parentheses in a name do not count, since a converted text has only those that it needs. If the unified frontend stops at an earlier error, only that error is compared.
4. **Run.** With one seed, the same outcome, the same failing assertion, and the same step, sender, receiver, name and value for each delivery. This is repeated with a changed bit in each message, so that assertions fail.
5. **Scan.** The same engine input. The input includes the threat block and the goals. Verdicts and replay status are compared once Scan lands. A `HOLDS` or `VIOLATED` that becomes `UNKNOWN` fails as well.
6. Change a sent value and a `reveal` in a copy, and show that each one fails with the root and the stage. Do the same with a setting of the threat block and a goal, if it has them.

Rows in `compatibility_baseline.rs` may change position, but not code or outcome. The files `expected*.txt` do not change. `examples/checks/paired_echo.mb` is pinned by a [certificate](../../certs/README.md), so convert it on its own and record the certificate again.

## What can be deleted

Delete a part once everything in the second column has moved. The last column names the final family it waits for.

| Part | Still used by | After |
|---|---|---|
| Protocol lexer and parser, `milkybar-core` `lexer.rs`, `token.rs`, `parser.rs` | `check`, `run`, `scan`, `compile`, `vm-run`, `fuzz`, `lex`, `parse`, `milkybar-record`, and the tests below | All protocol families and Tools |
| Helper expansion, `expand.rs` | The parser. Its inlining moves into the code that builds the engine input. | Helpers |
| Generator, `milkybar-proto` `generate.rs`, `emit.rs`, `prims.rs`, `gaps.rs`, and the text path in `artifact.rs` and `drive.rs` | `compile`, `run`, `vm-run`, `fuzz`, attack replay, `--engine vm`, `milkybar-host`, `milkybar-symvm` | All protocol families, with Tools |
| Plan translation, `plan/legacy.rs` | `milkybar-proto/tests/plan.rs` and the conversion checks in `milkybar-cli` | With the generator |
| Implementation lexer and parser, `milkybar-lang` `lexer.rs`, `token.rs`, `parser.rs` | `lang`, `lower`, `lib/lang`, generated code, `schemes.rs`, `audit.rs`. The unified parser already calls it for types and numbers, so keep those parts. | All module families and the generator |
| Loader, `module.rs` `compile_root` and `compile_bundle` | The same. Path handling stays. | With that parser |
| Commands `compile`, `vm-run`, `lex`, `parse`, `lang ...`, `lower compile`, `run`, `run-tests`, and the wrong-dialect hint in `diag.rs` | Scripts in `scripts/`, CI, CLI tests | Tools |
| `--unified` and the check JSON v1 writer | The same | Last, with the [default switch](10-release.md#default-switch) |
| Reader and writer of artifacts outside a build directory | `compile`, `lower exec` | Decision on O7 |

`milkybar-lower-manifest-2`, `milkybar-lower-manifest-3`, `milkybar-lower-map-1` and `milkybar-proto-manifest-5` stay, because unified builds contain them.

These tests and tools read or write old syntax and must be converted with the family they exercise, not dropped:

- Protocols written inside Rust tests. List them with `grep -rlE 'protocol [A-Za-z]+ *\{' crates conformance --include='*.rs'`. Most are in the attack engine, `expand.rs` and `analyzer.rs`.
- `false_holds_gen.rs`, which writes random protocols, and `measure-scaling.sh`, which writes large ones.
- `conformance/tests/support/protocol.rs`. The vectors themselves do not change.
- `shared_expressions.rs`, `frontend_smoke.rs` and `check_json_cli.rs`. Keep their malformed inputs as unified cases.
- `compatibility_baseline.rs`, which becomes the inventory of the one frontend, and `legacy_families.rs`, `unified_roots.rs` and `conversion.rs` with the old texts, which go with the parsers.

### Keep as an independent reference

- **`milkybar-core` `runtime.rs`.** It runs a protocol on separate curve libraries without the generator, the lowering or the VM. Feed it the engine input. It is the only independent answer for whole sessions.
- **`analyzer.rs` and `ast.rs`.** The analyzer becomes the secrecy stage. The syntax tree remains the input of the engine.
- **The language interpreter**, compared with the VM.
- **`milkybar-cert`**, the conformance vectors, and the ProVerif and Tamarin models with their expected results.

The generator is not independent, since it shares the checker and lowering with the direct path. It is still the best check on direct lowering while families are landing, so delete it after the last one.

# 14 · Audit the draft against the compiler

[Index](README.md) / [Specification](SPEC.md) / [Conformance cases](10a-conformance.md) / [Known limitations](12a-known-limitations.md)

Before you sign off the [draft](SPEC.md), check where it and the compiler disagree. This page lists those places, the behaviour I found no test for, and what no command lets you ask for yet.

The audit read source and tests at `a8cd3ced`. It ran no compiler and no tests, so it says nothing new about soundness. It isn't complete either: a rule with no row here hasn't been proved correct. For the test behind each case, use the [conformance page](10a-conformance.md#covered).

| Status | What it means | What closes it |
|---|---|---|
| Divergent | A rule or a page says one thing and the source does another | Change the text or the code |
| Unsupported | You can write it, and the tool says it can't build, run or decide it | Implement it, or list it in [known limitations](12a-known-limitations.md) |
| Future | A rule names something that no command offers | Add the surface, or keep the rule marked as not offered. Nothing here is scheduled. |
| Untested | The source handles it, or a rule requires it, and I found no test that asserts it | Add a test |

## Find your rule family

| Family | What needs attention |
|---|---|
| [Status, source, names](#status-source-and-names) | Clauses about the retired syntax; a few rejections without tests |
| [Types and algebra](#types-and-algebra) | Bare `Bytes`; custom integer limits |
| [Effects and labels](#effects-and-labels) | Only the legacy clauses above |
| [Protocols and execution](#protocols-and-execution) | One session per `run` |
| [Threats, goals, verdicts](#threats-goals-and-verdicts) | Persistent state is never decided, and two pages don't say so |
| [Primitives](#primitives) | Ed25519 rejection cases |
| [Events](#events) | No replay from recorded draw slots |
| [Outcomes, builds, projects](#outcomes-builds-and-projects) | Retired behaviour in O4, O7 and O9; a stale conformance note |
| [Conformance cases](#conformance-cases) | Parts of seven cases have no assertion |
| [Library and CI](#library-and-ci-findings) | Found while writing the library reference |

[#510](https://github.com/KodeyThomas/milkybar/pull/510) is a draft that rewrites some of the rules below. A row marked "fixed in #510" stays open until it merges.

## Status, source and names

| Rules | Status | Finding | Evidence |
|---|---|---|---|
| [S1](SPEC.md#status), the Legacy scope row, [L1](SPEC.md#source), L3, [G3](SPEC.md#grammar), [E6](SPEC.md#effects), E7, [R3](SPEC.md#protocols) | Divergent | They still keep behaviour for "legacy" paths, helpers or update rules, and the retired syntax is rejected. #510 lists these as open questions. | [Default switch](10-release.md#default-switch) |
| [L1](SPEC.md#source) | Untested | Source that isn't UTF-8 is refused when it's read. Of the reserved words, the checker tests use only `let` as a name. | [root.rs](../../crates/milkybar-cli/src/root.rs), [`malformed_modules_are_rejected`](../../crates/milkybar-lang/tests/preview_check.rs) |
| [G3, G4](SPEC.md#grammar) | Untested | A `role`, `step` or `fn` nested inside a function or a step | — |
| [N2](SPEC.md#names) | Untested | A second protocol in one module | [parse.rs](../../crates/milkybar-lang/src/preview/parse.rs) |
| [N5](SPEC.md#who-owns-a-name) | Untested | A call of a role helper from another role. A call from a module function is tested. | [`a_helper_belongs_to_its_role_and_its_names_are_its_own`](../../crates/milkybar-proto/tests/helpers.rs) |
| [R1](SPEC.md#protocols) | Untested | Two steps with one name. Two roles with one name are tested. | [parse.rs](../../crates/milkybar-lang/src/preview/parse.rs) |

## Types and algebra

| Rules | Status | Finding | Evidence |
|---|---|---|---|
| [T2](SPEC.md#types) | Divergent, fixed in #510 | "Legacy `Bytes` means `Bytes<32>`". A bare `Bytes` is refused; write the width. | [`only_a_supported_type_is_drawn`](../../crates/milkybar-lang/tests/preview_setup.rs), [`x10_a_width_is_a_constant_from_1_to_65536`](../../crates/milkybar-lang/tests/preview_bytes.rs) |
| [M21](SPEC.md#legacy-group-declarations) | Divergent, fixed in #510 | The "No `group` line" row refers to the existing legacy rules. `Scalar` and `Point` are unsupported without the line. | [`the_group_types_need_a_group_line_or_an_import`](../../crates/milkybar-lang/tests/preview_group.rs) |
| [T8](SPEC.md#wide-integers), [H6](SPEC.md#role-families-and-composition), [H18](SPEC.md#bounds) | Future | No command takes a custom profile. Its limits are tested in process only. | [Commands](12a-known-limitations.md#commands), [`c87_a_profile_limits_what_an_entry_sends`](../../crates/milkybar-proto/tests/families.rs) |

Other type and algebra gaps a program can hit are listed under [Language](12a-known-limitations.md#language).

## Effects and labels

I found no divergence in E1–E12 beyond the legacy clauses above. The label checks refuse or warn; they give no [secrecy verdict](SPEC.md#outcomes). What `scan` can't read is listed under [Protocols with steps](12a-known-limitations.md#protocols-with-steps).

## Protocols and execution

| Rules | Status | Finding | Evidence |
|---|---|---|---|
| [Q2](SPEC.md#quota), [R4](SPEC.md#protocols) | Future | `run` plays one session, so you can't watch committed state reach a second one from the command line. | [Commands](12a-known-limitations.md#commands), [`c17_the_third_session_of_quota_gets_nothing`](../../crates/milkybar-proto/tests/state.rs) |

## Threats, goals and verdicts

A protocol that uses `state`, `set`, a `Counter`, an ordering comparison or `be_bytes` checks and runs, but every goal is `UNKNOWN`. The same happens when a protocol builds bytes with a literal, `++` or a slice and also declares a primitive or a `psk`. [J7](SPEC.md#verdicts) allows `UNKNOWN`, so these aren't wrong verdicts. They are missing from the pages a reader trusts.

| Rules | Status | Finding | Evidence |
|---|---|---|---|
| [J4](SPEC.md#secrecy-agreement-and-soundness), [J7](SPEC.md#verdicts) | Unsupported | Persistent state is not analysed, so the persistent-field claim of J4 is never decided. Not in known limitations. | [state.rs](../../crates/milkybar-core/src/attack/state.rs), [`the_engine_leaves_state_unknown`](../../crates/milkybar-core/tests/state.rs) |
| J7 | Unsupported | Built bytes together with a primitive or `psk` are not analysed. Not in known limitations. | [bytes.rs](../../crates/milkybar-core/src/attack/bytes.rs), [`short_kdf_output_has_eight_bits_even_from_a_wide_input`](../../crates/milkybar-core/src/attack/low_entropy_tests.rs) |
| J7 | Divergent | The [CLI reference](../../crates/milkybar-cli/README.md#what-scan-reads) says the engines read `Counter` and persistent fields. They reach the engine input, but no goal is decided. | The two rows above |
| J7, [K2](SPEC.md#values-outside-the-engine-input) | Divergent | The verdict table in the [root README](../../README.md) gives `UNSUPPORTED` only for `zero_knowledge` and `never`. Protocols with handlers and constructs outside the engine input get it too. | [`j7_every_goal_of_a_protocol_with_handlers_is_unsupported`](../../crates/milkybar-cli/tests/unified/events.rs), [`c109_a_construct_without_an_engine_input_is_named_and_decides_no_goal`](../../crates/milkybar-cli/tests/scan_cli.rs) |
| J7 | Untested | Soundness is `VACUOUS` when the verifier is corrupted `after step` | [driver.rs](../../crates/milkybar-core/src/attack/driver.rs) |
| [R9](SPEC.md#protocols-without-steps-or-assertions) | Untested | The correct Schnorr equation followed by `assert R == R;` gives `UNKNOWN` | — |

Two things to know when you read a result. `scan` exits 0 when every goal is `HOLDS` or `VACUOUS`, so [exit 0 isn't proof](../../crates/milkybar-cli/README.md#milkybar-scan-exit-codes) that anything holds. And the reason printed for persistent state ends in an internal milestone tag, `(WS20 part b, M4)`, that means nothing to a user.

## Primitives

| Rules | Status | Finding | Evidence |
|---|---|---|---|
| [Y9](SPEC.md#declared-primitives) | Untested | Ed25519 rejection of a non-canonical point encoding, and of a small-order key or R other than the identity key. The identity key and an out-of-range S are tested. | [ed25519_sig.mb](../../lib/lang/ed25519_sig.mb) |

ECDSA and ML-KEM are unsupported on purpose and reported as such ([Y11](SPEC.md#declared-primitives), [known limitations](12a-known-limitations.md#language)).

## Events

| Rules | Status | Finding | Evidence |
|---|---|---|---|
| [H15](SPEC.md#draws-in-handlers) | Future | A replay record may hold the consumed slots. `run` accepts only a seed. | [`h15_a_draw_without_a_recorded_slot_stops_the_run`](../../crates/milkybar-proto/tests/events.rs) |

## Outcomes, builds and projects

| Rules | Status | Finding | Evidence |
|---|---|---|---|
| [O4](SPEC.md#unified-diagnostic-stream) | Divergent, fixed in #510 | It promises that existing paths keep "check v1". Check JSON v1 is [retired](10-release.md#retired-commands). | [unified_check_cli.rs](../../crates/milkybar-cli/tests/unified_check_cli.rs) |
| [O7, O9](SPEC.md#persistent-artifact-compatibility) | Divergent, fixed in #510 | They describe `compile` and `lower compile` in the present tense. Both are refused. Their old artifacts are still read. | [`the_retired_commands_and_flags_are_refused_before_any_file_is_read`](../../crates/milkybar-cli/tests/usage_cli.rs) |
| [O4–O6](SPEC.md#unified-diagnostic-stream) | Future | The rules for a reader of the stream have no reader in the product. The tests bring their own. | [`c57_c58_a_reader_rejects_truncated_and_unknown_records`](../../crates/milkybar-cli/tests/unified_cli.rs) |
| [C09, C19](SPEC.md#conformance) | Divergent | The [conformance page](10a-conformance.md#covered) says `run` has no option to change a delivery. `--drop` withholds one and `--tamper` delivers another value of the same type. Only C09's invalid byte still needs a test harness. | [flags.rs](../../crates/milkybar-cli/src/flags.rs), [`a_converted_root_traces_and_takes_faults_as_its_old_text`](../../crates/milkybar-cli/tests/unified_tools.rs) |

## Conformance cases

The conformance page leaves "Not covered yet" empty for every case. I couldn't find assertions for these parts.

| Case | Missing assertion |
|---|---|
| [C91](SPEC.md#labels-built-ins-and-buffers) | The subject of a `match` as a sink reached through an imported function |
| [C129](SPEC.md#protocol-goals) | A build of Rekey itself. The refusal is tested on a Schnorr root. |
| [C143](SPEC.md#primitives) | `scan` of a protocol that declares ECDSA and never uses it |
| [C147](SPEC.md#mathematical-domains) | Some values in some containers: −2 is never sent inside a structure or an array |
| [C166](SPEC.md#mathematical-domains) | The case's values passed to `F::new` as `u16`, `u32`, `u64` or `u128` |
| [C167](SPEC.md#project-file-cases) | A valid project file that turns invalid while the language server runs. The opposite order is tested. |
| [C170](SPEC.md#coverage-and-diagnostics) | A rejection, a broken contract or running out of memory, reached from a step or a `verify` block. Traps there, and running out of gas in a step, are tested. |

## Library and CI findings

These come from the library reference draft, [#511](https://github.com/KodeyThomas/milkybar/pull/511). I read the cited lines and ran nothing.

| Area | Finding | Evidence |
|---|---|---|
| Errors | `chacha20_poly1305::dec` returns empty bytes for a bad tag and for a valid empty message. Declared `E.dec` rejects the entry instead ([Y8](SPEC.md#declared-primitives)). | [chacha20_poly1305.mb](../../lib/lang/chacha20_poly1305.mb) |
| Errors | `mbs_bip340_pk` and `mbs_bip340_sign` drop `ok`, so an invalid key gives zeros. #511 also reports that DHKEM leaves `k` filled when `ok` is false. | [mbs_bip340.mb](../../lib/lang/mbs_bip340.mb) |
| Interpreter budget | [Known limitations](12a-known-limitations.md#interpreter-budget) names secp256k1 and ed25519. The CI script also raises the budget for x25519, DHKEM and the `mbs_` suites. | [check-lang-libs.sh](../../scripts/check-lang-libs.sh) |
| CI inventory | The check that every function with a `secret` parameter has a `lower ct` wrapper searches for lines that start with `fn`, so it can miss a `pub fn`. | [check-lower-libs.sh](../../scripts/check-lower-libs.sh) |

## Version the language on its own

This is a proposal. Nothing in it is adopted, and it picks no release number.

Today a `build.json` and a [project file](11a-project.md) name a language, `unified-0.3`, and the compiler refuses any other value ([C62, C154](SPEC.md#conformance); [`c62_an_unknown_or_inconsistent_build_never_runs`](../../crates/milkybar-cli/tests/unified_cli.rs), [`d6_4_another_format_or_language_is_unsupported`](../../crates/milkybar-cli/tests/unified/project.rs)). The compiler has its own version, which [O7](SPEC.md#persistent-artifact-compatibility) keeps out of compatibility decisions. `--version` prints only that one, and source files name neither.

Keep the two apart:

- A **language revision** says what source means: the rules and cases of one published specification. Compare its identifier for equality. Don't infer order from it.
- A **compiler version** says which program you ran. A compiler states the revisions it accepts and refuses every other one. It never reads an old build under newer rules.

| Change | New language revision? |
|---|---|
| A rule change that refuses a valid program or changes what it means: values, bytes, draws, failure sites, secrecy diagnostics or what a verdict claims | Yes |
| A new built-in or reserved word, which can take a name your program uses ([X8](SPEC.md#built-in-functions)) | Yes |
| A new construct that leaves every valid program unchanged | Yes, and compilers can keep accepting the previous revision |
| A compiler fix that brings behaviour back to the rule, including removing a wrong `HOLDS` | No. Name it in the change notes. |
| Lifting a known limitation, or deciding a goal that was `UNKNOWN` | No |
| Gas schedule, ISA, artifact or stream format | No. Each has its own identifier. [#509](https://github.com/KodeyThomas/milkybar/pull/509) proposes rules for the formats. |

Once a revision is signed off, edit its text only where no observation changes.

## Decide before signoff

- What identifier the first signed-off revision gets, and whether `unified-0.3` builds and project files are still accepted after it.
- Whether a command on a single source file can pin a revision, or always uses the newest one the compiler has.
- Whether `--version` should list the accepted revisions.
- Whether the legacy clauses above are deleted or restated as rules about old artifacts, which are [still read](SPEC.md#persistent-artifact-compatibility).

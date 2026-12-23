# 14 · Audit the draft against the compiler

[Index](README.md) / [Specification](SPEC.md) / [Conformance cases](10a-conformance.md) / [Known limitations](12a-known-limitations.md)

Before you sign off the [draft](SPEC.md), check where it and the compiler disagree. This page lists those places, the behaviour I found no test for, and what no command lets you ask for yet.

The audit read source, tests and CI scripts, last checked against `main` at `adc0f5507`. It ran no compiler and no tests, so it says nothing new about soundness. It isn't complete either: a rule with no row here hasn't been proved correct. For the test behind each case, use the [conformance page](10a-conformance.md#covered).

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
| [Types and algebra](#types-and-algebra) | Custom profiles |
| [Effects and labels](#effects-and-labels) | Only the legacy clauses |
| [Protocols and execution](#protocols-and-execution) | One session per `run` |
| [Threats, goals, verdicts](#threats-goals-and-verdicts) | Persistent state is never decided; `scan --help` needs a correction |
| [Primitives](#primitives) | Nothing divergent found |
| [Events](#events) | No replay from recorded draw slots |
| [Outcomes, builds, projects](#outcomes-builds-and-projects) | No stream reader; `run` has no interpreter |
| [Conformance cases](#conformance-cases) | The gaps this audit found now have tests |
| [Library and CI](#library-and-ci-findings) | Two ambiguous results and one CI check |

## Status, source and names

| Rules | Status | Finding | Evidence |
|---|---|---|---|
| [S1](SPEC.md#status), the Legacy scope row, [L1](SPEC.md#source), L3, [G3](SPEC.md#grammar), [E6](SPEC.md#effects), E7, [R3](SPEC.md#protocols), [M21](SPEC.md#legacy-group-declarations) | Divergent | They still speak of "legacy" paths or forms, and the retired syntax is rejected. The specification asks about them under [questions for signoff](SPEC.md#questions-for-signoff). | [Default switch](10-release.md#default-switch) |
| [L1](SPEC.md#source) | Untested | A source file that isn't UTF-8 is refused when it's read. | [root.rs](../../crates/milkybar-cli/src/root.rs) |
| [G3, G4](SPEC.md#grammar) | Untested | An `fn` nested in a function or a step, and a `role` or `step` nested in a step. A `role` or `step` in a function is tested. | [`g3_a_function_has_no_statement_of_a_role`](../../crates/milkybar-lang/tests/preview_syntax.rs) |
| [N2](SPEC.md#names) | Untested | A second protocol in one module. A protocol that shares another item's name is tested. | [parse.rs](../../crates/milkybar-lang/src/preview/parse.rs) |
| [N5](SPEC.md#who-owns-a-name) | Untested | A call of a role helper from another role. A call from a module function is tested. | [`a_helper_belongs_to_its_role_and_its_names_are_its_own`](../../crates/milkybar-proto/tests/helpers.rs) |
| [R1](SPEC.md#protocols) | Untested | Two steps with one name. Two roles with one name are tested. | [parse.rs](../../crates/milkybar-lang/src/preview/parse.rs) |

## Types and algebra

| Rules | Status | Finding | Evidence |
|---|---|---|---|
| [T8](SPEC.md#wide-integers), [H6](SPEC.md#role-families-and-composition), [H18](SPEC.md#bounds) | Future | No command takes a custom profile. Its limits are tested in process only. | [Commands](12a-known-limitations.md#commands), [`c87_a_profile_limits_what_an_entry_sends`](../../crates/milkybar-proto/tests/families.rs) |

Other type and algebra gaps a program can hit are listed under [Language](12a-known-limitations.md#language).

## Effects and labels

I found no divergence in E1–E12 beyond the legacy clauses above. The label checks refuse or warn; they give no [secrecy verdict](SPEC.md#outcomes). What `scan` can't read is listed under [Protocols with steps](12a-known-limitations.md#protocols-with-steps).

## Protocols and execution

| Rules | Status | Finding | Evidence |
|---|---|---|---|
| [Q2](SPEC.md#quota), [R4](SPEC.md#protocols) | Future | `run` plays one session, so you can't watch committed state reach a second one from the command line. | [Commands](12a-known-limitations.md#commands), [`c17_the_third_session_of_quota_gets_nothing`](../../crates/milkybar-proto/tests/state.rs) |

## Threats, goals and verdicts

A protocol that uses `state`, `set`, a `Counter`, an ordering comparison or `be_bytes` checks and runs, but every goal is `UNKNOWN`. So is every goal when a protocol builds bytes with a literal, `++` or a slice and also declares a primitive or a `psk`. [J7](SPEC.md#verdicts) allows `UNKNOWN`, so these aren't wrong verdicts, and [known limitations](12a-known-limitations.md#protocols-with-steps) lists both.

| Rules | Status | Finding | Evidence |
|---|---|---|---|
| [J4](SPEC.md#secrecy-agreement-and-soundness), [J7](SPEC.md#verdicts) | Unsupported | Persistent state is not analysed, so the persistent-field claim of J4 is never decided. | [state.rs](../../crates/milkybar-core/src/attack/state.rs), [`the_engine_leaves_state_unknown`](../../crates/milkybar-core/tests/state.rs) |
| J7 | Unsupported | Built bytes together with a primitive or `psk` are not analysed. | [bytes.rs](../../crates/milkybar-core/src/attack/bytes.rs), [`short_kdf_output_has_eight_bits_even_from_a_wide_input`](../../crates/milkybar-core/src/attack/low_entropy_tests.rs) |
| J7 | Divergent | `milkybar scan --help` says a protocol that doesn't compile keeps its verdict, marked unconfirmed. With a declared primitive or a `psk`, a `VIOLATED` becomes `UNKNOWN` unless the VM confirms it, including under `--no-confirm-vm`. The help needs that exception. | [flags.rs](../../crates/milkybar-cli/src/flags.rs), [confirm_vm.rs](../../crates/milkybar-cli/src/confirm_vm.rs), [CLI reference](../../crates/milkybar-cli/README.md#what-scan-reads) |
| J7 | Untested | Soundness is `VACUOUS` when the verifier is corrupted `after step` | [driver.rs](../../crates/milkybar-core/src/attack/driver.rs) |
| [R9](SPEC.md#protocols-without-steps-or-assertions) | Untested | The correct Schnorr equation followed by `assert R == R;` gives `UNKNOWN` | — |

Two things to know when you read a result. `scan` exits 0 when every goal is `HOLDS` or `VACUOUS`, so [exit 0 isn't proof](../../crates/milkybar-cli/README.md#milkybar-scan-exit-codes) that anything holds. And the reason printed for persistent state ends in an internal milestone tag, `(WS20 part b, M4)`, that means nothing to a user.

## Primitives

No divergence found. The Ed25519 rejection rules of [Y9](SPEC.md#declared-primitives) are checked by the Wycheproof vectors that CI runs through [check-lang-signatures.py](../../scripts/check-lang-signatures.py).

ECDSA and ML-KEM are unsupported on purpose and reported as such ([Y11](SPEC.md#declared-primitives), [known limitations](12a-known-limitations.md#language)).

## Events

| Rules | Status | Finding | Evidence |
|---|---|---|---|
| [H15](SPEC.md#draws-in-handlers) | Future | A replay record may hold the consumed slots. `run` accepts only a seed. | [`h15_a_draw_without_a_recorded_slot_stops_the_run`](../../crates/milkybar-proto/tests/events.rs) |

## Outcomes, builds and projects

| Rules | Status | Finding | Evidence |
|---|---|---|---|
| [O4–O6](SPEC.md#unified-diagnostic-stream) | Future | The rules for a reader of the stream have no reader in the product. The tests bring their own. | [`c57_c58_a_reader_rejects_truncated_and_unknown_records`](../../crates/milkybar-cli/tests/unified_cli.rs) |
| [V3](SPEC.md#execution), [O3](SPEC.md#required-diagnostics) | Future | `run` has no interpreter option. For a step or a `verify` block, the C170 tests run the interpreter in process and put its sites in order themselves, so only the VM's printed report is checked. | [`c170_a_failure_in_an_import_names_its_calls_in_every_place`](../../crates/milkybar-cli/tests/unified/diagnostics.rs) |

## Conformance cases

This audit first found parts of C91, C143, C147, C166, C167 and C170 with no assertion. Tests for all of them have merged, and I checked each part against the test source. That doesn't prove every other case is fully asserted. The tests for each case are on the [conformance page](10a-conformance.md#covered).

## Library and CI findings

These came up while writing the [library reference](14b-library-reference.md). I read the source and ran nothing.

| Area | Finding | Evidence |
|---|---|---|
| Errors | `chacha20_poly1305::dec` can't tell a bad tag from an empty message. Declared `E.dec` rejects the entry instead ([Y8](SPEC.md#declared-primitives)). The reference shows a workaround. | [Empty decryption](14b-library-reference.md#an-empty-decryption-result-is-ambiguous) |
| Errors | `mbs_bip340_pk` and `mbs_bip340_sign` drop `ok`, so an invalid key gives zeros. DHKEM leaves `k` filled when `ok` is false. | [mbs_bip340.mb](../../lib/lang/mbs_bip340.mb), [library reference](14b-library-reference.md) |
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
| Gas schedule, ISA, artifact or stream format | No. Each has its own identifier. The [tooling contracts](14c-tooling-contracts.md#proposed-breaking-change-policy) propose rules for the formats. |

Once a revision is signed off, edit its text only where no observation changes.

## Decide before signoff

- What identifier the first signed-off revision gets, and whether `unified-0.3` builds and project files are still accepted after it.
- Whether a command on a single source file can pin a revision, or always uses the newest one the compiler has.
- Whether `--version` should list the accepted revisions.
- The [questions for signoff](SPEC.md#questions-for-signoff) in the specification: delete the legacy clauses, or restate the ones about old artifacts, which are [still read](SPEC.md#persistent-artifact-compatibility).
- Which site an out-of-memory report names, below.

### Which site does out of memory name?

For `out = out + out`, the VM names the whole statement and the interpreter names `out + out`. [V3](SPEC.md#execution) asks the two to agree only when resources suffice, but [C170](SPEC.md#coverage-and-diagnostics) can be read as wanting one site.

**Recommendation, pending maintainer signoff:** keep both sites and reword C170 to allow it. In the tested programs both name the same line and the same statement.

If you choose one site instead, these are what change:

| What | Where |
|---|---|
| VM site, the statement | `append_bytes` in [emit.rs](../../crates/milkybar-lower/src/emit.rs) |
| Interpreter site, the operator | `eval_binary` in [interpret.rs](../../crates/milkybar-lang/src/interpret.rs) |
| Tests that pin both sites | `c170_exhausted_memory_in_an_import_names_its_calls_in_every_place` and `d4_7_gas_relates_no_call_and_memory_relates_its_calls` in [diagnostics.rs](../../crates/milkybar-cli/tests/unified/diagnostics.rs) |

# 10 · Decide when one language is ready

[Plan](README.md) / [Migration order](09-migration.md)

**Owner** — release maintainer with frontend, protocol and VM reviewers. **Decision** — preview, default for existing roots, or retirement of old internals. Treat these as three independent decisions.

## Language revision

The first signed-off revision is 0.1, identifier `milkybar-0.1`. Signing it off gives it a name to refer to. It doesn't promise stability: later 0.x revisions may change the language, as the [specification](SPEC.md#language-revision) says.

- [x] New builds and project files write `milkybar-0.1`, and `unified-0.3` ones are still accepted.
- [x] `milkybar --version` lists the accepted revisions.
- [x] `check`, `build` and `run` name each goal that they did not check ([2I1](13a-phase-two-work.md#i-diagnostics-and-developer-experience)). Shipped in [#564](https://github.com/KodeyThomas/milkybar/pull/564), with tests in [goals.rs](../../crates/milkybar-cli/tests/unified/goals.rs).
- [x] The key parameters of the encryption and key-derivation library are `secret`, and so are the results ([E9, E10](SPEC.md#secrecy-labels)). Tests are in [preview_labels.rs](../../crates/milkybar-lang/tests/preview_labels.rs) and [secrecy_messages.rs](../../crates/milkybar-proto/tests/secrecy_messages.rs).
- [x] The maintainer has signed off the specification.

## Known open issues

Revision 0.1 ships without establishing [constant time on hardware](12a-known-limitations.md#timing-on-hardware). The maintainer accepted it as an open issue. Measuring it on a dedicated machine is [2G7](13a-phase-two-work.md#g-verification).

## Preview

Start from a clean checkout, build the locked release binary and create a temporary output directory. Add the [Approval fixture and its imported variant](04-modules.md) to the tracked examples in the implementation change. [check-preview.sh](../../scripts/check-preview.sh) runs this acceptance test and the changes described below on both versions, and CI runs it against the locked release binary.

```sh
cargo build --release --locked -p milkybar-cli
mb=target/release/milkybar
root=examples/unified/approval.mb
out=$(mktemp -d)
"$mb" check "$root" --all --profile default
"$mb" test "$root"
"$mb" build "$root" --out "$out"
"$mb" run "$root"
```

Repeat with the imported version. Save the successful output, change the helper in a temporary copy and verify the two failures described in the fixture. Rebuild with an intentional type error and verify the previous output remains usable.

| Gate | Evidence required |
|---|---|
| One definition | Stable program dump and references from both call sites |
| Correct execution | Matching interpreter and VM values, failure sites and state |
| Safe output | Collision, interrupted publication and rebuild tests |
| Honest reporting | Unsupported and incomplete work remain explicit |
| Compatibility | Results of the former commands and JSON snapshots unchanged |

### Preview evidence

Each test below asserts the observation it is listed for. Update the row when a test is renamed or replaced. The [conformance page](10a-conformance.md#files) says which file each key stands for, and lists the tests of [every case](10a-conformance.md#covered).

| Gate | Tests |
|---|---|
| One definition | plan `c01_approval_dump_shows_one_shared_function_and_three_entries` (exact dump, both callers), plan `c02_imported_approval_has_the_same_plan_in_every_checkout`, names `diamond_loads_a_function_once`, cli `inspection_shows_the_plan_and_the_releases` |
| Correct execution | direct `entries_have_the_kept_layouts_manifests_and_sessions` (results, rejection sites, state and deliveries, against the frozen results of the legacy path), direct `a_rejected_entry_sends_nothing`, and the direct tests for [C01, C02, C05, C07–C09 and C19](10a-conformance.md#covered) |
| Safe output | Collision: cli `a_conflicting_destination_changes_no_file`, cli `an_input_linked_into_the_destination_is_refused`. Interruption: bundle `a_failure_after_the_first_artifact_keeps_the_selected_build`. Rebuild: cli `a_failed_build_leaves_the_previous_build_usable`, cli `a_build_records_its_inputs_and_repeats_exactly`, script |
| Honest reporting | check `constructs_outside_the_preview_are_unsupported_not_accepted`, cli `an_unsupported_type_is_reported_with_the_errors_it_causes`, cli `a_full_check_reports_what_a_plain_check_does_not`, cli `exhausted_limits_are_not_failures_of_the_program`, cli `a_blocked_role_does_not_verify`, scan `a_root_that_does_not_check_gets_no_verdict` |
| Compatibility | In [milkybar-cli/tests](../../crates/milkybar-cli/tests): `conversion.rs` `a_converted_example_keeps_its_verdicts`, `unified_tools.rs` `a_converted_root_traces_and_takes_faults_as_its_old_text` and `a_converted_root_fuzzes_as_its_old_text`, `unified_builds.rs` `every_converted_root_builds_or_is_refused_for_a_listed_reason` (each against the frozen results of the legacy frontend), `json_cli.rs` `snapshots` (`scan --json`), `unified_check_cli.rs` `every_example_has_its_listed_findings`, `unified_counterparts_cli.rs` `each_library_module_has_the_releases_of_its_golden_audit`. Retired commands and flags are refused: `usage_cli.rs` `the_retired_commands_and_flags_are_refused_before_any_file_is_read` |

| Rest of the [Approval checklist](04-modules.md#review-checklist) | Tests |
|---|---|
| A `u8` parameter fails both callers | check `a_non_preview_parameter_type_fails_both_callers`, script (both versions) |
| An imported test never runs implicitly | check `imported_modules_are_checked_without_running_their_tests`, cli `c01_c02_all_four_commands_accept_both_versions_of_approval` |
| A role cannot read another role's local | check `roles_and_functions_cannot_capture_other_scopes` |
| No stronger verdict follows from a run | scan `c124_a_protocol_without_goals_gets_no_verdict_and_no_success` |

## Default switch

The unified frontend is the only one, and commands do not take `--unified`. Old syntax is rejected, and nothing retries it. Output bytes, gas and artifact identities may differ from those of the legacy frontend.

- [x] Every example and library module is [converted](01c-legacy-retirement.md#convert-an-example) and keeps its meaning: accepted or rejected for the same reason, with the same secrecy result, run outcome, delivered values and verdicts. Include invalid examples and expected failures.
- [x] No verdict is weaker, no `HOLDS` is new and no secrecy check is lost. Every test that used old syntax has a converted counterpart, or is [accounted for](01c-legacy-retirement.md#tests-that-were-removed). An unsupported combination has a clear diagnostic.
- [x] [Performance fixtures](01b-scaling.md) report phase times, output sizes and deterministic work counts. No unreviewed regressions against the pre-switch implementation. The [gate](01b-scaling.md#gate) keeps both sets of figures, and the [increases](01b-scaling.md#for-the-default-switch-review) are accepted.
- [x] All checks in [AGENTS.md](../../AGENTS.md) pass, including the release assembly check on its supported CI target. Confirm the MSRV and certificate dependency guard in [CI](../../.github/workflows/ci.yml).
- [x] Publish a grammar reference and known limitations. Update the root quickstart only when the proposed commands work.
- [x] Artifacts made before the switch are handled as [O7](SPEC.md#persistent-artifact-compatibility) says at that point. An artifact that is no longer supported is refused with a clear diagnostic, never misread.
- [x] The maintainer has reviewed the exceptions below and accepted them.

### Compatibility exceptions

[unified_builds.rs](../../crates/milkybar-cli/tests/unified_builds.rs) compares `build` with the recorded result of the legacy `compile` for every converted root. It fails on any difference that is not one of these.

| Difference | Roots | Reason |
|---|---|---|
| `compile` publishes and `build` is unsupported (`L0460`) | The five in `examples/concurrent`, the three in `examples/timed`, `corpus/or_proof_hvzk_inexpressible.mb` and `docs/unsupported_goals.mb` | The legacy manifest leaves out `interleave`, `rom`, the step of a compromise and the expression of `never`. A unified build drops no declaration ([J7](SPEC.md#threats-and-goals), [O9](SPEC.md#persistent-artifact-compatibility), C129). `check --all` passes, because recording belongs to publication ([O5](SPEC.md#unified-diagnostic-stream)), and `run` and `scan` work from source. |
| `compile` is refused by its generated secrecy check and `build` publishes | `kdf_confusion`, `kdf_labels`, `nonce_reuse`, `psk_channel` and `psk_corrupt` in `examples/primitives` | The legacy generator labels the nonce of an AEAD secret and refuses to send it. It is public ([E3](SPEC.md#labels-in-sequential-protocols)). |
| The same | `primitives/signed_dh_bip340.mb` | The legacy generator labels the product of the generator with a secret scalar secret, and refuses to sign it. It is public (E3). |

### Retired commands

Each of these is an unknown command or flag now. The usage error comes before any file is read.

| Before | Now |
|---|---|
| `--unified` on any command | Leave it out |
| `lang check`, `lang test`, `lang audit`, `lang ir` | `check`, `test`, `audit`, `inspect --ir` |
| `lang run` | `test --interpreter`. A file without tests fails. |
| `vm-run` | `run`, which uses the profile `default` unless another is given |
| `compile` | `build`, which writes a directory that `run` loads |
| `lower compile`, `lower run` | `build --entry NAME`, then `lower exec` |
| `lower run-tests` | `test`, and `test --interpreter` for the other engine. `scripts/lang_tests.py test BINARY FILE --gas N` compares the two. |
| `lex`, `parse`, `run --engine` | None. They showed internals of the old frontend. |
| `check` printing each generator and notes about aliases (M0701, M0200) | Bind the generator in a role, and `run --trace` prints it |
| Check JSON v1 | [JSONL v2](SPEC.md#unified-diagnostic-stream) |

These have no replacement:

| Missing | Instead |
|---|---|
| `run --unchecked`, which ran a protocol with a secrecy error | `scan` and `fuzz --unchecked` take such a protocol, and `run` refuses it |
| `--profile custom` for a build | `default` or `researcher`. `lower exec` and `lower ct` still take `custom`. |
| A `bytes` parameter, or a function without `pub`, as the entry of a build | An array of a fixed length, and `pub`. The build is refused with a diagnostic. `lower ct` takes both. |
| Several files in one `test` | One command for each, or a [project file](11a-project.md) |
| `lang audit --secret FN.PARAM` | A `secret` label on the parameter |
| `check --secrecy`, which failed on a warning | `check --json`, whose stream has each warning |
| Sidecars that hold their own tables, and generated source | Every build has one source map for each artifact. Older artifacts [keep their readers](SPEC.md#persistent-artifact-compatibility). |

## Retire duplicate internals

Delete a legacy parser, generator, command or test helper once everything that uses it has moved, in the order of the [deletion list](01c-legacy-retirement.md#what-can-be-deleted). No wrapper, alias or notice period is needed.

Independent checks stay. Keep the protocol runtime, the language interpreter, the certificate checker and the conformance vectors, and move their inputs to the new syntax. Do not delete a reference implementation because it shares an input language with a deleted part. A deletion must not reduce what the tests cover. The maintainer accepted one exception, for the [checks that needed the old code](01c-legacy-retirement.md#checks-that-ended-with-the-old-code).

## Longer-term measure of success

A contributor can add a mathematical library operation, use it in a role, write a functional property and run the program without modifying the Rust compiler. A second contributor can compose an event-driven example with bounded storage and see exactly which execution and checking capabilities apply. Track each example in CI as its feature ships. These are subsequent milestones, outside the preview gate.

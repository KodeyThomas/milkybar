# 10 · Decide when one language is ready

[Plan](README.md) / [Migration order](09-migration.md)

**Owner** — release maintainer with frontend, protocol and VM reviewers. **Decision** — preview, default for existing roots, or retirement of old internals. Treat these as three independent decisions.

## Preview

Start from a clean checkout, build the locked release binary and create a temporary output directory. Add the [Approval fixture and its imported variant](04-modules.md) to the tracked examples in the implementation change. [check-preview.sh](../../scripts/check-preview.sh) runs this acceptance test and the changes described below on both versions, and CI runs it against the locked release binary.

```sh
cargo build --release --locked -p milkybar-cli
mb=target/release/milkybar
root=examples/unified/approval.mb
out=$(mktemp -d)
"$mb" check "$root" --unified --all --profile default
"$mb" test "$root" --unified
"$mb" build "$root" --unified --out "$out"
"$mb" run "$root" --unified
```

Repeat with the imported version. Save the successful output, change the helper in a temporary copy and verify the two failures described in the fixture. Rebuild with an intentional type error and verify the previous output remains usable.

| Gate | Evidence required |
|---|---|
| One definition | Stable program dump and references from both call sites |
| Correct execution | Matching interpreter and VM values, failure sites and state |
| Safe output | Collision, interrupted publication and rebuild tests |
| Honest reporting | Unsupported and incomplete work remain explicit |
| Compatibility | Existing commands and JSON snapshots unchanged under legacy routing |

### Preview evidence

Each test below asserts the observation it is listed for. Update the row when a test is renamed or replaced. Tests come from these files:

| Key | File |
|---|---|
| check | [milkybar-lang/tests/preview_check.rs](../../crates/milkybar-lang/tests/preview_check.rs) |
| names | [milkybar-lang/tests/preview_resolution.rs](../../crates/milkybar-lang/tests/preview_resolution.rs) |
| plan | [milkybar-proto/tests/plan.rs](../../crates/milkybar-proto/tests/plan.rs) |
| direct | [milkybar-proto/tests/direct.rs](../../crates/milkybar-proto/tests/direct.rs), every session on the interpreter and on the VM under two profiles |
| cli | [milkybar-cli/tests/unified_cli.rs](../../crates/milkybar-cli/tests/unified_cli.rs), the built command |
| bundle | [milkybar-cli/src/unified/bundle.rs](../../crates/milkybar-cli/src/unified/bundle.rs) |
| script | [check-preview.sh](../../scripts/check-preview.sh), the release binary |

| Gate | Tests |
|---|---|
| One definition | plan `c01_approval_dump_shows_one_shared_function_and_three_entries` (exact dump, both callers), plan `c02_imported_approval_has_the_same_plan_in_every_checkout`, names `diamond_loads_a_function_once`, cli `inspection_shows_the_plan_and_the_releases` |
| Correct execution | direct `direct_entries_are_the_generated_ones` (results, rejection sites, state and deliveries, also against the legacy path), direct `a_rejected_entry_sends_nothing`, and the direct tests for C01, C02, C05, C07–C09 and C19 below |
| Safe output | Collision: cli `a_conflicting_destination_changes_no_file`, cli `an_input_linked_into_the_destination_is_refused`. Interruption: bundle `a_failure_after_the_first_artifact_keeps_the_selected_build`. Rebuild: cli `a_failed_build_leaves_the_previous_build_usable`, cli `a_build_records_its_inputs_and_repeats_exactly`, script |
| Honest reporting | check `constructs_outside_the_preview_are_unsupported_not_accepted`, cli `an_unsupported_type_is_reported_with_the_errors_it_causes`, cli `a_full_check_reports_what_a_plain_check_does_not`, cli `exhausted_limits_are_not_failures_of_the_program`, cli `a_blocked_role_does_not_verify`, cli `a_mixed_root_gets_no_protocol_verdict` |
| Compatibility | In [milkybar-cli/tests](../../crates/milkybar-cli/tests): `compatibility_baseline.rs` `compatibility_baseline` (check, compile, run and lang test on every tracked root), `json_cli.rs` `snapshots` (`scan --json`), `check_json_cli.rs` `check_json_schema_exact_spans_unicode_notes_and_tty_equivalence`, `lang_audit_cli.rs` `the_cli_reproduces_each_golden_list_from_its_header`. New options need `--unified`: cli `usage_errors_precede_any_file_access_and_stream` |

| Case | Tests |
|---|---|
| C01 | direct `c01_and_c02_approval_sends_one_byte_and_verifies`, cli `c01_c02_all_four_commands_accept_both_versions_of_approval`, script |
| C02 | check `c01_c02_approval_checks_and_runs_one_root_test` (one function identity), direct `c01_and_c02_approval_sends_one_byte_and_verifies`, cli `c01_c02_all_four_commands_accept_both_versions_of_approval`, script |
| C03 | cli `c03_a_private_function_is_rejected_at_both_callers`, check `c03_private_import_rejects_both_callers_at_both_sites`, script |
| C04 | check `c04_deleting_the_send_leaves_the_server_binding_unbound`, cli `c04_c05_c06_name_and_syntax_cases_keep_their_sites` |
| C05 | direct `c05_a_parenthesised_assertion_has_the_same_operand_and_outcome` |
| C06 | check `c06_unbound_name_is_located_after_a_multibyte_test_name`, cli `c04_c05_c06_name_and_syntax_cases_keep_their_sites` |
| C07 | check `c07_a_skipped_helper_is_type_checked`, direct `c07_a_role_skips_or_reaches_an_assertion_in_a_function`, cli `c07_a_skipped_call_does_not_reject` (both engines) |
| C08 | direct `c08_a_false_rule_fails_the_test_and_the_verification`, cli `c08_a_false_rule_fails_the_test_and_the_verification_separately`, script |
| C09 | direct `c09_an_invalid_boolean_rejects_and_an_absent_one_blocks` |
| C19 | direct `c19_a_changed_delivery_rejects_without_failing_the_test` |
| C57, C58 | cli `c57_c58_a_reader_rejects_truncated_and_unknown_records` |
| C60 | cli `c60_legacy_artifacts_keep_their_reader` |
| C61 | cli `c61_a_changed_payload_is_rejected_before_execution` |
| C62 | cli `c62_an_unknown_or_inconsistent_build_never_runs` |

C09 and C19 replace a delivery in process, because the preview `run` has no option to change one. The stream reader for C57 and C58 is the test suite's own, because no command reads a stream.

| Rest of the [Approval checklist](04-modules.md#review-checklist) | Tests |
|---|---|
| A `u8` parameter fails both callers | check `a_non_preview_parameter_type_fails_both_callers`, script (both versions) |
| An imported test never runs implicitly | check `imported_modules_are_checked_without_running_their_tests`, cli `c01_c02_all_four_commands_accept_both_versions_of_approval` |
| A role cannot read another role's local | check `roles_and_functions_cannot_capture_other_scopes` |
| No stronger verdict follows from a run | cli `a_mixed_root_gets_no_protocol_verdict` |

## Default switch

After the switch the unified frontend is the only one, and commands no longer take `--unified`. Old syntax is rejected. Output bytes, check JSON v1, gas and artifact identities may change.

- [ ] Every example and library module is [converted](01c-legacy-retirement.md#convert-an-example) and keeps its meaning: accepted or rejected for the same reason, with the same secrecy result, run outcome, delivered values and verdicts. Include invalid examples and expected failures.
- [ ] No verdict is weaker, no `HOLDS` is new and no secrecy check is lost. Every test that used old syntax has a converted counterpart. An unsupported combination has a clear diagnostic.
- [ ] [Performance fixtures](01b-scaling.md) report phase times, output sizes and deterministic work counts. No unreviewed regressions against the pre-switch implementation. The [gate](01b-scaling.md#gate) keeps both sets of figures. One regression is open: every entry sidecar of a unified build repeats the line table of its artifact, so their size grows with entries times code. `compile` shares one map per artifact. A unified build needs a new nested format for that ([O9](SPEC.md#persistent-artifact-compatibility)). Add it or accept the growth before the switch.
- [ ] All checks in [AGENTS.md](../../AGENTS.md) pass, including the release assembly check on its supported CI target. Confirm the MSRV and certificate dependency guard in [CI](../../.github/workflows/ci.yml).
- [ ] Publish a grammar reference and known limitations. Update the root quickstart only when the proposed commands work.
- [ ] Artifacts made before the switch are handled as [O7](SPEC.md#persistent-artifact-compatibility) says at that point. An artifact that is no longer supported is refused with a clear diagnostic, never misread.

## Retire duplicate internals

Delete a legacy parser, generator, command or test helper once everything that uses it has moved, in the order of the [deletion list](01c-legacy-retirement.md#what-can-be-deleted). No wrapper, alias or notice period is needed.

Independent checks stay. Keep the protocol runtime, the language interpreter, the certificate checker and the conformance vectors, and move their inputs to the new syntax. Do not delete a reference implementation because it shares an input language with a deleted part. A deletion must not reduce what the tests cover.

## Longer-term measure of success

A contributor can add a mathematical library operation, use it in a role, write a functional property and run the program without modifying the Rust compiler. A second contributor can compose an event-driven example with bounded storage and see exactly which execution and checking capabilities apply. Track each example in CI as its feature ships. These are subsequent milestones, outside the preview gate.

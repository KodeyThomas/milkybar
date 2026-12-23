# 10a · Track the conformance cases

[Plan](README.md) / [Release criteria](10-release.md) / [Cases](SPEC.md#conformance)

**Owner** — release maintainer. **Depends on** — the stage that implements each case.

Every case in the specification is covered by tests, waits for a stage, or both. A case is in both tables if tests cover a part of it. The last column of the first table then says which part is missing. That column and the second table are for what the compiler still refuses. A part that no test asserts, without a known refusal, is listed under [Parts without an assertion](#parts-without-an-assertion).

[conformance_cases.rs](../../crates/milkybar-cli/tests/conformance_cases.rs) checks this page:

- The two tables together list every case of the specification once.
- Every test named here and in the [release criteria](10-release.md#preview-evidence) exists.
- A test whose name starts with a case, such as `c12_`, is listed for that case.
- No case waits for something without a check that the compiler still refuses it.

## Land a stage

A stage that adds a case to the specification adds its test, names it after the case and lists it in the first table. If the case has to wait, list it in the second table with `| Waits for | Stage | Cases |`, and add to the last check that the compiler refuses the construct. That check then fails as soon as the construct is accepted, which is when the case moves to the first table.

Assert what the case expects, on the interpreter and the VM if the program runs. A test of the legacy frontend does not cover a case.

## Files

| Key | File |
|---|---|
| check | [milkybar-lang/tests/preview_check.rs](../../crates/milkybar-lang/tests/preview_check.rs) |
| names | [milkybar-lang/tests/preview_resolution.rs](../../crates/milkybar-lang/tests/preview_resolution.rs) |
| statements | [milkybar-lang/tests/preview_statements.rs](../../crates/milkybar-lang/tests/preview_statements.rs) |
| fields | [milkybar-lang/tests/preview_fields.rs](../../crates/milkybar-lang/tests/preview_fields.rs) |
| types | [milkybar-lang/tests/preview_types.rs](../../crates/milkybar-lang/tests/preview_types.rs) |
| labels | [milkybar-lang/tests/preview_labels.rs](../../crates/milkybar-lang/tests/preview_labels.rs) |
| builtins | [milkybar-lang/tests/preview_builtins.rs](../../crates/milkybar-lang/tests/preview_builtins.rs) |
| variants | [milkybar-lang/tests/preview_variants.rs](../../crates/milkybar-lang/tests/preview_variants.rs) |
| buffers | [milkybar-lang/tests/preview_buffers.rs](../../crates/milkybar-lang/tests/preview_buffers.rs) |
| shapes | [milkybar-lang/tests/preview_shapes.rs](../../crates/milkybar-lang/tests/preview_shapes.rs) |
| placement | [milkybar-lang/tests/preview_setup.rs](../../crates/milkybar-lang/tests/preview_setup.rs) |
| goals | [milkybar-lang/tests/preview_goals.rs](../../crates/milkybar-lang/tests/preview_goals.rs) |
| group | [milkybar-lang/tests/preview_group.rs](../../crates/milkybar-lang/tests/preview_group.rs) |
| hashes | [milkybar-lang/tests/preview_hash.rs](../../crates/milkybar-lang/tests/preview_hash.rs) |
| helpers | [milkybar-proto/tests/helpers.rs](../../crates/milkybar-proto/tests/helpers.rs), several sessions of a protocol on the interpreter and on the VM |
| counters | [milkybar-lang/tests/preview_state.rs](../../crates/milkybar-lang/tests/preview_state.rs) |
| state | [milkybar-proto/tests/state.rs](../../crates/milkybar-proto/tests/state.rs), several sessions of a protocol on the interpreter and on the VM |
| digests | [milkybar-proto/tests/hash.rs](../../crates/milkybar-proto/tests/hash.rs), every session on the interpreter and on the VM under two profiles |
| sealed | [milkybar-lang/tests/preview_symmetric.rs](../../crates/milkybar-lang/tests/preview_symmetric.rs) |
| symmetric | [milkybar-proto/tests/symmetric.rs](../../crates/milkybar-proto/tests/symmetric.rs), every session on the interpreter and on the VM under two profiles |
| keys | [milkybar-proto/tests/asymmetric.rs](../../crates/milkybar-proto/tests/asymmetric.rs), every session on the interpreter and on the VM under two profiles |
| generics | [milkybar-lang/tests/generics.rs](../../crates/milkybar-lang/tests/generics.rs) |
| traits | [milkybar-lang/tests/traits.rs](../../crates/milkybar-lang/tests/traits.rs) |
| dispatch | [milkybar-proto/tests/traits.rs](../../crates/milkybar-proto/tests/traits.rs), every test and session on the interpreter and on the VM |
| linear | [milkybar-proto/tests/linear.rs](../../crates/milkybar-proto/tests/linear.rs), every test and session on the interpreter and on the VM |
| rational | [milkybar-proto/tests/rational.rs](../../crates/milkybar-proto/tests/rational.rs), every test and session on the interpreter and on the VM |
| polynomial | [milkybar-proto/tests/polynomial.rs](../../crates/milkybar-proto/tests/polynomial.rs), every test and session on the interpreter and on the VM |
| residue | [milkybar-proto/tests/residue.rs](../../crates/milkybar-proto/tests/residue.rs), every test and session on the interpreter and on the VM |
| quotient | [milkybar-proto/tests/quotient.rs](../../crates/milkybar-proto/tests/quotient.rs), every test and session on the interpreter and on the VM |
| curve | [milkybar-proto/tests/curve.rs](../../crates/milkybar-proto/tests/curve.rs), every test and session on the interpreter and on the VM |
| wide | [milkybar-lang/tests/wide.rs](../../crates/milkybar-lang/tests/wide.rs) |
| wide_fields | [milkybar-lower/tests/wide_fields.rs](../../crates/milkybar-lower/tests/wide_fields.rs), every function on the interpreter and on the VM |
| plan | [milkybar-proto/tests/plan.rs](../../crates/milkybar-proto/tests/plan.rs) |
| direct | [milkybar-proto/tests/direct.rs](../../crates/milkybar-proto/tests/direct.rs), every session on the interpreter and on the VM under two profiles |
| typed | [milkybar-proto/tests/typed.rs](../../crates/milkybar-proto/tests/typed.rs), every test and session on the interpreter and on the VM |
| setup | [milkybar-proto/tests/setup.rs](../../crates/milkybar-proto/tests/setup.rs) |
| releases | [milkybar-proto/tests/secrecy_messages.rs](../../crates/milkybar-proto/tests/secrecy_messages.rs), most programs also in the legacy frontend, with the same codes and sites |
| engine | [milkybar-proto/tests/goals.rs](../../crates/milkybar-proto/tests/goals.rs), the engine on the input of a unified program |
| messages | [milkybar-proto/tests/variants.rs](../../crates/milkybar-proto/tests/variants.rs), every session on the interpreter and on the VM |
| events | [milkybar-proto/tests/events.rs](../../crates/milkybar-proto/tests/events.rs), every run twice on the interpreter and on the VM under two profiles |
| families | [milkybar-proto/tests/families.rs](../../crates/milkybar-proto/tests/families.rs), most runs twice on the interpreter and on the VM under two profiles, the signed ones once on the VM |
| slots | [milkybar-proto/tests/option_arrays.rs](../../crates/milkybar-proto/tests/option_arrays.rs), every session on the interpreter and on the VM |
| vectors | [milkybar-proto/tests/vectors.rs](../../crates/milkybar-proto/tests/vectors.rs), every test and session on the interpreter and on the VM |
| cli | [milkybar-cli/tests/unified_cli.rs](../../crates/milkybar-cli/tests/unified_cli.rs), the built command |
| scan | [milkybar-cli/tests/scan_cli.rs](../../crates/milkybar-cli/tests/scan_cli.rs), the built command |
| draws | [milkybar-cli/tests/wide_draws_cli.rs](../../crates/milkybar-cli/tests/wide_draws_cli.rs), a source and its build through the built command |
| project | [milkybar-cli/tests/unified/project.rs](../../crates/milkybar-cli/tests/unified/project.rs), the built command |
| builds | [milkybar-cli/tests/unified/builds.rs](../../crates/milkybar-cli/tests/unified/builds.rs), a source and its build through the built command |
| reports | [milkybar-cli/tests/unified/diagnostics.rs](../../crates/milkybar-cli/tests/unified/diagnostics.rs), the built command with JSON, in a pipe and on a terminal |
| roots | [milkybar-cli/tests/inline_protocols.rs](../../crates/milkybar-cli/tests/inline_protocols.rs), a converted protocol against its saved legacy tree and sessions, on the interpreter and on the VM |
| bundle | [milkybar-cli/src/unified/bundle.rs](../../crates/milkybar-cli/src/unified/bundle.rs) |
| lsp | [milkybar-cli/src/lsp/tests.rs](../../crates/milkybar-cli/src/lsp/tests.rs) |
| lsp_cli | [milkybar-cli/tests/lsp_cli.rs](../../crates/milkybar-cli/tests/lsp_cli.rs), the built command |

`script` is [check-preview.sh](../../scripts/check-preview.sh), which runs the release binary.

## Covered

| Case | Tests | Not covered yet |
|---|---|---|
| C01 | direct `c01_and_c02_approval_sends_one_byte_and_verifies`, plan `c01_approval_dump_shows_one_shared_function_and_three_entries`, check `c01_c02_approval_checks_and_runs_one_root_test`, cli `c01_c02_all_four_commands_accept_both_versions_of_approval`, script | |
| C02 | check `c01_c02_approval_checks_and_runs_one_root_test` (one function identity), plan `c02_imported_approval_has_the_same_plan_in_every_checkout`, direct `c01_and_c02_approval_sends_one_byte_and_verifies`, cli `c01_c02_all_four_commands_accept_both_versions_of_approval`, script | |
| C03 | cli `c03_a_private_function_is_rejected_at_both_callers`, check `c03_private_import_rejects_both_callers_at_both_sites`, script | |
| C04 | check `c04_deleting_the_send_leaves_the_server_binding_unbound`, cli `c04_c05_c06_name_and_syntax_cases_keep_their_sites` | |
| C05 | direct `c05_a_parenthesised_assertion_has_the_same_operand_and_outcome`, check `c05_parenthesised_assert_has_the_same_operand`, cli `c04_c05_c06_name_and_syntax_cases_keep_their_sites` | |
| C06 | check `c06_unbound_name_is_located_after_a_multibyte_test_name`, cli `c04_c05_c06_name_and_syntax_cases_keep_their_sites` | |
| C07 | check `c07_a_skipped_helper_is_type_checked`, check `c07_skipped_rejecting_helper_is_checked_and_not_called`, direct `c07_a_role_skips_or_reaches_an_assertion_in_a_function`, cli `c07_a_skipped_call_does_not_reject` (both engines) | |
| C08 | direct `c08_a_false_rule_fails_the_test_and_the_verification`, cli `c08_a_false_rule_fails_the_test_and_the_verification_separately`, script | |
| C09 | direct `c09_an_invalid_boolean_rejects_and_an_absent_one_blocks` | |
| C10 | state `c10_a_rejected_entry_keeps_the_last_commit_and_sends_nothing`, events `c10_a_rejected_entry_commits_neither_its_update_nor_its_message` (two dispatches of a handler) | |
| C11 | types `c11_a_distinct_type_is_not_another_one_with_the_same_storage`, typed `c11_a_received_distinct_value_is_not_another_type` | |
| C12 | typed `c12_a_constant_overflow_is_an_error_and_a_wrapping_one_is_zero` | |
| C13 | traits `c13_an_empty_sum_calls_zero_once`, dispatch `c13_c32_one_sum_serves_every_implementation` | |
| C14 | events `c14_simultaneous_events_run_in_the_order_of_the_input` | |
| C15 | cli `c15_only_a_complete_enumeration_is_exhaustive` (both engines) | |
| C16 | cli `c16_a_false_assertion_reports_its_input_and_site` (both engines), cli `c16_a_false_postcondition_reports_its_input_and_return` (both engines, with and without contracts) | |
| C17 | state `c17_the_third_session_of_quota_gets_nothing`, cli `c17_quota_passes_its_test_and_its_property_for_every_input` | |
| C18 | counters `c18_a_module_function_reads_no_field_of_a_role` | |
| C19 | direct `c19_a_changed_delivery_rejects_without_failing_the_test` | |
| C20 | helpers `c20_the_third_ticket_is_not_issued` | |
| C21 | helpers `c21_a_helper_without_the_permission_names_no_field` | |
| C22 | helpers `c22_a_pure_helper_cannot_call_one_with_state_even_in_a_dead_branch` | |
| C23 | helpers `c23_a_helper_has_the_permission_state_and_no_other` | |
| C24 | events `c24_now_is_the_tick_of_the_event_in_the_whole_handler`, events `c24_a_time_helper_reads_the_tick_in_a_handler_and_not_in_a_step` | |
| C25 | typed `c25_a_structure_is_its_fields_in_declaration_order` | |
| C26 | helpers `c26_two_calls_on_one_path_change_the_field_twice` | |
| C27 | fields `c27_a_field_wraps_and_a_literal_must_be_canonical`, typed `c27_a_field_wraps_on_the_interpreter_and_the_vm` | |
| C28 | residue `c28_a_sum_of_hours_wraps_and_two_moduli_do_not_mix` | |
| C29 | residue `c29_a_residue_has_no_division` | |
| C30 | rational `c30_a_fraction_has_one_form` | |
| C31 | rational `c31_a_result_is_exact_whatever_width_it_needs` | |
| C32 | dispatch `c13_c32_one_sum_serves_every_implementation` | |
| C33 | linear `c33_a_matrix_applies_to_a_vector_with_one_coordinate_for_each_column` | |
| C34 | linear `c34_an_empty_sum_is_zero_and_an_empty_shape_has_no_cells` | |
| C35 | polynomial `c35_a_polynomial_has_a_value_and_at_most_one_degree` | |
| C36 | polynomial `c36_a_product_has_room_for_every_coefficient` | |
| C37 | cli `c37_excluded_inputs_count_towards_the_case_limit` (both engines) | |
| C38 | cli `c38_without_its_filter_the_property_traps_at_sixteen` (both engines) | |
| C39 | cli `c39_an_interface_property_covers_every_value_of_a_field` (both engines) | |
| C40 | events `c40_the_worker_replays_its_four_events` | |
| C41 | variants `c41_a_match_without_an_arm_names_the_variant` | |
| C42 | cli `c42_a_wrong_shape_names_both_dimensions_and_the_matrix` | |
| C43 | wide `c43_a_native_width_is_an_alias_and_other_widths_are_checked`, cli `c43_c44_c46_wide_integers_pass_through_all_four_commands` | |
| C44 | wide `c44_a_cast_keeps_the_value_or_traps`, typed `c44_a_wide_integer_is_its_twos_complement_in_messages_and_state`, cli `c43_c44_c46_wide_integers_pass_through_all_four_commands` | |
| C45 | wide `c45_the_profile_limits_the_width`, cli `c45_the_profile_decides_the_widest_integer` | |
| C46 | wide `c46_an_overflow_traps_and_an_explicit_wrap_does_not`, cli `c43_c44_c46_wide_integers_pass_through_all_four_commands` | |
| C47 | families `c47_a_family_has_a_member` | |
| C48 | families `c48_each_member_counts_for_itself` | |
| C49 | families `c49_a_wildcard_and_an_explicit_handler_overlap` | |
| C50 | families `c50_a_peer_is_a_member_that_exists` | |
| C51 | families `c51_a_policy_records_or_delivers_what_is_sent` | |
| C52 | families `c52_a_queue_that_is_empty_at_the_limit_is_complete` | |
| C53 | cli `c53_uniform_v1_draws_the_specified_values` (both engines) | |
| C54 | cli `c54_every_property_starts_the_stream_again` (both engines) | |
| C55 | cli `c55_excluded_samples_are_counted_and_never_refilled` (both engines) | |
| C56 | cli `c56_a_sampling_request_is_checked_before_the_source_is_read` | |
| C57, C58 | cli `c57_c58_a_reader_rejects_truncated_and_unknown_records` | |
| C59 | cli `c59_a_sample_record_needs_its_seed` | |
| C60 | builds `c60_entries_from_earlier_compilers_run_outside_a_build`, builds `damaged_artifacts_from_earlier_compilers_never_run` | |
| C61 | cli `c61_a_changed_payload_is_rejected_before_execution` | |
| C62 | cli `c62_an_unknown_or_inconsistent_build_never_runs`, cli `d5_5_an_unknown_entry_manifest_format_is_unsupported`, cli `d5_5_an_unknown_source_map_format_is_unsupported` | |
| C63 | statements `c63_an_array_length_outside_usize_is_rejected`, generics `c63_a_nat_is_exact_and_takes_the_type_of_its_context`, residue `c63_a_wide_integer_is_reduced_modulo_two_to_the_sixty_four` | |
| C64 | generics `c64_sizes_are_compared_at_the_definition`, generics `c64_sizes_beside_a_type_parameter_are_compared_at_the_definition`, polynomial `c64_a_generic_product_is_compared_at_its_definition` | |
| C65 | traits `c65_a_module_needs_the_group_that_its_trait_requires`, dispatch `c65_the_group_of_the_schnorr_program_works_by_named_calls`, curve `c65_a_module_of_the_schnorr_program_needs_its_additive_group` | |
| C66 | traits `c66_two_implementations_may_not_fit_one_type` | |
| C67 | traits `c67_growing_instances_stop_at_the_nesting_limit`, dispatch `c67_traits_nest_and_an_opaque_type_compares_through_equal` | |
| C68 | traits `c68_an_operator_needs_its_interface_at_the_definition`, dispatch `c68_the_schnorr_program_checks_with_operators`, curve `c68_the_schnorr_program_over_a_declared_group_runs` | |
| C69 | traits `c69_an_opaque_type_has_no_equality_of_its_own` | |
| C70 | quotient `c70_an_extension_field_divides_and_a_split_modulus_does_not` | |
| C71 | curve `c71_a_point_is_on_its_curve_and_in_its_subgroup` | |
| C72 | cli `c72_a_pairing_equation_holds_and_the_pairing_is_bilinear` (both engines) | |
| C73 | curve `c73_an_imported_group_sends_the_bytes_of_its_group_line` (both curves) | |
| C74 | wide `c74_a_named_field_may_have_a_modulus_above_256_bits`, wide `a_wide_modulus_needs_evidence_and_room` (the limit), cli `c45_the_profile_decides_the_widest_integer` (the limit), typed `c74_c77_a_wide_field_value_has_one_encoding`, residue `c74_a_result_is_exact_whatever_width_it_needs`, residue `c74_the_profile_limits_the_modulus_and_no_product_needs_more`, residue `c74_c77_a_residue_has_one_encoding` | |
| C75 | residue `c75_values_of_two_runtime_moduli_do_not_mix` | |
| C76 | quotient `c76_bytes_of_gf_256_have_an_inverse_and_not_every_modulus_gives_a_field` | |
| C77 | typed `c77_a_field_value_has_one_encoding`, typed `c74_c77_a_wide_field_value_has_one_encoding`, residue `c74_c77_a_residue_has_one_encoding`, linear `c77_a_message_holds_the_elements_in_row_major_order`, polynomial `c77_a_polynomial_is_its_coefficients_in_ascending_power`, quotient `c77_a_binary_element_is_its_stored_integer`, rational `c77_a_fraction_is_its_numerator_and_its_denominator` | |
| C78 | curve `c78_an_opaque_value_is_read_by_its_module_and_written_back` | |
| C79 | quotient `c79_ring_lwe_recovers_the_bits_and_sends_eight_bytes` | |
| C80 | families `c80_a_forged_share_opens_a_wrong_secret_or_takes_the_slot`, families `c80_a_signature_rejects_the_forged_share` | |
| C81 | families `c81_a_send_to_a_family_leaves_out_the_sender` | |
| C82 | families `c82_a_threshold_and_a_family_size_must_fit` | |
| C83 | slots `c83_an_asserting_receiver_rejects_a_duplicate_and_a_tolerating_one_keeps_the_first` (two steps of a sequential role, with the member index in a message), state `c83_a_persistent_slot_is_set_by_its_index` (two sessions), events `c83_a_handler_sets_a_persistent_slot_by_its_index` (two dispatches of a handler), families `c83_a_slot_is_set_by_the_index_of_the_sender` | |
| C84 | events `c84_a_rejected_handler_keeps_only_the_draws_it_made` | |
| C85 | families `c85_only_the_party_that_ran_accepts`, families `c85_a_run_accepts_only_if_nothing_is_left_at_the_limit` | |
| C86 | families `c86_a_protocol_with_steps_has_no_family` | |
| C87 | families `c87_a_profile_limits_what_an_entry_sends` (no command takes a custom profile yet, so the limits are given in process), families `c87_seventy_parties_finish_within_the_default_limit`, families `c87_seventy_one_parties_reach_the_default_limit` | |
| C88 | families `c88_the_holders_open_the_secret_and_a_duplicate_stops_the_run` | |
| C89 | families `c89_an_early_or_wrong_opening_stops_the_replay`, families `c89_fifo_delivers_what_a_replay_is_supplied_with_by_hand` | |
| C90 | labels `c90_a_label_in_every_position_reaches_the_program`, labels `both_frontends_report_the_same_misplaced_labels_and_reasons` | |
| C91 | labels `c91_every_sink_is_reported_directly_and_through_an_imported_function`, labels `c91_c94_labels_cross_an_import`, labels `e10_the_comparison_and_each_change_to_it`, variants `c91_the_subject_of_a_match_is_a_sink`, variants `c91_the_subject_of_a_match_is_a_sink_in_an_imported_function` | |
| C92 | labels `c92_labels_follow_fields_elements_and_loops`, labels `e9_each_position_enforces_its_label` (an inner block with the same name) | |
| C93 | labels `c93_a_release_covers_its_result_only`, labels `both_frontends_report_the_same_misplaced_labels_and_reasons` (reasons and constants) | |
| C94 | labels `c91_c94_labels_cross_an_import`, labels `e11_the_audit_finds_the_sites_of_every_module` | |
| C95 | typed `c95_c96_built_in_results_agree_on_the_interpreter_and_the_vm`, labels `both_frontends_report_the_same_sinks_at_the_same_places` (a secret result) | |
| C96 | builtins `c96_every_declaration_with_a_built_in_name_is_rejected_at_the_name`, builtins `x8_a_call_always_means_the_built_in`, typed `c95_c96_built_in_results_agree_on_the_interpreter_and_the_vm` | |
| C97 | typed `c97_field_functions_agree_on_the_interpreter_and_the_vm`, labels `c91_every_sink_is_reported_directly_and_through_an_imported_function` (the secret operand) | |
| C98 | buffers `c98_the_frames_test_and_each_change_to_it`, buffers `x12_a_copy_and_a_slice_never_alias_their_source`, typed `c98_buffers_agree_on_the_interpreter_and_the_vm` | |
| C99 | buffers `c99_a_literal_takes_its_type_from_the_context_only`, buffers `r6_a_role_neither_sends_nor_draws_a_buffer` | |
| C100 | events `c100_a_field_draw_of_a_handler_reads_its_own_slots` (in a handler and in the setup) | |
| C101 | releases `c101_a_value_that_needs_a_release_is_not_sent_without_one`, cli `c101_a_product_with_a_received_point_needs_a_release` | |
| C102 | releases `c102_a_nonce_masks_one_binding`, releases `c102_a_nonce_blinds_one_commitment` | |
| C103 | releases `c103_a_role_level_nonce_masks_a_value_in_one_session_only` | |
| C104 | releases `c104_a_reveal_never_opens_a_mask`, releases `c104_a_reveal_never_opens_another_nonce` | |
| C105 | releases `c105_a_nonce_is_exactly_one_draw`, placement `c105_a_misplaced_draw_is_reported_at_the_site_k1_names`, scan `c105_a_misplaced_draw_is_analysed_where_it_is_written` | |
| C106 | releases `c106_a_product_with_a_guessable_scalar_is_a_warning` | |
| C107 | releases `c107_a_reveal_without_need_is_a_warning`, releases `c107_a_hash_of_a_secret_is_a_warning`, releases `c107_a_nonce_encrypts_once_in_a_block` | |
| C108 | releases `c108_a_refused_value_is_refused_at_each_send` | |
| C109 | releases `c109_the_screen_protocol_and_its_changes`, cli `c109_the_screen_protocol_runs_with_its_release_only`, scan `c109_a_construct_without_an_engine_input_is_named_and_decides_no_goal` | |
| C110 | releases `c110_a_release_in_a_function_permits_no_send`, placement `c110_a_label_inside_a_statement_is_unsupported`, cli `c110_a_release_in_a_function_and_a_nested_nonce` | |
| C111 | cli `c111_diffie_hellman_passes_fails_and_does_not_run`, cli `c111_a_global_check_passes_fails_or_does_not_run`, direct `a_global_check_reads_every_type_and_secrets_on_both_engines` | |
| C112 | group `c112_names_in_diffie_hellman_keep_their_sites`, shapes `c112_names_in_and_outside_a_global_check`, cli `c112_c114_a_goal_needs_its_own_acceptance_condition` | |
| C113 | cli `c113_a_protocol_without_steps_runs_its_setup_and_its_checks`, roots `c113_c114_a_converted_protocol_keeps_its_verification`, scan `c113_c114_the_converted_shapes_keep_their_verdicts` | |
| C114 | roots `c113_c114_a_converted_protocol_keeps_its_verification`, shapes `empty_blocks_stay_in_the_checked_protocol`, cli `c112_c114_a_goal_needs_its_own_acceptance_condition` (M0802), scan `c113_c114_the_converted_shapes_keep_their_verdicts` | |
| C115 | goals `c115_a_declaration_that_the_grammar_lacks_is_refused_at_its_word` | |
| C116 | goals `c116_a_setting_that_can_be_given_once_is_not_given_twice` | |
| C117 | goals `c117_every_name_is_resolved_without_a_scan` | |
| C118 | goals `c118_a_goal_that_cannot_be_checked_is_an_error_of_check` | |
| C119 | engine `c119_the_engine_input_of_login_has_the_verdicts_of_j7`, scan `c119_login_and_its_changes_have_the_verdicts_of_j7` | |
| C120 | scan `c120_secrecy_judges_what_a_role_binds_whether_or_not_it_is_sent` | |
| C121 | scan `c121_an_agreement_with_a_peer_of_fewer_sessions_never_holds`, scan `c121_a_replayed_notice_violates_only_the_injective_agreement` | |
| C122 | goals `c122_the_condition_of_never_follows_the_global_check`, engine `c122_a_goal_without_an_analysis_leaves_the_others_their_verdicts`, scan `c122_a_goal_without_an_analysis_is_unsupported_and_keeps_its_place` | |
| C123 | releases `c123_a_role_without_a_session_count_has_the_largest_one` | |
| C124 | cli `c124_goals_change_no_run_and_a_build_records_them`, scan `c124_a_protocol_without_goals_gets_no_verdict_and_no_success` | |
| C125 | engine `c125_a_timed_corruption_reveals_what_the_role_held`, scan `c125_a_timed_compromise_takes_effect_after_its_step` | |
| C126 | engine `c126_the_engine_input_of_rekey_has_the_verdicts_of_j10`, scan `c126_rekey_and_its_changes_have_the_verdicts_of_j10` | |
| C127 | goals `c127_a_value_held_before_the_corruption_cannot_heal` | |
| C128 | engine `c128_a_delivery_after_the_moment_leaves_a_goal_undecided`, scan `c128_a_delivery_after_the_compromise_leaves_a_goal_unknown` | |
| C129 | engine `c129_healing_is_undecided_when_sessions_overlap`, cli `a_build_refuses_a_declaration_that_its_manifest_cannot_record`, scan `c129_healing_is_unknown_when_sessions_overlap` | |
| C130 | digests `c130_the_suite_of_a_protocol_gives_its_digest` | |
| C131 | hashes `c131_a_wrong_call_or_declaration_is_an_error_at_the_part_at_fault` | |
| C132 | digests `c132_a_join_is_one_operand`, symmetric `c132_a_declared_value_is_hashed_as_its_bytes` | |
| C133 | digests `c133_a_scalar_digest_joins_two_counters` | |
| C134 | hashes `c134_a_scalar_needs_a_group_and_a_test_has_no_suite` | |
| C135 | sealed `c135_a_declared_type_has_no_conversion` | |
| C136 | symmetric `c136_the_receiver_decrypts_under_a_key_that_no_channel_carries`, sealed `c136_a_shared_key_names_its_holders_and_a_key_type` (the four errors), cli `c136_c140_a_shared_key_seals_a_message_and_a_failed_decryption_ends_the_run` | |
| C137 | symmetric `c137_the_channel_has_the_values_of_the_specification` | |
| C138 | symmetric `c138_an_expansion_takes_the_length_of_its_type`, sealed `c138_the_annotation_of_an_expansion_fixes_its_length` (16 bytes are unsupported) | |
| C139 | symmetric `c139_a_second_use_of_a_nonce_leaves_the_secrecy_unknown` | |
| C140 | symmetric `c140_a_failed_decryption_ends_the_role_at_its_site`, cli `c136_c140_a_shared_key_seals_a_message_and_a_failed_decryption_ends_the_run` | |
| C141 | keys `c141_both_schemes_sign_the_message_of_the_specification` | |
| C142 | keys `c142_both_ends_derive_the_key_of_the_specification`, keys `c142_a_zero_ciphertext_or_key_rejects_the_entry_at_the_operation` | |
| C143 | cli `c143_a_scheme_without_an_implementation_passes_only_check`, cli `c143_an_unused_ecdsa_declaration_leaves_every_goal_of_a_scan_unknown`, cli `c143_no_goal_that_depends_on_an_unavailable_scheme_is_decided_too_well` | |
| C144 | counters `c144_a_counter_has_few_operations_and_needs_no_group`, state `c144_a_counter_is_eight_bytes_with_its_own_tag_in_a_hash` | |
| C145 | state `c145_a_counter_at_its_maximum_rejects_the_entry`, state `c145_a_forged_message_leaves_the_counter_for_a_genuine_one`, state `c145_a_forged_ciphertext_leaves_the_counter_for_a_genuine_one` | |
| C146 | typed `c146_every_signed_width_has_the_same_edges_in_constants_and_at_run_time` | |
| C147 | typed `c147_a_signed_integer_is_its_twos_complement_in_messages_and_state`, typed `c147_every_payload_of_the_right_length_is_a_signed_value`, typed `c147_each_signed_edge_is_sent_alone_in_a_structure_and_in_an_array`, typed `c147_a_signed_component_of_another_length_is_malformed`, typed `c147_a_signed_draw_reads_only_the_first_bytes_of_its_slot`, setup `a_signed_draw_is_the_signed_value_of_its_bytes`, cli `c147_signed_integers_pass_through_all_four_commands` | |
| C148 | typed `c148_a_field_draw_reduces_sixteen_more_bytes_than_its_encoding`, draws `c148_a_seeded_run_gives_each_draw_the_next_bytes_that_it_reads` | |
| C149 | typed `c149_field_functions_take_and_return_wide_integers`, wide `a_wide_field_has_roots_bytes_and_values`, wide `a_function_of_u256_does_not_take_a_wide_field`, wide `a_wide_modulus_needs_evidence_and_room` (the errors) | |
| C166 | wide_fields `c166_a_new_value_is_canonical_at_any_unsigned_width`, wide_fields `e10_a_new_value_of_a_secret_runs_one_trace`, fields `m22_new_gives_some_canonical_value_or_none`, fields `e10_a_match_on_whether_a_secret_is_canonical_is_refused` | |
| C150 | builtins `c96_every_declaration_with_a_built_in_name_is_rejected_at_the_name`, wide `a_width_is_a_public_constant_expression` | |
| C151 | project `d6_1_a_command_on_a_file_never_reads_a_project_file` | |
| C152 | project `d6_2_a_target_publishes_the_build_of_its_explicit_command` | |
| C153 | project `d6_3_an_invalid_file_is_refused_at_its_field_or_position` | |
| C154 | project `d6_4_another_format_or_language_is_unsupported` | |
| C155 | project `d6_5_paths_are_relative_to_the_project_file` | |
| C156 | project `d6_6_a_target_name_is_one_portable_directory` | |
| C157 | project `d6_7_the_file_sets_its_options_and_the_command_the_others` | |
| C158 | project `d6_8_every_selected_target_runs_after_a_failure` | |
| C159 | project `d6_9_json_needs_one_target_and_gives_its_stream` | |
| C167 | lsp `a_target_is_checked_with_the_open_text_of_what_it_loads`, lsp `a_refused_project_file_is_shown_once_and_read_again`, lsp_cli `d8_1_every_target_of_a_project_shows_what_check_reports` | |
| C161 | check `c161_a_carriage_return_needs_a_line_feed`, cli `c161_every_command_rejects_a_lone_carriage_return` | |
| C168 | placement `c168_a_statement_draws_under_constant_bounds`, setup `c168_a_skipped_draw_takes_nothing_from_the_stream`, setup `c168_a_rejected_entry_keeps_only_the_draws_it_made`, cli `c168_a_loop_draws_what_the_same_bindings_draw` | |
| C169 | placement `c169_a_send_stands_directly_in_its_step` | |
| C170 | reports `d4_1_a_failure_in_an_import_names_every_open_call` (both engines), reports `d4_2_a_role_block_and_both_checks_name_their_call`, reports `d4_2_an_event_handler_names_its_call`, reports `d4_3_a_generic_function_names_the_call_of_its_instance` (both engines), reports `d4_4_an_operator_relates_its_implementation_before_the_calls` (both engines), reports `d4_5_a_contract_relates_the_call_or_return_it_judges_first` (both engines), reports `d4_6_a_property_relates_its_declaration_before_the_call_and_hides_a_secret` (both engines), reports `d4_7_gas_relates_no_call_and_memory_relates_its_calls` (both engines), reports `d4_9_the_stream_is_the_same_in_a_pipe_and_on_a_terminal` (both engines), reports `c170_a_failure_in_an_import_names_its_calls_in_every_place` (both engines), reports `c170_exhausted_memory_in_an_import_names_its_calls_in_every_place` (both engines), reports `c170_exhausted_gas_in_an_import_names_only_the_entry_in_every_place` (both engines) | |
| C171 | reports `d4_8_a_type_mismatch_relates_the_declaration_of_each_type` | |
| C172 | builds `d5_1_a_build_fails_like_a_run_from_source`, builds `d5_2_a_build_names_the_places_and_calls_in_other_files`, builds `a_build_of_a_protocol_with_handlers_fails_like_a_run_from_source` | |
| C173 | builds `d5_3_a_build_reports_without_its_sources` | |
| C174 | builds `c174_builds_from_earlier_compilers_run_as_they_did`, builds `d5_4_builds_with_older_formats_run_and_report_their_lines`, builds `d5_4_a_function_build_runs_an_entry_and_names_other_files` | |
| C175 | builds `d5_6_a_map_that_contradicts_its_build_never_runs` | |
| C176 | builds `d5_7_a_map_lists_each_site_once_in_order`, builds `d5_8_a_file_that_the_build_does_not_list_is_not_read` | |
| C160 | messages `c160_option_and_result_have_fixed_indices` | |
| C162 | vectors `c162_a_vector_grows_to_its_capacity_and_no_further`, vectors `c162_an_index_from_the_length_on_traps` | |
| C163 | vectors `c163_a_vector_is_its_count_and_that_many_elements`, vectors `c163_a_wrong_count_rejects_before_the_receiver_computes` | |
| C164 | traits `c164_a_name_finds_the_functions_that_its_module_may_use`, traits `c164_the_signature_and_the_type_of_an_implementation_are_checked` | |
| C165 | traits `c165_only_its_module_sees_inside_an_opaque_type` | |

C09 and C19 replace a delivery in process. `run --drop` withholds a delivery and `run --tamper` delivers another value of the same type, so neither can deliver C09's invalid byte `02`. C10, C17, C20 and C145 run their sessions in process, because `run` has no option for more than one. The stream reader for C57 to C59 is the test suite's own, because no command reads a stream.

## Parts without an assertion

A case in the table above has at least one test, but that test doesn't always assert every part of the case. These are the parts a search of the tests found no assertion for. None is confirmed unimplemented, and nothing was run to build this list.

| Case | No assertion found for | Closest test |
|---|---|---|
| C91 | A secret as the subject of a `match`, reached through an imported function | [preview_variants.rs](../../crates/milkybar-lang/tests/preview_variants.rs) asserts it for a function of the same module |
| C143 | `scan` of a protocol that declares ECDSA and never uses it | [unified_cli.rs](../../crates/milkybar-cli/tests/unified_cli.rs) asserts that `check` passes it and that `run` and `build` refuse it |
| C147 | Sending −2 inside a structure or an array. Sending the minimum alone. Sending the minimum inside an array, for widths other than `i8`. | [typed.rs](../../crates/milkybar-proto/tests/typed.rs) delivers every minimum to a receiver, and [unified_cli.rs](../../crates/milkybar-cli/tests/unified_cli.rs) sends `-128i8` in an array |
| C166 | `F::new` of 0, m − 1 and m typed `u16`, `u32`, `u64` or `u128` | [wide_fields.rs](../../crates/milkybar-lower/tests/wide_fields.rs) uses `u8`, `u256` and wider types. [preview_fields.rs](../../crates/milkybar-lang/tests/preview_fields.rs) uses `u16` with 9 and 99. |
| C167 | A project file that is valid when the server starts and then turns invalid | [lsp/tests.rs](../../crates/milkybar-cli/src/lsp/tests.rs) starts invalid, fixes the file and removes it |
| C170 | The combinations marked "Not found" below | [diagnostics.rs](../../crates/milkybar-cli/tests/unified/diagnostics.rs), [builds.rs](../../crates/milkybar-cli/tests/unified/builds.rs) and [unified_cli.rs](../../crates/milkybar-cli/tests/unified_cli.rs) |

C129 names Rekey, which no test builds. Its expected behaviour is asserted on other roots: [unified_builds.rs](../../crates/milkybar-cli/tests/unified_builds.rs) checks that the timed examples are refused at each timed goal and publish nothing.

C170 asks for five failures of an imported function, each reached from four places:

| Failure | Test | Property | Step | `verify`, both kinds |
|---|---|---|---|---|
| Trap | Asserted | Not found, for the related calls | Asserted | Asserted |
| Rejection | Asserted | Asserted | Asserted | Not found |
| Broken contract | Asserted | Asserted | Not found | Not found |
| Out of memory | Asserted | Not found | Not found | Not found |
| Out of gas | Asserted | Not found | Asserted | Not found |

## Waiting

A case is listed once, at the first thing it needs. The stages are those of the [algebra plan](02-algebra.md#rules-and-stages) (A), the protocol plans [05](05-effects.md), [06](06-transitions.md) and [07](07-types.md) (B) and the families of the [retirement plan](01c-legacy-retirement.md#protocols) (R1).

No case is waiting.

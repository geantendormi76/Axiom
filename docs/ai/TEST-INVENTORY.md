# 测试清单（Test Inventory）

> 共 167 个测试文件 / 1646 个 `test_*` 函数。
> 本清单用于让评审者理解覆盖范围，不替代源码；完整测试代码不在核心包内。

## 1. 按文件统计

| 文件 | 用例数 |
|---|---|
| `test_agent_loop_types_contract.py` | 5 |
| `test_aimy_a13_lab_verification.py` | 10 |
| `test_aimy_a14_full_chain_integration.py` | 1 |
| `test_aimy_a15_certification.py` | 5 |
| `test_aimy_a16_canary_verification.py` | 5 |
| `test_aimy_a17_bounty_pipeline.py` | 5 |
| `test_aimy_a4_02_execution_boundary.py` | 9 |
| `test_aimy_a4_batch18_deser_migration.py` | 27 |
| `test_aimy_a4_batch18_lfi_migration.py` | 29 |
| `test_aimy_a4_batch18_nosqli_migration.py` | 28 |
| `test_aimy_a4_batch18_ssti_migration.py` | 28 |
| `test_aimy_a4_batch19_auth_bypass_migration.py` | 5 |
| `test_aimy_a4_batch19_cors_migration.py` | 5 |
| `test_aimy_a4_batch19_fp_filter_migration.py` | 4 |
| `test_aimy_a4_batch19_param_classifier_migration.py` | 4 |
| `test_aimy_a4_batch20_cms_fp_migration.py` | 5 |
| `test_aimy_a4_batch20_idor_migration.py` | 5 |
| `test_aimy_a4_batch20_version_fp_migration.py` | 5 |
| `test_aimy_a4_batch21_payload_engine_migration.py` | 5 |
| `test_aimy_a4_batch21_waf_bypass_migration.py` | 5 |
| `test_aimy_a4_batch22_sqli_blind_migration.py` | 5 |
| `test_aimy_a4_batch22_ssrf_migration.py` | 5 |
| `test_aimy_a4_batch22_xxe_migration.py` | 5 |
| `test_aimy_a4_batch23_attack_graph_migration.py` | 5 |
| `test_aimy_a4_batch23_attack_tree_migration.py` | 5 |
| `test_aimy_a4_next1_cmdi_contract.py` | 19 |
| `test_aimy_a4_next3_cmdi_migration.py` | 37 |
| `test_aimy_a4_next5_reasoning_contract.py` | 18 |
| `test_ast_evidence_contract.py` | 14 |
| `test_ast_extractor_binary_and_template_contract.py` | 2 |
| `test_ast_template_query_contract.py` | 4 |
| `test_truth_chain_d1_d2_d4_contract.py` | 3 |
| `test_truth_chain_d3_d6_contract.py` | 4 |
| `test_truth_chain_d10_d11_contract.py` | 4 |
| `test_surface_identity_contract.py` | 4 |
| `test_phase1_parameters_forms_contract.py` | 4 |
| `test_phase1_surface_remaining_contract.py` | 3 |
| `test_phase1_execution_wiring_contract.py` | 4 |
| `test_ast_extractor_contract.py` | 6 |
| `test_audit_checkpoint_contract.py` | 8 |
| `test_authorization_baseline_contract.py` | 6 |
| `test_authorization_formal_contract.py` | 10 |
| `test_authorization_loader_contract.py` | 12 |
| `test_authorized_live_canary_baseline_contract.py` | 3 |
| `test_benchmark_track_a_e2e.py` | 1 |
| `test_bounty_eligibility_gate_after_promotion_chain_contract.py` | 6 |
| `test_bounty_eligibility_gate_contract.py` | 4 |
| `test_bounty_poc_flywheel_contract.py` | 2 |
| `test_bounty_submission_edge_contract.py` | 5 |
| `test_bounty_submission_empty_evidence_semantics_contract.py` | 6 |
| `test_bounty_submission_package_assembly_contract.py` | 7 |
| `test_bounty_submission_package_contract.py` | 2 |
| `test_bounty_submission_trace_fidelity_contract.py` | 7 |
| `test_campaign_contract.py` | 18 |
| `test_canary_activation_gate_contract.py` | 14 |
| `test_canary_audit_adapter_contract.py` | 17 |
| `test_canary_audit_contract_contract.py` | 11 |
| `test_canary_authorized_canary_integration_contract.py` | 16 |
| `test_canary_authorized_config_contract.py` | 16 |
| `test_canary_controlled_execution_contract.py` | 14 |
| `test_canary_controller_gate_chain_contract.py` | 12 |
| `test_canary_controller_state_machine_contract.py` | 13 |
| `test_canary_evidence_binding_contract.py` | 12 |
| `test_canary_evidence_binding_store_contract.py` | 10 |
| `test_canary_evidence_commit_contract.py` | 15 |
| `test_canary_evidence_commit_integration_contract.py` | 16 |
| `test_canary_evidence_finalization_contract.py` | 18 |
| `test_canary_evidence_finalizer_contract.py` | 11 |
| `test_canary_evidence_verification_integration_contract.py` | 17 |
| `test_canary_execution_adapter_contract.py` | 13 |
| `test_canary_execution_contract.py` | 16 |
| `test_canary_execution_integration_contract.py` | 18 |
| `test_canary_execution_lifecycle_submission_contract.py` | 15 |
| `test_canary_execution_outcome_contract.py` | 15 |
| `test_canary_execution_plan_integration_contract.py` | 16 |
| `test_canary_execution_preparation_contract.py` | 15 |
| `test_canary_execution_receipt_contract.py` | 12 |
| `test_canary_execution_runner_adapter_contract.py` | 11 |
| `test_canary_finding_projection_contract.py` | 15 |
| `test_canary_finding_projection_integration_contract.py` | 17 |
| `test_canary_finding_promotion_contract.py` | 16 |
| `test_canary_finding_promotion_handoff_contract.py` | 17 |
| `test_canary_fresh_confirmation_integration_contract.py` | 16 |
| `test_canary_human_authorization_contract.py` | 18 |
| `test_canary_human_authorization_integration_contract.py` | 16 |
| `test_canary_promotion_execution_handoff_contract.py` | 16 |
| `test_canary_promotion_pipeline_adapter_contract.py` | 16 |
| `test_canary_promotion_pipeline_execution_contract.py` | 16 |
| `test_canary_promotion_readiness_contract.py` | 18 |
| `test_canary_real_promotion_execution_contract.py` | 15 |
| `test_canary_real_promotion_execution_executor_contract.py` | 16 |
| `test_canary_runtime_boundary_contract.py` | 15 |
| `test_canary_runtime_evidence_contract.py` | 16 |
| `test_canary_runtime_evidence_integration_contract.py` | 17 |
| `test_canary_runtime_execution_contract.py` | 16 |
| `test_canary_runtime_execution_integration_contract.py` | 17 |
| `test_canary_runtime_execution_receipt_integration_contract.py` | 17 |
| `test_canary_runtime_executor_contract.py` | 14 |
| `test_canary_submission_authorization_contract.py` | 12 |
| `test_canary_submission_package_integration_contract.py` | 20 |
| `test_canary_submission_preparation_integration_contract.py` | 17 |
| `test_canary_submission_review_handoff_integration_contract.py` | 19 |
| `test_canary_verification_receipt_assembly_contract.py` | 11 |
| `test_canary_verification_receipt_integration_contract.py` | 17 |
| `test_candidate_fresh_poc_verification_contract.py` | 8 |
| `test_candidates_from_ast_evidence_contract.py` | 7 |
| `test_content_discovery_contract.py` | 6 |
| `test_cross_run_evidence_isolation_contract.py` | 7 |
| `test_curl_adapter.py` | 6 |
| `test_d2_capability_enforcement_negative_contract.py` | 6 |
| `test_d3_research_boundary_negative_contract.py` | 4 |
| `test_d4_ipc_contract.py` | 4 |
| `test_d4_track_a_lineage_negative_contract.py` | 5 |
| `test_d5_delivery_projection_negative_contract.py` | 5 |
| `test_d6_live_canary_negative_contract.py` | 17 |
| `test_d7_production_hardening_contract.py` | 5 |
| `test_denial_classification_contract.py` | 12 |
| `test_detector_advanced_axes_contract.py` | 8 |
| `test_evidence_provenance_integrity_contract.py` | 11 |
| `test_evidence_set_composition_contract.py` | 15 |
| `test_evidence_verification_promotion_chain_contract.py` | 5 |
| `test_execution_trace_contract.py` | 7 |
| `test_finding_record.py` | 7 |
| `test_fresh_verifier_contract.py` | 3 |
| `test_host_scope_exact_match_contract.py` | 15 |
| `test_http_transport.py` | 11 |
| `test_hypothesis_engine.py` | 7 |
| `test_identity_binding_contract.py` | 8 |
| `test_identity_matrix_contract.py` | 5 |
| `test_information_gain_planner_contract.py` | 3 |
| `test_invariant_evaluator_contract.py` | 2 |
| `test_javascript_download_contract.py` | 12 |
| `test_knowledge_promoter_contract.py` | 8 |
| `test_local_chain_rehearsal.py` | 4 |
| `test_local_server_fixture.py` | 3 |
| `test_multi_run_continuity.py` | 4 |
| `test_neural_triage_contract.py` | 6 |
| `test_normalize_katana_contract.py` | 4 |
| `test_per_param_budget_contract.py` | 5 |
| `test_detector_false_positive_control_contract.py` | 5 |
| `test_param_semantic_order_contract.py` | 12 |
| `test_production_capability_path_contract.py` | 9 |
| `test_production_truth_hardening_contract.py` | 10 |
| `test_recon_collection_evidence_binding_contract.py` | 11 |
| `test_recon_crawl_and_ratelimit_contract.py` | 12 |
| `test_recon_probe_and_detector_dispatch_contract.py` | 14 |
| `test_reporting_projections_contract.py` | 10 |
| `test_research_evidence_all.py` | 3 |
| `test_research_graph_contract.py` | 6 |
| `test_research_loop_contract.py` | 1 |
| `test_risk_engine_and_worker_contract.py` | 5 |
| `test_roe_enforcement_gate_contract.py` | 4 |
| `test_semantic_equivalence_contract.py` | 6 |
| `test_skill_contracts.py` | 3 |
| `test_sqli_volume_diff_contract.py` | 3 |
| `test_submission_artifact_authority_boundary_contract.py` | 5 |
| `test_submission_narrative_and_submission_fields_contract.py` | 7 |
| `test_submission_package_semantic_boundary_contract.py` | 7 |
| `test_targeted_audit_contract.py` | 10 |
| `test_threat_model_contract.py` | 4 |
| `test_tool_contracts.py` | 5 |
| `test_triage_dispatcher.py` | 6 |
| `test_triage_dispatcher_semantics.py` | 1 |
| `test_triage_sanitization_contract.py` | 3 |
| `test_typed_operators.py` | 3 |
| `test_unauth_access_dispatch_contract.py` | 9 |
| `test_verification_and_promotion_gate.py` | 18 |

## 2. 核心契约测试名（与主链直接相关）

### `test_authorization_loader_contract.py` (12)

- `test_A_valid_json_constructs_record`
- `test_B_missing_file_fails_closed`
- `test_C_invalid_json_fails_closed`
- `test_D_missing_required_field_fails_closed`
- `test_E_wrong_field_type_fails_closed`
- `test_F_example_not_treated_as_real`
- `test_L_local_record_present_loads_from_default_path`
- `test_G_loaded_authorship_consumed_by_roe`
- `test_H_no_authorization_keeps_fail_closed`
- `test_I_destructive_flag_does_not_breach_read_only_boundary`
- `test_J_missing_engagement_type_defaults_to_read_only_canary`
- `test_K_unsupported_engagement_types_fails_closed`

### `test_campaign_contract.py` (18)

- `test_01_parse_forms`
- `test_02_invalid_forms_raise`
- `test_03_load_dedupes_and_skips_bad_lines`
- `test_01_urls_become_tasks_with_params_and_host_filter`
- `test_02_js_files_become_tasks`
- `test_03_static_assets_and_cache_busters_are_excluded`
- `test_03b_prioritize_prefers_param_api_endpoints_over_marketing_pages`
- `test_04_merge_by_base_path_unions_params`
- `test_01_record_and_reload`
- `test_02_corrupt_ledger_fails_loud`
- `test_01_metrics`
- `test_02_stop_rules`
- `test_03_missing_file_is_zero_metrics`
- `test_04_detection_metrics_are_merged`
- `test_01_detector_waf_hits_are_counted`
- `test_01_summary_is_deterministic_and_lists_confirmed`
- `test_01_full_campaign_on_local_fixture`
- `test_01_edge_blocked_host_is_not_scanned`

### `test_content_discovery_contract.py` (6)

- `test_01_wordlist_filters_cross_origin_and_comments`
- `test_02_variants_cover_sourcemap_backup_and_root_probes`
- `test_01_hits_and_soft_404`
- `test_02_budget_is_hard_capped`
- `test_03_waf_status_stops_run`
- `test_04_artifacts`

### `test_curl_adapter.py` (6)

- `test_01_curl_adapter_ok_response_and_raw_bytes`
- `test_02_curl_adapter_forbidden_and_not_found`
- `test_03_curl_adapter_binary_response_preserves_raw_bytes`
- `test_04_curl_adapter_deterministic_timeout`
- `test_05_credential_physical_delivery_and_audit_redaction`
- `test_06_roe_boundary_enforcement_blocks_before_curl_process`

### `test_host_scope_exact_match_contract.py` (15)

- `test_01_root_host_exact_match_succeeds`
- `test_02_unauthorized_subdomain_is_rejected`
- `test_03_explicitly_authorized_subdomain_exact_match`
- `test_04_lookalike_and_out_of_root_rejected`
- `test_05_normalization_case_and_trailing_dot`
- `test_06_invalid_subdomain_list_fails_closed`
- `test_07_wildcard_entry_rejected`
- `test_08_out_of_root_entry_rejected`
- `test_09_invalid_hostname_fails_closed`
- `test_10_root_host_passes_roe`
- `test_11_unauthorized_subdomain_blocked_roe`
- `test_12_authorized_subdomain_passes_only_with_runtime_inclusion`
- `test_13_runtime_scope_cannot_expand_authorization`
- `test_14_lookalike_blocked_roe`
- `test_15_normalization_passes_roe`

### `test_http_transport.py` (11)

- `test_01_post_uses_json_payload`
- `test_02_get_uses_query_params`
- `test_03_forbidden_and_not_found_contracts`
- `test_04_duck_typing_facade_methods_get_and_post`
- `test_05_unauthorized_external_rejected_before_subprocess`
- `test_06_fail_closed_authorization_branches_rejected_before_subprocess`
- `test_07_http_transport_without_scope_fails_closed`
- `test_08_missing_both_contexts_is_rejected_before_subprocess`
- `test_09_complete_context_allows_physical_execution`
- `test_10_facade_yields_priority_to_physical_boundary`
- `test_11_capability_rejection_originates_at_physical_boundary`

### `test_per_param_budget_contract.py` (5)

- `test_01_each_param_gets_own_budget`
- `test_02_total_budget_caps_second_param`
- `test_03_default_mode_keeps_shared_budget`
- `test_04_method_not_allowed_counts_as_block_signal`
- `test_05_no_params_has_no_group`

### `test_recon_probe_and_detector_dispatch_contract.py` (14)

- `test_01_probe_returns_live_record_without_following_redirect`
- `test_02_probe_records_cross_host_redirect_as_observation_only`
- `test_03_probe_blocks_unauthorized_host_before_any_request`
- `test_03b_probe_records_transport_failure_reason`
- `test_04_probe_artifacts_are_deterministic`
- `test_01_skip_when_method_not_allowed_by_scope`
- `test_02_no_params_records_skip_instead_of_silent_success`
- `test_03_budget_is_hard_capped`
- `test_04_budgeted_session_raises_before_egress`
- `test_05_unknown_session_kwargs_are_rejected_not_dropped`
- `test_01_marker_derivation_rules`
- `test_02_hit_without_marker_yields_needs_validation`
- `test_03_reflected_xss_is_confirmed_only_after_fresh_replay`
- `test_04_invariant_requires_declared_markers`

### `test_sqli_volume_diff_contract.py` (3)

- `test_01_volume_diff_hit_and_confirmation`
- `test_02_clean_endpoint_not_flagged`
- `test_03_volume_axis_runs_before_heavy_detector`

### `test_submission_narrative_and_submission_fields_contract.py` (7)

- `test_01_xss_narrative_is_reflection_specific`
- `test_02_sqli_time_narrative_mentions_latency`
- `test_03_xxe_narrative_keeps_raw_body_reference`
- `test_04_authorization_narrative_is_unchanged`
- `test_05_sensitive_request_headers_are_redacted`
- `test_01_parse_method_url_headers_body`
- `test_02_parse_missing_values_stays_empty`

### `test_targeted_audit_contract.py` (10)

- `test_01_canary_pipeline_end_to_end_on_fixture`
- `test_02_allow_destructive_cannot_self_grant_before_transport`
- `test_03_production_path_ready_result_via_build_handoff`
- `test_04_production_path_block_when_fresh_missing`
- `test_05_production_path_block_when_not_reproduced`
- `test_07_end_to_end_reproduced_finding_produces_traceable_bounty_package`
- `test_08_end_to_end_not_reproduced_produces_no_bounty_draft`
- `test_10_end_to_end_executor_missing_blocks_safely`
- `test_09_end_to_end_with_real_authorization_record_consumes_record`
- `test_06_production_path_block_when_invariant_not_vulnerable`

### `test_unauth_access_dispatch_contract.py` (9)

- `test_01_pii_value_is_marker`
- `test_02_plain_html_has_no_marker`
- `test_03_single_business_key_without_pii_is_not_enough`
- `test_01_unauthenticated_profile_is_detected_and_confirmed`
- `test_02_public_page_without_data_is_not_hit`
- `test_02b_public_html_with_pii_is_not_a_finding`
- `test_03_catch_all_spa_is_rejected`
- `test_04_protected_endpoint_is_not_hit`
- `test_05_budget_exhaustion_prevents_differential`

### `test_verification_and_promotion_gate.py` (18)

- `test_self_verification_is_rejected`
- `test_missing_originator_is_rejected`
- `test_self_verification_rejected_after_strip`
- `test_independent_verifier_confirms_valid_finding`
- `test_independent_verifier_can_correct_fields`
- `test_force_reject_records_rejected_verification`
- `test_rejected_finding_is_rejected_by_independent_verifier`
- `test_promote_transitions_needs_validation_to_confirmed`
- `test_promote_inherits_severity_and_root_cause`
- `test_promote_rejects_non_needs_validation`
- `test_promote_rejects_unapproved_verification`
- `test_promote_rejects_missing_severity`
- `test_promote_rejects_missing_root_cause`
- `test_missing_grounding_is_rejected`
- `test_promotion_gate_blocks_without_independent_verification`
- `test_promotion_gate_blocks_unapproved_verification`
- `test_promotion_gate_blocks_unresolved_finding`
- `test_verified_finding_passes_promotion_gate`


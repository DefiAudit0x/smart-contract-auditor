"""G7 ready-step local exercise: bypass-route inventory enforcement.

Executes locally what can be executed without live delivery:
re-checks the pinned bypass/output/egress/spawn/dynamic/server/
response/console/logging inventories for unclassified sites and
boundary-order failures, and reports known bypasses honestly.

This is integration-kind local evidence only. Known legacy bypass
routes still exist, there is no live delivery, and no output
propagation proof: G7 remains OPEN, 0 steps close, Q6 remains
GATE FAIL / DO NOT QUALIFY. Nothing here can be submitted as
live evidence (see closure_batch7 intake, which rejects weaker
kinds for G7 steps).

Inventory-key coverage: BYPASS_KEYS are the route/leakage keys whose
sites are summarised as bypass routes.  Every other key returned by
build_inventory() is documented below in exactly one of SITE_KEYS
(classified-site inventories; unclassified sites fail closed whenever
the key is present), ROUTE_KEYS, COUNT_KEYS, FAILURE_KEYS, or
SCOPE_KEYS, and INVENTORY_KEY_COVERAGE maps every documented key to
its category.  An inventory carrying an undocumented key fails
closed: a new scanner cannot slip past this exercise by adding a
key nobody classified.  The exact key set is pinned by
tests/test_lbs_g7_routes.py against build_inventory().
"""
from dataclasses import dataclass

LOCAL_ONLY = "LOCAL_EXERCISE_ONLY"
ENFORCEMENT_OK = "ENFORCEMENT_OK_LOCAL"
ENFORCEMENT_FAIL = "ENFORCEMENT_FAIL_CLOSED"
EVIDENCE_KIND = "integration"  # never "live"


# Inventory keys that are routes around / out of the chain.
BYPASS_KEYS = (
    "direct_provider_calls", "output_callers", "egress_sites",
    "spawn_sites", "dynamic_sites", "computed_attr_sites",
    "filesystem_write_sites", "server_bind_sites", "database_access_sites",
    "background_dispatch_sites", "console_output_sites", "logging_output_sites",
    "http_response_sites", "filesystem_read_sites", "deserialization_sites",
    "import_path_sites", "native_load_sites", "ipc_sites",
    "shell_command_sites",
)

# Every classified-site inventory key (BYPASS_KEYS included).
SITE_KEYS = (
    "direct_provider_calls", "output_callers", "egress_sites",
    "spawn_sites", "dynamic_sites", "computed_attr_sites",
    "filesystem_write_sites", "env_access_sites", "operator_input_sites",
    "server_bind_sites", "database_access_sites", "background_dispatch_sites",
    "console_output_sites", "logging_output_sites", "http_response_sites",
    "filesystem_read_sites", "deserialization_sites", "import_path_sites",
    "clock_access_sites", "native_load_sites", "process_exit_sites",
    "entropy_sites", "permission_sites", "archive_sites",
    "tempfile_sites", "ipc_sites", "tls_bypass_sites",
    "weak_hash_sites", "sql_string_sites", "unsafe_xml_sites",
    "shell_command_sites", "weak_cipher_sites", "debug_hook_sites",
    "jwt_bypass_sites", "credential_sites", "cors_cookie_sites",
    "bare_except_sites", "exception_swallow_sites", "assert_guard_sites",
    "introspection_sites", "inspect_route_sites", "warning_suppression_sites",
    "import_hook_sites", "process_state_sites", "execution_hook_sites",
    "finalizer_hook_sites", "monkeypatch_sites", "code_compile_sites",
    "context_state_sites", "fd_manipulation_sites", "global_state_sites",
    "sync_primitive_sites", "record_derivation_sites", "deferred_execution_sites",
    "context_manager_sites", "serialization_sites", "crypto_digest_sites",
    "signature_operation_sites", "lossy_text_sites", "byte_decoding_sites",
    "json_decoding_sites", "numeric_coercion_sites", "string_coercion_sites",
    "boolean_coercion_sites", "identity_hash_sites", "operator_comparison_sites",
    "zip_truncation_sites", "mutable_default_sites", "sequence_repeat_sites",
    "duplicate_dict_key_sites", "generator_len_sites", "zero_slice_step_sites",
    "unpack_arity_sites", "mutator_result_capture_sites", "property_arity_sites",
    "unreachable_tail_sites", "literal_index_bounds_sites", "tuple_assert_sites",
    "bool_except_selector_sites", "invalid_literal_raise_sites", "zero_divisor_sites",
    "negative_shift_sites", "text_bytes_concat_sites", "noncallable_literal_sites",
    "noniterable_loop_sites", "noncontainer_membership_sites", "finally_return_sites",
    "repeated_method_def_sites", "repeated_destructuring_dest_sites", "nested_loop_cursor_reuse_sites",
    "missing_list_separator_sites", "accidental_singleton_tuple_sites", "redundant_placeholder_sites",
    "conditional_staircase_sites", "redundant_nested_list_spread_sites", "wildcard_only_match_sites",
    "identical_conditional_branches_sites", "json_hook_sites", "sql_factory_sites",
    "time_ampm_sites", "rx_shape_sites", "log_extra_sites",
    "proc_text_sites", "path_glob_sites", "temp_return_sites",
    "copy_tree_sites", "test_regex_sites", "dc_order_sites",
    "query_first_sites", "mock_reset_sites", "csv_spill_sites",
    "buffer_pin_sites", "dec_step_sites", "quantile_end_sites",
    "pool_chunk_sites", "cal_week_sites", "zip_strict_discarded_sites",
    "bisect_key_sites", "heap_empty_sites", "deque_zero_sites",
    "counter_neg_sites", "chain_write_sites", "default_get_sites",
    "order_move_sites", "proxy_live_sites", "group_drain_sites",
    "tee_source_sites", "islice_neg_sites", "repeat_shared_sites",
    "accum_seed_sites", "product_reuse_sites", "compress_short_sites",
    "filter_invert_sites", "partial_dup_sites", "reduce_empty_sites",
    "cache_mutable_sites", "dispatch_union_sites", "enum_alias_sites",
    "flag_zero_sites", "named_replace_sites", "field_factory_sites",
    "asdict_identity_sites", "slot_vars_sites", "weak_temp_sites",
    "finalize_bound_sites", "stack_pop_sites", "closing_double_sites",
    "suppress_instance_sites", "genctx_return_sites", "asyncctx_sync_sites",
    "barrier_parties_sites", "event_stale_sites", "condition_owner_sites",
    "bounded_over_sites", "thread_rerun_sites", "future_cancel_sites",
    "exec_shutdown_sites", "queue_ack_sites", "queue_full_sites",
    "coro_reawait_sites", "task_result_sites", "wait_coro_sites",
    "loop_closed_sites", "asyncgen_next_sites", "timeout_reschedule_sites",
    "taskgroup_late_sites", "runner_closed_sites", "chainmap_write_sites",
    "popitem_last_type_sites", "most_common_neg_sites", "deque_rotate_type_sites",
    "defaultdict_factory_value_sites", "nlargest_neg_sites", "bisect_lo_hi_sites",
    "array_typecode_sites", "struct_format_empty_sites", "struct_repeat_zero_sites",
    "re_flags_type_sites", "path_match_empty_sites", "fnmatch_empty_sites",
    "textwrap_width_sites", "textwrap_tabsize_sites", "matcher_autojunk_type_sites",
    "calendar_month_sites", "datetime_literal_range_sites", "timedelta_value_type_sites",
    "timezone_offset_big_sites", "decimal_prec_sites", "fraction_zero_den_sites",
    "factorial_neg_sites", "sqrt_neg_sites", "log_nonpositive_sites",
    "randint_inverted_sites", "choice_empty_sites", "sample_k_big_sites",
    "mean_empty_sites", "median_empty_sites", "permutations_r_neg_sites",
    "combinations_r_big_sites", "groupby_key_zero_sites", "sorted_key_zero_sites",
    "minmax_key_zero_sites", "filter_lambda_zero_sites", "map_lambda_zero_sites",
    "lru_maxsize_neg_sites", "lru_typed_type_sites", "suppress_noargs_sites",
    "warnings_action_sites", "warnings_category_type_sites", "logging_level_name_sites",
    "setlevel_name_sites", "chmod_mode_type_sites", "umask_big_sites",
    "signal_handler_value_sites", "subprocess_timeout_neg_sites", "pprint_width_sites",
    "pretty_depth_sites",
)

# Site keys that are not direct bypass routes; still fail closed.
NON_BYPASS_SITE_KEYS = (
    "env_access_sites", "operator_input_sites", "clock_access_sites",
    "process_exit_sites", "entropy_sites", "permission_sites",
    "archive_sites", "tempfile_sites", "tls_bypass_sites",
    "weak_hash_sites", "sql_string_sites", "unsafe_xml_sites",
    "weak_cipher_sites", "debug_hook_sites", "jwt_bypass_sites",
    "credential_sites", "cors_cookie_sites", "bare_except_sites",
    "exception_swallow_sites", "assert_guard_sites", "introspection_sites",
    "inspect_route_sites", "warning_suppression_sites", "import_hook_sites",
    "process_state_sites", "execution_hook_sites", "finalizer_hook_sites",
    "monkeypatch_sites", "code_compile_sites", "context_state_sites",
    "fd_manipulation_sites", "global_state_sites", "sync_primitive_sites",
    "record_derivation_sites", "deferred_execution_sites", "context_manager_sites",
    "serialization_sites", "crypto_digest_sites", "signature_operation_sites",
    "lossy_text_sites", "byte_decoding_sites", "json_decoding_sites",
    "numeric_coercion_sites", "string_coercion_sites", "boolean_coercion_sites",
    "identity_hash_sites", "operator_comparison_sites", "zip_truncation_sites",
    "mutable_default_sites", "sequence_repeat_sites", "duplicate_dict_key_sites",
    "generator_len_sites", "zero_slice_step_sites", "unpack_arity_sites",
    "mutator_result_capture_sites", "property_arity_sites", "unreachable_tail_sites",
    "literal_index_bounds_sites", "tuple_assert_sites", "bool_except_selector_sites",
    "invalid_literal_raise_sites", "zero_divisor_sites", "negative_shift_sites",
    "text_bytes_concat_sites", "noncallable_literal_sites", "noniterable_loop_sites",
    "noncontainer_membership_sites", "finally_return_sites", "repeated_method_def_sites",
    "repeated_destructuring_dest_sites", "nested_loop_cursor_reuse_sites", "missing_list_separator_sites",
    "accidental_singleton_tuple_sites", "redundant_placeholder_sites", "conditional_staircase_sites",
    "redundant_nested_list_spread_sites", "wildcard_only_match_sites", "identical_conditional_branches_sites",
    "json_hook_sites", "sql_factory_sites", "time_ampm_sites",
    "rx_shape_sites", "log_extra_sites", "proc_text_sites",
    "path_glob_sites", "temp_return_sites", "copy_tree_sites",
    "test_regex_sites", "dc_order_sites", "query_first_sites",
    "mock_reset_sites", "csv_spill_sites", "buffer_pin_sites",
    "dec_step_sites", "quantile_end_sites", "pool_chunk_sites",
    "cal_week_sites", "zip_strict_discarded_sites", "bisect_key_sites",
    "heap_empty_sites", "deque_zero_sites", "counter_neg_sites",
    "chain_write_sites", "default_get_sites", "order_move_sites",
    "proxy_live_sites", "group_drain_sites", "tee_source_sites",
    "islice_neg_sites", "repeat_shared_sites", "accum_seed_sites",
    "product_reuse_sites", "compress_short_sites", "filter_invert_sites",
    "partial_dup_sites", "reduce_empty_sites", "cache_mutable_sites",
    "dispatch_union_sites", "enum_alias_sites", "flag_zero_sites",
    "named_replace_sites", "field_factory_sites", "asdict_identity_sites",
    "slot_vars_sites", "weak_temp_sites", "finalize_bound_sites",
    "stack_pop_sites", "closing_double_sites", "suppress_instance_sites",
    "genctx_return_sites", "asyncctx_sync_sites", "barrier_parties_sites",
    "event_stale_sites", "condition_owner_sites", "bounded_over_sites",
    "thread_rerun_sites", "future_cancel_sites", "exec_shutdown_sites",
    "queue_ack_sites", "queue_full_sites", "coro_reawait_sites",
    "task_result_sites", "wait_coro_sites", "loop_closed_sites",
    "asyncgen_next_sites", "timeout_reschedule_sites", "taskgroup_late_sites",
    "runner_closed_sites", "chainmap_write_sites", "popitem_last_type_sites",
    "most_common_neg_sites", "deque_rotate_type_sites", "defaultdict_factory_value_sites",
    "nlargest_neg_sites", "bisect_lo_hi_sites", "array_typecode_sites",
    "struct_format_empty_sites", "struct_repeat_zero_sites", "re_flags_type_sites",
    "path_match_empty_sites", "fnmatch_empty_sites", "textwrap_width_sites",
    "textwrap_tabsize_sites", "matcher_autojunk_type_sites", "calendar_month_sites",
    "datetime_literal_range_sites", "timedelta_value_type_sites", "timezone_offset_big_sites",
    "decimal_prec_sites", "fraction_zero_den_sites", "factorial_neg_sites",
    "sqrt_neg_sites", "log_nonpositive_sites", "randint_inverted_sites",
    "choice_empty_sites", "sample_k_big_sites", "mean_empty_sites",
    "median_empty_sites", "permutations_r_neg_sites", "combinations_r_big_sites",
    "groupby_key_zero_sites", "sorted_key_zero_sites", "minmax_key_zero_sites",
    "filter_lambda_zero_sites", "map_lambda_zero_sites", "lru_maxsize_neg_sites",
    "lru_typed_type_sites", "suppress_noargs_sites", "warnings_action_sites",
    "warnings_category_type_sites", "logging_level_name_sites", "setlevel_name_sites",
    "chmod_mode_type_sites", "umask_big_sites", "signal_handler_value_sites",
    "subprocess_timeout_neg_sites", "pprint_width_sites", "pretty_depth_sites",
)

# Route/model entry lists; boundary order is checked separately.
ROUTE_KEYS = (
    "route_entries", "model_entries",
)

# Derived counts of ROUTE_KEYS; no sites to classify.
COUNT_KEYS = (
    "total_route_entries", "model_bound_routes", "non_model_bound_routes",
    "model_provider_calls",
)

# Boundary-order / unclassified-site failure strings.
FAILURE_KEYS = (
    "boundary_order_failures",
)

# Explicit scan scope: excluded patterns/paths, critical scanners, limitations.
SCOPE_KEYS = (
    "excluded_patterns", "excluded_paths", "critical_scanners",
    "scan_limitations",
)

# Every build_inventory() key -> documented category.  Built from the
# tuples above so a key cannot be documented twice or silently dropped
# from a category without changing this mapping.
INVENTORY_KEY_COVERAGE = {}
for _key in BYPASS_KEYS:
    INVENTORY_KEY_COVERAGE[_key] = "bypass route sites (summarised)"
for _key in NON_BYPASS_SITE_KEYS:
    INVENTORY_KEY_COVERAGE[_key] = (
        "classified site inventory, not a direct bypass route; "
        "unclassified sites fail closed when present")
for _key in ROUTE_KEYS:
    INVENTORY_KEY_COVERAGE[_key] = "route/model entries"
for _key in COUNT_KEYS:
    INVENTORY_KEY_COVERAGE[_key] = "derived count"
for _key in FAILURE_KEYS:
    INVENTORY_KEY_COVERAGE[_key] = "failure strings (fail closed)"
for _key in SCOPE_KEYS:
    INVENTORY_KEY_COVERAGE[_key] = "explicit scan scope / limitations"
del _key


@dataclass(frozen=True)
class RouteSummary:
    key: str
    total: int
    classified: int
    unclassified: int
    legacy_bypass: int


@dataclass(frozen=True)
class G7LocalResult:
    status: str
    enforcement: str
    evidence_kind: str
    summaries: tuple
    boundary_failures: int
    total_sites: int
    unclassified_sites: int
    known_legacy_bypasses: int
    steps_closed: int
    gates_closed: int
    q6: str
    reasons: tuple
    # Coverage accounting (defaults keep older constructors working).
    documented_inventory_keys: tuple = ()
    undocumented_inventory_keys: tuple = ()
    checked_site_keys: tuple = ()
    non_bypass_unclassified_sites: int = 0


def _summarize(key, sites):
    total = len(sites)
    unclassified = 0
    legacy = 0
    for site in sites:
        classification = getattr(site, "classification", None)
        if classification is None:
            unclassified += 1
        elif "legacy" in classification or "bypass" in classification:
            legacy += 1
    return RouteSummary(key, total, total - unclassified,
                        unclassified, legacy)


def evaluate_inventory(inventory):
    """Fail closed on any unclassified site or boundary failure.

    Known classified legacy bypasses do not fail enforcement
    (they are pinned), but they are counted and keep G7-1 open:
    pinning is not closing.  Undocumented inventory keys and
    unclassified sites under any documented site key (bypass or
    not) also fail closed.
    """
    if type(inventory) is not dict:
        raise ValueError("inventory must be a dict")
    summaries = []
    for key in BYPASS_KEYS:
        sites = inventory.get(key)
        if sites is None:
            raise ValueError("missing inventory key: " + key)
        summaries.append(_summarize(key, sites))
    failures = inventory.get("boundary_order_failures")
    if failures is None:
        raise ValueError("missing boundary_order_failures")
    undocumented = tuple(sorted(
        key for key in inventory
        if key not in INVENTORY_KEY_COVERAGE))
    checked_site_keys = tuple(
        key for key in SITE_KEYS if key in inventory)
    non_bypass_unclassified = 0
    for key in NON_BYPASS_SITE_KEYS:
        sites = inventory.get(key)
        if sites is None:
            continue
        non_bypass_unclassified += _summarize(key, sites).unclassified
    total = 0
    unclassified = 0
    legacy = 0
    for summary in summaries:
        total += summary.total
        unclassified += summary.unclassified
        legacy += summary.legacy_bypass
    reasons = []
    if unclassified > 0:
        reasons.append("unclassified bypass-route sites present")
    if non_bypass_unclassified > 0:
        reasons.append(
            "unclassified sites in documented non-bypass inventories")
    if undocumented:
        reasons.append(
            "undocumented inventory keys present: "
            + ", ".join(undocumented))
    if len(failures) > 0:
        reasons.append("boundary-order failures present")
    if legacy > 0:
        reasons.append(
            "known legacy bypass routes remain pinned, not closed")
    reasons.append("no live delivery or output propagation proof")
    enforcement = ENFORCEMENT_OK
    if unclassified > 0 or non_bypass_unclassified > 0 \
            or undocumented or len(failures) > 0:
        enforcement = ENFORCEMENT_FAIL
    return G7LocalResult(
        status=LOCAL_ONLY,
        enforcement=enforcement,
        evidence_kind=EVIDENCE_KIND,
        summaries=tuple(summaries),
        boundary_failures=len(failures),
        total_sites=total,
        unclassified_sites=unclassified,
        known_legacy_bypasses=legacy,
        steps_closed=0,
        gates_closed=0,
        q6="GATE FAIL / DO NOT QUALIFY",
        reasons=tuple(reasons),
        documented_inventory_keys=tuple(sorted(
            key for key in inventory
            if key in INVENTORY_KEY_COVERAGE)),
        undocumented_inventory_keys=undocumented,
        checked_site_keys=checked_site_keys,
        non_bypass_unclassified_sites=non_bypass_unclassified,
    )


def run_local_exercise():
    """Run the real inventory locally (expensive; integration)."""
    from .g7_route_inventory import build_inventory
    return evaluate_inventory(build_inventory())

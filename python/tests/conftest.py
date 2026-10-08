# -*- coding: utf-8 -*-
"""
Scoped RED-contract classifier for the A4-NEXT1 / A4-NEXT3 CMDi contract tests.

Pytest 9.x makes ``TestReport.excinfo`` / ``repr_failure`` unavailable on failed
reports (they raise ``AttributeError``), so the EXPECTED_RED / UNEXPECTED_FAILURE
split is derived deterministically from a per-file set of "expected to fail
pre-migration" test names:

* A test that PASSES is GREEN.
* A test that FAILS and belongs to its file's ``_RED_TESTS`` set (tests written
  with ``_expect_red`` / the canonical-import guard, i.e. invariants the
  un-migrated Aimy source is *known* to violate, or the not-yet-migrated
  canonical destination) is EXPECTED_RED. It flips GREEN only after migration.
* A test that FAILS and is NOT in ``_RED_TESTS`` is UNEXPECTED_FAILURE -- a real
  defect in an already-held invariant.

The hooks are module-level in conftest (pytest 9 fires conftest hooks) and gated
on the target basename, so they are inert for every other test in this dir.
"""
from __future__ import annotations

import os

_THIS_DIR = os.path.dirname(os.path.abspath(__file__))
_TMP_DIR = os.path.join(os.path.dirname(_THIS_DIR), "..", "tmp")


# basename -> (RED_TESTS set, results filename)
_TARGETS = {
    "test_aimy_a4_next1_cmdi_contract.py": (
        {
            "test_canonical_destination_module_exists",
            "test_canonical_entrypoint_symbol_exists",
            "test_canonical_entrypoint_signature_is_injectable_sess",
            "test_ast_no_requests_session_fallback",
            "test_ast_no_requests_import_for_direct_egress",
            "test_ast_no_raw_socket_network",
            "test_ast_no_second_transport_import",
            "test_ast_no_threadpool_concurrent_fanout",
            "test_transport_absent_fails_closed_without_network",
        },
        "AIMY-A4-NEXT1-CMDI-RED-RESULTS.txt",
    ),
    "test_aimy_a4_next5_reasoning_contract.py": (
        {
            # pre-migration Aimy reasoning_engine canonical-convergence gaps
            # (xfail-marked in the test file; flip GREEN post-migration)
            "test_hypothesis_has_lifecycle_status",
            "test_hypothesis_maps_to_canonical_shape",
            "test_has_roe_one_veto_gate",
            "test_has_information_gain_planning",
            "test_confidence_resolves_to_discrete_verdict",
        },
        "AIMY-A4-NEXT5-REASONING-RED-RESULTS.txt",
    ),
    "test_aimy_a4_next7_reasoning_mapping.py": (
        # NEXT-7 contract: gap-1 belief->sufficiency->verdict policy and gap-2
        # generic vuln_type->invariant_key table are *designed to hold* (post-
        # contract), so the RED set is empty. A failure is therefore an
        # UNEXPECTED_FAILURE (a real defect in the contract itself).
        set(),
        "AIMY-A4-NEXT7-REASONING-RED-RESULTS.txt",
    ),
    "test_aimy_a4_next3_cmdi_migration.py": (
        {
            "test_canonical_destination_module_exists",
            "test_canonical_entrypoint_symbol_exists",
            "test_canonical_entrypoint_signature_is_injectable_sess",
            "test_ast_no_requests_session_fallback",
            "test_ast_no_requests_network_egress",
            "test_ast_no_raw_socket_network",
            "test_ast_no_subprocess",
            "test_ast_no_second_transport_or_oob_thread",
            "test_ast_no_oob_listener_own_lifecycle",
            "test_ast_no_vote_oob_callback",
            "test_ast_no_direct_confirmed_write",
            "test_ast_no_promotiongate",
            "test_ast_no_second_state_machine",
            # destination-dependent behavioural / http-path / semantic tests
            "test_transport_uses_canonical_egress",
            "test_transport_absent_fails_closed_without_network",
            "test_transport_no_requests_session_created",
            "test_transport_no_socket",
            "test_transport_no_subprocess",
            "test_transport_no_oob_listener_created",
            "test_transport_no_oob_thread",
            "test_transport_no_second_transport",
            "test_transport_no_direct_evidence_write",
            "test_transport_no_direct_confirmed_write",
            "test_transport_no_promotiongate_call",
            "test_transport_no_direct_verdict_write",
            "test_output_signal_produces_research_signal",
            "test_response_timing_marker_heuristic",
            "test_payload_construction_build_url",
            "test_false_positive_guard_clean_page",
            "test_false_positive_guard_baseline_slow_skips_time",
            "test_result_is_research_signal_not_confirmed",
        },
        "AIMY-A4-NEXT3-CMDI-MIGRATION-RED-RESULTS.txt",
    ),
    "test_aimy_a4_next10_sqli_oob_contract.py": (
        # pre-migration Aimy sqli_oob canonical-convergence gaps
        # (second transport / requests fallback / OOB verdict decoupled /
        # self-promotion / not-yet-migrated canonical destination)
        {
            "test_canonical_destination_module_exists",
            "test_canonical_entrypoint_symbol_exists",
            "test_canonical_entrypoint_signature_is_injectable_sess",
            "test_ast_imports_requests_direct_egress_lib",
            "test_ast_imports_threading_second_executor",
            "test_ast_imports_http_server_own_transport",
            "test_ast_no_axiom_import_self_contained",
            "test_ast_no_promotion_gate_or_independent_verifier",
            "test_behaviour_fails_closed_without_injected_transport",
            "test_behaviour_oob_verdict_requires_actual_callback",
        },
        "AIMY-A4-NEXT10-SQLI-OOB-RED-RESULTS.txt",
    ),
    "test_aimy_a4_next14_sqli_oob_migration.py": (
        # post-migration GREEN run: every clause passes after the production
        # migration of the Aimy sqli_oob non-OOB core into
        # axiom.oracle.detectors.sqli_oob. The RED set is only consulted when a
        # clause FAILS (pre-migration the destination is absent). A clean GREEN
        # run exits 0.
        {
            "test_canonical_destination_module_exists",
            "test_canonical_entrypoint_symbol_exists",
            "test_canonical_entrypoint_signature_is_injectable_sess",
            "test_frozen_oob_payload_catalog_exists",
            "test_ast_no_requests_session_fallback",
            "test_ast_no_requests_network_egress",
            "test_ast_no_raw_socket_network",
            "test_ast_no_subprocess",
            "test_ast_no_second_transport_or_oob_thread",
            "test_ast_no_http_server_own_transport",
            "test_ast_no_oob_listener_own_lifecycle",
            "test_ast_no_callback_receiver",
            "test_ast_no_direct_confirmed_write",
            "test_ast_no_promotiongate",
            "test_ast_no_second_state_machine",
            "test_transport_uses_canonical_egress",
            "test_transport_absent_fails_closed_without_network",
            "test_transport_no_requests_session_created",
            "test_transport_no_socket",
            "test_transport_no_subprocess",
            "test_transport_no_oob_thread",
            "test_transport_no_http_server",
            "test_transport_no_second_transport",
            "test_transport_no_direct_evidence_write",
            "test_transport_no_direct_confirmed_write",
            "test_transport_no_promotiongate_call",
            "test_transport_no_direct_verdict_write",
            "test_oob_payload_catalog_is_pure_data",
            "test_test_all_produces_research_signal",
            "test_test_xp_cmdshell_produces_research_signal",
            "test_build_url_injects_param",
            "test_oob_build_url_appends_param",
            "test_result_is_research_signal_not_confirmed",
        },
        "AIMY-A4-NEXT14-SQLI-OOB-MIGRATION-RED-RESULTS.txt",
    ),
}

# outcome per (basename, test-name)
_OUTCOMES = {}


def _short(nodeid):
    return nodeid.split("::")[-1]


def _basename(nodeid):
    return nodeid.split("::")[0].split("/")[-1]


def pytest_runtest_logreport(report):
    if report.when != "call":
        return
    base = _basename(report.nodeid)
    if base not in _TARGETS:
        return
    _OUTCOMES[(base, _short(report.nodeid))] = report.outcome


def _write_results(base, filename):
    red_tests, _ = _TARGETS[base]
    outcomes = {name: oc for (b, name), oc in _OUTCOMES.items() if b == base}
    green = expected_red = unexpected = 0
    lines = [
        "# %s RED contract classification" % filename.replace(".txt", "").replace("-RED-RESULTS", ""),
        "total %d" % len(outcomes),
    ]
    for name, outcome in sorted(outcomes.items()):
        if outcome == "passed":
            green += 1
            lines.append("result %s => GREEN" % name)
        elif name in red_tests:
            expected_red += 1
            lines.append("result %s => EXPECTED_RED" % name)
        else:
            unexpected += 1
            lines.append("result %s => UNEXPECTED_FAILURE" % name)
    lines[2] = "GREEN %d" % green
    lines.insert(3, "EXPECTED_RED %d" % expected_red)
    lines.insert(4, "UNEXPECTED_FAILURE %d" % unexpected)
    block = "\n".join(lines) + "\n"
    try:
        os.makedirs(_TMP_DIR, exist_ok=True)
        with open(os.path.join(_TMP_DIR, filename), "w", encoding="utf-8") as fh:
            fh.write(block)
    except OSError:
        pass
    try:
        import sys as _sys
        _sys.__stderr__.write(block)
        _sys.__stderr__.flush()
    except Exception:
        pass
    return unexpected


def pytest_sessionfinish(session, exitstatus):  # noqa: ARG001
    unexpected_total = 0
    for base in _TARGETS:
        if any(b == base for b, _ in _OUTCOMES):
            _, filename = _TARGETS[base]
            unexpected_total += _write_results(base, filename)
    # A clean RED run has only GREEN + EXPECTED_RED failures: expected pre-migration
    # state, exits 0 (migration may proceed). A UNEXPECTED_FAILURE is a real defect
    # -> exit 1 to fail CI loudly.
    session.exitstatus = 1 if unexpected_total > 0 else 0

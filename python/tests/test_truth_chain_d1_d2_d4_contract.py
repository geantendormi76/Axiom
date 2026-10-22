# -*- coding: utf-8 -*-
"""Phase 0 D1/D2/D4 truth-chain contract tests."""

import json

from axiom.ast.models import EndpointIR
from axiom.audit.trace import ExecutionTraceRecorder
from axiom.brain.hypothesis import (
    EvidenceSufficiency,
    ResearchCase,
    ResearchDecision,
    ResearchExecutionResult,
)
from axiom.brain.research_loop import (
    ResearchLoopConfig,
    ResearchLoopContext,
    run_research_loop,
)
from axiom.oracle.denial import (
    DenialCategory,
    DenialClassificationResult,
    DenialHypothesis,
    DenialLayer,
    DenialObservation,
    EvidenceGrade,
)
from axiom.reporting.models import CoverageStatus, CoverageUnit
from axiom.tools.transport import HttpTransport


class _FailIfCalledTransport(HttpTransport):
    def request(self, *args, **kwargs):
        raise AssertionError("zero-probe loop must not send requests")


def _context() -> ResearchLoopContext:
    return ResearchLoopContext(
        endpoint=EndpointIR(method="GET", path="/api/test", endpoint_id="GET:/api/test"),
        target_url="https://target.local/api/test",
        baseline_observation=DenialObservation(status_code=200, body_preview="ok"),
        denial_classification=DenialClassificationResult(
            primary_hypothesis=DenialHypothesis(
                hypothesis_id="H1",
                layer=DenialLayer.AUTHORIZATION,
                category=DenialCategory.ACCESS_POLICY_DENIAL,
                confidence=1.0,
                evidence_grade=EvidenceGrade.GRADE_A,
            )
        ),
    )


def test_zero_probe_loop_is_inconclusive_not_rejected() -> None:
    """D1: no request executed -> INCONCLUSIVE/ZERO_PROBES, never REJECTED."""
    result = run_research_loop(
        context=_context(),
        config=ResearchLoopConfig(max_turns=0, max_budget=0),
        transport=_FailIfCalledTransport(),
    )

    assert result.turns_executed == 0
    assert result.probes_dispatched == 0
    assert result.final_verdict.value.upper() == "INCONCLUSIVE"
    assert result.reason_code == "ZERO_PROBES"


def test_decision_separates_boundary_and_finding() -> None:
    decision = ResearchDecision(
        status="no_signal",
        rationale="No signal observed; target boundary not assessed",
        sufficiency=EvidenceSufficiency.INSUFFICIENT,
        boundary_verdict="not_assessed",
        finding_verdict=None,
        reason_code="NO_SIGNAL",
    )

    payload = decision.to_dict()
    assert payload["status"] == "no_signal"
    assert payload["boundary_verdict"] == "not_assessed"
    assert payload["finding_verdict"] is None
    assert payload["reason_code"] == "NO_SIGNAL"


def test_trace_writes_boundary_and_finding_fields(tmp_path) -> None:
    endpoint = EndpointIR(method="GET", path="/api/test", endpoint_id="GET:/api/test")
    case = ResearchCase(case_id="GET:/api/test", endpoint=endpoint)
    case.set_decision(
        ResearchDecision(
            status="no_signal",
            rationale="No signal observed; target boundary not assessed",
            sufficiency=EvidenceSufficiency.INSUFFICIENT,
            boundary_verdict="not_assessed",
            finding_verdict=None,
            reason_code="NO_SIGNAL",
        )
    )

    recorder = ExecutionTraceRecorder(
        run_id="RUN-D4",
        output_path=tmp_path / "execution.jsonl",
        total_tasks=1,
        llm_enabled=False,
    )
    task = {"task_id": "T-001", "method": "GET", "path": "/api/test"}
    recorder.begin_task(index=1, task=task, endpoint=endpoint)
    recorder.finalize_task(
        task=task,
        endpoint=endpoint,
        execution_result=ResearchExecutionResult(
            evidence=None,
            research_case=case,
            evidence_history=[],
        ),
        coverage_unit=CoverageUnit(
            coverage_id="cov-001",
            starting_paths=["/api/test"],
            status=CoverageStatus.CANDIDATE,
        ),
        elapsed_ms=1.0,
    )
    recorder.close()

    row = json.loads((tmp_path / "execution.jsonl").read_text(encoding="utf-8").splitlines()[0])
    execution = row["execution"]
    assert execution["decision_status"] == "no_signal"
    assert execution["boundary_verdict"] == "not_assessed"
    assert execution["finding_verdict"] is None
    assert execution["reason_code"] == "NO_SIGNAL"

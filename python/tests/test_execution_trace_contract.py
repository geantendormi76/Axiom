# -*- coding: utf-8 -*-
"""
Axiom Stage 10: 逐任务执行事实记录器与审计脱敏防线契约测试
100% Invar 原装测试转译：验证 JSONL 实时落盘、append 断点保持、枚举解包、敏感凭据脱敏等核心行为
"""
from typing import Any
import json
import unittest

from axiom.ast.models import EndpointIR
from axiom.audit.trace import ExecutionTraceRecorder, sanitize
from axiom.brain.hypothesis import EvidenceSufficiency, ResearchCase, ResearchExecutionResult
from axiom.brain.loop_types import ResearchEvent, ResearchEventType
from axiom.findings.models import FindingRecord, Verdict
from axiom.reporting.models import CoverageStatus, CoverageUnit


def make_coverage() -> CoverageUnit:
    return CoverageUnit(
        coverage_id="COV-001",
        surface="api",
        boundary="user-to-admin",
        subsystem="router",
        attack_class="authorization",
        status=CoverageStatus.COVERED,
        reviewed_paths=["/api/test"],
        check_refs=["CHK-AUTH-POST"],
    )


def make_execution_result(
    status: str = "confirmed",
    sufficiency: Any = EvidenceSufficiency.SUFFICIENT,
) -> ResearchExecutionResult:
    endpoint = EndpointIR(
        method="POST",
        path="/api/test",
    )

    case = ResearchCase(
        case_id="POST:/api/test",
        endpoint=endpoint,
    )

    case.record_attempt(
        payload={"id": 1},
        status_code=200,
        response_preview='{"code":4003,"message":"forbidden"}',
        interpretation="业务软拒绝",
        mutation_reason="",
    )

    class Decision:
        def __init__(self, s: str, r: str, suff: Any):
            self.status = s
            self.rationale = r
            self.sufficiency = suff

    case.set_decision(Decision(status, "服务端拒绝请求", sufficiency))

    return ResearchExecutionResult(
        evidence=None,
        research_case=case,
        evidence_history=[],
    )


def test_execution_trace_writes_one_jsonl_record(tmp_path):
    output = tmp_path / "execution.jsonl"
    endpoint = EndpointIR(method="POST", path="/api/test")

    recorder = ExecutionTraceRecorder(
        run_id="RUN-001",
        output_path=output,
        total_tasks=1,
        llm_enabled=False,
    )

    recorder.begin_task(
        index=1,
        task={
            "task_id": "POST:/api/test",
            "coverage_id": "COV-001",
            "priority": "P1",
            "method": "POST",
            "path": "/api/test",
        },
        endpoint=endpoint,
    )

    recorder.finalize_task(
        task={
            "task_id": "POST:/api/test",
            "coverage_id": "COV-001",
            "priority": "P1",
            "method": "POST",
            "path": "/api/test",
        },
        endpoint=endpoint,
        execution_result=make_execution_result(),
        coverage_unit=make_coverage(),
        elapsed_ms=12.34,
    )

    recorder.close()

    rows = [
        json.loads(line)
        for line in output.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]

    assert len(rows) == 1
    assert rows[0]["run_id"] == "RUN-001"
    assert rows[0]["task"]["task_id"] == "POST:/api/test"
    assert rows[0]["execution"]["decision_status"] == "confirmed"
    assert rows[0]["execution"]["decision_sufficiency"] == "SUFFICIENT"
    assert len(rows[0]["execution"]["attempts"]) == 1
    assert rows[0]["execution"]["attempts_count"] == 1
    assert rows[0]["responses"]["final_response_category"] == "soft_access_policy_denial"


def test_execution_trace_append_preserves_completed_records(tmp_path):
    output = tmp_path / "execution.jsonl"
    endpoint = EndpointIR(method="POST", path="/api/test")

    first = ExecutionTraceRecorder(
        run_id="RUN-APPEND",
        output_path=output,
        total_tasks=2,
        llm_enabled=False,
    )
    first.begin_task(
        index=1,
        task={"task_id": "TASK-1", "method": "POST", "path": "/api/test"},
        endpoint=endpoint,
    )
    first.finalize_task(
        task={"task_id": "TASK-1", "method": "POST", "path": "/api/test"},
        endpoint=endpoint,
        execution_result=make_execution_result(),
        coverage_unit=make_coverage(),
        elapsed_ms=1.0,
    )
    first.close()

    resumed = ExecutionTraceRecorder(
        run_id="RUN-APPEND",
        output_path=output,
        total_tasks=2,
        llm_enabled=False,
        append=True,
    )
    resumed.begin_task(
        index=2,
        task={"task_id": "TASK-2", "method": "POST", "path": "/api/test"},
        endpoint=endpoint,
    )
    resumed.finalize_task(
        task={"task_id": "TASK-2", "method": "POST", "path": "/api/test"},
        endpoint=endpoint,
        execution_result=make_execution_result(),
        coverage_unit=make_coverage(),
        elapsed_ms=1.0,
    )
    resumed.close()

    rows = [json.loads(line) for line in output.read_text(encoding="utf-8").splitlines()]
    assert [row["task"]["task_id"] for row in rows] == ["TASK-1", "TASK-2"]


def test_execution_trace_serializes_finding_for_crash_recovery(tmp_path):
    output = tmp_path / "execution.jsonl"
    endpoint = EndpointIR(method="POST", path="/api/test")
    finding = FindingRecord(
        finding_id="FINDING-1",
        verdict=Verdict.CONFIRMED,
        fingerprint="fp-1",
        title="Confirmed test finding",
        description="Physical evidence was recorded",
    )
    recorder = ExecutionTraceRecorder(
        run_id="RUN-FINDING",
        output_path=output,
        total_tasks=1,
        llm_enabled=False,
    )
    recorder.begin_task(
        index=1,
        task={"task_id": "TASK-1", "method": "POST", "path": "/api/test"},
        endpoint=endpoint,
    )
    recorder.finalize_task(
        task={"task_id": "TASK-1", "method": "POST", "path": "/api/test"},
        endpoint=endpoint,
        execution_result=make_execution_result(),
        coverage_unit=make_coverage(),
        elapsed_ms=1.0,
        finding=finding,
    )
    recorder.close()

    row = json.loads(output.read_text(encoding="utf-8"))
    assert row["finding"]["finding_id"] == "FINDING-1"


def test_llm_event_marks_actual_invocation(tmp_path):
    output = tmp_path / "execution.jsonl"
    endpoint = EndpointIR(method="GET", path="/api/admin/test")

    recorder = ExecutionTraceRecorder(
        run_id="RUN-002",
        output_path=output,
        total_tasks=1,
        llm_enabled=True,
        llm_model="Ornith-1.5-9B-Abliterated-IQ3_M",
    )

    recorder.begin_task(
        index=1,
        task={
            "task_id": "GET:/api/admin/test",
            "priority": "P1",
            "method": "GET",
            "path": "/api/admin/test",
        },
        endpoint=endpoint,
    )

    recorder.on_event(
        ResearchEvent(
            event_type=ResearchEventType.LLM_REASONING_STARTED,
            payload={
                "endpoint": endpoint.endpoint_id,
                "turns_prior": 12,
            },
        )
    )

    recorder.on_event(
        ResearchEvent(
            event_type=ResearchEventType.LLM_REASONING_COMPLETED,
            payload={
                "rationale": "Authorization context requires further validation",
                "inferred_headers": ["Authorization"],
            },
        )
    )

    recorder.finalize_task(
        task={
            "task_id": "GET:/api/admin/test",
            "priority": "P1",
            "method": "GET",
            "path": "/api/admin/test",
        },
        endpoint=endpoint,
        execution_result=make_execution_result(),
        coverage_unit=None,
        elapsed_ms=1.0,
    )

    recorder.close()

    row = json.loads(output.read_text(encoding="utf-8").splitlines()[0])

    assert row["llm"]["enabled"] is True
    assert row["llm"]["invoked"] is True
    assert row["llm"]["started_count"] == 1
    assert row["llm"]["completed_count"] == 1
    assert row["llm"]["failed_count"] == 0
    assert row["llm"]["terminal_status"] == "completed"
    assert row["llm"]["model"] == "Ornith-1.5-9B-Abliterated-IQ3_M"


def test_sensitive_values_are_redacted(tmp_path):
    output = tmp_path / "execution.jsonl"
    endpoint = EndpointIR(method="GET", path="/api/test")

    recorder = ExecutionTraceRecorder(
        run_id="RUN-003",
        output_path=output,
        total_tasks=1,
        llm_enabled=True,
    )

    recorder.begin_task(
        index=1,
        task={
            "task_id": "GET:/api/test",
            "method": "GET",
            "path": "/api/test",
        },
        endpoint=endpoint,
    )

    recorder.on_event(
        ResearchEvent(
            event_type=ResearchEventType.PROBE_DISPATCHED,
            payload={
                "headers": {
                    "Authorization": "Bearer SECRET-TOKEN",
                    "Accept": "application/json",
                }
            },
        )
    )

    recorder.finalize_exception(
        task={
            "task_id": "GET:/api/test",
            "method": "GET",
            "path": "/api/test",
        },
        endpoint=endpoint,
        error=RuntimeError("authorization failed"),
        elapsed_ms=2.0,
    )

    recorder.close()

    content = output.read_text(encoding="utf-8")

    assert "SECRET-TOKEN" not in content
    assert "<REDACTED>" in content


def test_coverage_status_is_separate_from_execution_decision(tmp_path):
    output = tmp_path / "execution.jsonl"
    endpoint = EndpointIR(method="GET", path="/api/test")

    recorder = ExecutionTraceRecorder(
        run_id="RUN-004",
        output_path=output,
        total_tasks=1,
        llm_enabled=False,
    )

    recorder.begin_task(
        index=1,
        task={
            "task_id": "GET:/api/test",
            "coverage_id": "COV-004",
            "method": "GET",
            "path": "/api/test",
        },
        endpoint=endpoint,
    )

    recorder.finalize_task(
        task={
            "task_id": "GET:/api/test",
            "coverage_id": "COV-004",
            "method": "GET",
            "path": "/api/test",
        },
        endpoint=endpoint,
        execution_result=make_execution_result(),
        coverage_unit=make_coverage(),
        elapsed_ms=5.0,
    )

    recorder.close()

    row = json.loads(output.read_text(encoding="utf-8").splitlines()[0])

    assert row["coverage"]["status"] == "covered"
    assert row["execution"]["decision_status"] == "confirmed"
    assert row["execution"]["decision_sufficiency"] == "SUFFICIENT"
    assert len(row["execution"]["attempts"]) == 1


def test_sanitize_unpacks_all_enum_types_without_class_prefix():
    """【回归防线】断言 sanitize 能够无损解包所有 Enum 与 (str, Enum)，绝不泄漏类名前缀"""
    from enum import Enum, IntEnum
    from axiom.audit.trace import sanitize

    class PlainEnum(Enum):
        ALPHA = "alpha_val"

    class StrEnum(str, Enum):
        BETA = "beta_val"

    class IntTestEnum(IntEnum):
        GAMMA = 42

    nested = {
        "plain": PlainEnum.ALPHA,
        "str_enum": StrEnum.BETA,
        "int_enum": IntTestEnum.GAMMA,
        "list": [StrEnum.BETA, PlainEnum.ALPHA],
    }

    sanitized = sanitize(nested)

    assert sanitized["plain"] == "alpha_val"
    assert sanitized["str_enum"] == "beta_val"
    assert sanitized["int_enum"] == 42
    assert sanitized["list"] == ["beta_val", "alpha_val"]
    assert "PlainEnum" not in json.dumps(sanitized)
    assert "StrEnum" not in json.dumps(sanitized)

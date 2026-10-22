# -*- coding: utf-8 -*-
"""Phase 0 D3/D6: detector-aware trace + per-task physical request reconciliation."""

import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "python" / "scripts"))
sys.path.insert(0, str(REPO_ROOT / "python" / "tests"))

from fixtures.local_server_fixture import LocalFixtureServer  # noqa: E402
import run_targeted_audit  # noqa: E402
from axiom.ast.models import EndpointIR  # noqa: E402
from axiom.audit.trace import ExecutionTraceRecorder  # noqa: E402
from axiom.brain.hypothesis import (  # noqa: E402
    EvidenceSufficiency,
    ResearchCase,
    ResearchDecision,
    ResearchExecutionResult,
)
from axiom.reporting.models import CoverageStatus, CoverageUnit  # noqa: E402


def _run_fixture(tmp_path: Path, *, detectors: bool, max_probes: int = 3):
    with LocalFixtureServer() as fixture:
        tasks = tmp_path / "tasks.json"
        out = tmp_path / "out"
        tasks.write_text(
            json.dumps(
                [
                    {
                        "task_id": "T-001",
                        "coverage_id": "cov-001",
                        "method": "GET",
                        "path": "/ok",
                        "endpoint_id": "GET:/ok",
                        "source_file": "fixture.py",
                        "line": 1,
                    }
                ]
            ),
            encoding="utf-8",
        )
        argv = [
            "--tasks", str(tasks),
            "--base-url", fixture.base_url,
            "--output-dir", str(out),
            "--max-tasks", "1",
            "--timeout", "2",
            "--max-probes", str(max_probes),
            "--skip-mutation",
        ]
        if detectors:
            argv.append("--detectors")
        assert run_targeted_audit.run_pipeline(run_targeted_audit.parse_args(argv)) == 0
        row = json.loads((out / "execution.jsonl").read_text(encoding="utf-8").splitlines()[0])
        metrics = json.loads((out / "detection-metrics.json").read_text(encoding="utf-8"))
        return row["execution"], metrics


def test_no_detector_is_zero_probes_with_verified_baseline(tmp_path: Path) -> None:
    execution, _ = _run_fixture(tmp_path, detectors=False)

    assert execution["decision_status"] == "inconclusive"
    assert execution["reason_code"] == "ZERO_PROBES"
    assert execution["boundary_verdict"] == "not_assessed"
    assert execution["detector"]["status"] == "not_run"
    assert execution["request_metrics"]["baseline"] == 1
    assert execution["request_metrics"]["requests"] == 1
    assert execution["request_metrics"]["verified"] is True


def test_detector_no_signal_is_not_zero_probes_and_reconciles(tmp_path: Path) -> None:
    execution, metrics = _run_fixture(tmp_path, detectors=True, max_probes=3)

    assert execution["detector"]["ran"] is True
    assert execution["detector"]["status"] == "no_signal"
    assert execution["detector"]["probes"] == 3
    assert execution["decision_status"] == "no_signal"
    assert execution["reason_code"] == "DETECTOR_NO_SIGNAL"
    assert execution["boundary_verdict"] == "not_assessed"

    rm = execution["request_metrics"]
    assert rm["requests"] == rm["baseline"] + rm["loop_physical"] + rm["detector_physical"]
    assert rm["requests"] == rm["completed"] + rm["failed"]
    assert rm["unattributed"] == 0
    assert rm["verified"] is True
    assert metrics["probes"] == rm["detector_declared"]


def test_detector_zero_budget_is_zero_probes(tmp_path: Path) -> None:
    execution, _ = _run_fixture(tmp_path, detectors=True, max_probes=0)

    assert execution["detector"]["status"] == "not_executed"
    assert execution["reason_code"] == "ZERO_PROBES"
    assert execution["request_metrics"]["requests"] == 1
    assert execution["request_metrics"]["verified"] is True


def test_trace_reflects_detector_candidate_and_error(tmp_path: Path) -> None:
    endpoint = EndpointIR(method="GET", path="/api/test", endpoint_id="GET:/api/test")
    recorder = ExecutionTraceRecorder(
        run_id="RUN-D3",
        output_path=tmp_path / "execution.jsonl",
        total_tasks=1,
        llm_enabled=False,
    )
    task = {"task_id": "T-001", "method": "GET", "path": "/api/test"}
    recorder.begin_task(index=1, task=task, endpoint=endpoint)

    case = ResearchCase(case_id="T-001", endpoint=endpoint)
    case.metadata["detector"] = {
        "ran": True,
        "status": "candidate",
        "error": "",
        "probes": 2,
        "hits": 1,
        "findings": 1,
        "has_confirmed": False,
    }
    case.metadata["request_metrics"] = {
        "baseline": 1,
        "loop_declared": 0,
        "loop_physical": 0,
        "detector_declared": 2,
        "detector_physical": 2,
        "requests": 3,
        "completed": 3,
        "failed": 0,
        "unattributed": 0,
        "verified": True,
    }
    case.set_decision(
        ResearchDecision(
            status="candidate",
            rationale="Detector produced a candidate; not confirmed",
            sufficiency=EvidenceSufficiency.PARTIAL,
            boundary_verdict="unknown",
            finding_verdict="candidate",
            reason_code="DETECTOR_CANDIDATE",
        )
    )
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
    assert execution["detector"]["status"] == "candidate"
    assert execution["finding_verdict"] == "candidate"
    assert execution["boundary_verdict"] == "unknown"
    assert execution["request_metrics"]["verified"] is True

    # A detector error must stay inconclusive and never become a finding.
    case.metadata["detector"] = {"ran": True, "status": "error", "error": "boom"}
    case.set_decision(
        ResearchDecision(
            status="inconclusive",
            rationale="DETECTOR_ERROR: boom",
            sufficiency=EvidenceSufficiency.INSUFFICIENT,
            boundary_verdict="not_assessed",
            reason_code="DETECTOR_ERROR",
        )
    )
    recorder = ExecutionTraceRecorder(
        run_id="RUN-D3-ERR",
        output_path=tmp_path / "execution-err.jsonl",
        total_tasks=1,
        llm_enabled=False,
    )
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
            status=CoverageStatus.PLANNED,
        ),
        elapsed_ms=1.0,
    )
    recorder.close()
    err_row = json.loads((tmp_path / "execution-err.jsonl").read_text(encoding="utf-8").splitlines()[0])
    assert err_row["execution"]["detector"]["status"] == "error"
    assert err_row["execution"]["reason_code"] == "DETECTOR_ERROR"
    assert err_row["execution"]["finding_verdict"] is None

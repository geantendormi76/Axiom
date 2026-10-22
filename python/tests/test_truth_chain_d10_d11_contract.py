# -*- coding: utf-8 -*-
"""Phase 0 D10/D11: evidence-bearing coverage + computed run completion."""

import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "python" / "scripts"))
sys.path.insert(0, str(REPO_ROOT / "python" / "tests"))

from fixtures.local_server_fixture import LocalFixtureServer  # noqa: E402
import run_targeted_audit  # noqa: E402
from axiom.reporting.models import (  # noqa: E402
    CoverageCheck,
    CoverageLedger,
    CoverageStatus,
    CoverageUnit,
)


def test_covered_requires_real_checks() -> None:
    ledger = CoverageLedger(run_id="RUN-D10")
    ledger.add_unit(
        CoverageUnit(
            coverage_id="cov-no-check",
            status=CoverageStatus.COVERED,
            starting_paths=["/api/test"],
        )
    )
    metrics = ledger.compute_metrics()
    assert metrics["covered_units"] == 0
    assert metrics["checks_missing_units"] == 1
    assert metrics["coverage_claim"] == "partial"

    ledger.add_unit(
        CoverageUnit(
            coverage_id="cov-with-check",
            status=CoverageStatus.COVERED,
            starting_paths=["/api/test"],
            checks=[
                CoverageCheck(
                    check_id="CHK-1",
                    method="http",
                    result="no_signal",
                    evidence_ref="execution:RUN-D10:T-001",
                )
            ],
        )
    )
    metrics = ledger.compute_metrics()
    assert metrics["covered_units"] == 1
    assert metrics["checks_missing_units"] == 1
    assert metrics["coverage_claim"] == "partial"


def test_candidate_or_blocked_is_not_complete_coverage() -> None:
    ledger = CoverageLedger(run_id="RUN-D10")
    ledger.add_unit(
        CoverageUnit(
            coverage_id="cov-candidate",
            status=CoverageStatus.CANDIDATE,
            checks=[CoverageCheck("CHK-C", "http", "signal_candidate", "execution:R:T")],
        )
    )
    ledger.add_unit(
        CoverageUnit(
            coverage_id="cov-blocked",
            status=CoverageStatus.BLOCKED,
        )
    )
    metrics = ledger.compute_metrics()
    assert metrics["candidate_units"] == 1
    assert metrics["blocked_units"] == 1
    assert metrics["covered_units"] == 0
    assert metrics["coverage_claim"] == "partial"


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
            "--skip-mutation",
            "--max-probes", str(max_probes),
        ]
        if detectors:
            argv.append("--detectors")
        assert run_targeted_audit.run_pipeline(run_targeted_audit.parse_args(argv)) == 0
        ckpt = json.loads((out / "audit_checkpoint.json").read_text(encoding="utf-8"))
        trace = json.loads((out / "execution.jsonl").read_text(encoding="utf-8").splitlines()[0])
        summary = (out / "coverage-summary.md").read_text(encoding="utf-8")
        return ckpt, trace, summary


def test_pipeline_completed_has_checks_and_no_fake_percentage(tmp_path: Path) -> None:
    ckpt, trace, summary = _run_fixture(tmp_path, detectors=True, max_probes=3)

    assert ckpt["run"]["status"] == "COMPLETED"
    assert ckpt["run"]["coverage_claim"] == "declared_scope_complete"
    coverage = trace["coverage"]
    assert coverage["status"] == "covered"
    assert coverage["checks"]
    assert coverage["checks"][0]["method"] == "http"
    assert coverage["checks"][0]["result"] == "no_signal"
    assert coverage["checks"][0]["evidence_ref"].startswith("execution:")
    assert "客观加权覆盖率" not in summary
    assert "100.0%" not in summary
    assert "覆盖声明" in summary


def test_pipeline_blocked_task_is_incomplete_not_completed(tmp_path: Path) -> None:
    ckpt, trace, _ = _run_fixture(tmp_path, detectors=False)

    assert trace["coverage"]["status"] == "blocked"
    assert trace["coverage"]["checks"][0]["result"] == "not_executed"
    assert ckpt["run"]["status"] == "INCOMPLETE"
    assert "blocked_units=" in (ckpt["run"]["completion_reason"] or "")
    assert ckpt["run"]["coverage_claim"] == "partial"

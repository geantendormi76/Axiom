#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Axiom System-2 靶向任务批量实证审计与金丝雀主控脚本 (Targeted Audit & Canary Orchestrator)
纯函数架构：由 run_research_loop 状态机驱动，连接物理发包、双盲复验、两权分立门禁、断点自愈与 ReportProjector
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
import time
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

# 确保定位到 packages/core/src
REPO_ROOT = Path(__file__).resolve().parents[2]
SRC_DIR = REPO_ROOT / "python" / "packages" / "core" / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from axiom.ast.models import EndpointIR
from axiom.audit.checkpoint import AuditCheckpoint, compute_plan_digest
from axiom.audit.trace import ExecutionTraceRecorder
from axiom.brain.hypothesis import EvidenceSufficiency, ResearchCase, ResearchDecision, ResearchExecutionResult, SecurityInvariant
from axiom.brain.scope import (  # noqa: F401
    AuthorizationPrerequisiteError,
    CanaryAuthorizationRecord,
    ResearchScope,
)
from axiom.brain.research_loop import ResearchLoopConfig, ResearchLoopContext, run_research_loop
from axiom.findings.models import (
    CandidateFingerprint,
    CanonicalFactors,
    ExecutionRecord,
    FindingRecord,
    Remediation,
    Severity,
    TraceStep,
    Verdict,
)
from axiom.gates.bounty_eligibility import BountyEligibilityGate
from axiom.gates.verification import IndependentVerifier, PromotionGate
from axiom.oracle.denial import (
    DenialObservation,
    DeterministicDenialClassifier,
)
from axiom.reporting.models import (
    CoverageLedger,
    CoverageStatus,
    CoverageUnit,
    ResearchRun,
    RunStatus,
)
from axiom.reporting.projector import ReportProjector
from axiom.tools.transport import HttpTransport
from axiom.verifier.fresh_verifier import (
    FreshSandboxVerifier,
    PoCSpecification,
    PoCType,
)


def load_authorization_record(path: Optional[Path]) -> Optional[CanaryAuthorizationRecord]:
    """从 --authorization-record 指向的 JSON 文件读取法定授权凭证。

    - 路径为 None 时返回 None (外部目标由 RoEEnforcementGate 保持 Fail-Closed)。
    - JSON 顶层必须为 object；必填字段缺失或 JSON 非法时立即失败。
    - 不吞异常、不把非法 JSON 转成默认授权、不伪造默认/example 记录继续执行。
    - engagement_type / allow_destructive / notes 缺失时保持 CanaryAuthorizationRecord 默认值。
    """
    if path is None:
        return None
    raw_text = path.read_text(encoding="utf-8")
    data = json.loads(raw_text)
    if not isinstance(data, dict):
        raise ValueError(
            f"Authorization record JSON at '{path}' must be a top-level object, "
            f"got {type(data).__name__}"
        )
    required = [
        "authorization_id",
        "target_domain",
        "authorized_by",
        "authorized_at",
        "valid_until",
    ]
    missing = [key for key in required if key not in data]
    if missing:
        raise ValueError(
            f"Authorization record JSON at '{path}' missing required field(s): "
            f"{', '.join(missing)}"
        )
    return CanaryAuthorizationRecord(
        authorization_id=data["authorization_id"],
        target_domain=data["target_domain"],
        authorized_by=data["authorized_by"],
        authorized_at=data["authorized_at"],
        valid_until=data["valid_until"],
        engagement_type=data.get("engagement_type", "READ_ONLY_CANARY"),
        allow_destructive=data.get("allow_destructive", False),
        notes=data.get("notes", ""),
    )


def parse_args(args: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Axiom 靶向任务实证审计与金丝雀主控管线")
    parser.add_argument("--tasks", type=Path, required=True, help="靶标任务 JSON/JSONL 文件路径")
    parser.add_argument("--base-url", type=str, required=True, help="目标服务基地址 (如 http://127.0.0.1:8080)")
    parser.add_argument("--output-dir", type=Path, default=Path("artifacts/audit_runs/run_latest"), help="交付战报输出目录")
    parser.add_argument("--target-domain", type=str, default="", help="法定授权测试域名 (默认自动从 base-url 解析)")
    parser.add_argument("--max-tasks", type=int, default=1, help="本次审计/金丝雀执行的最大任务上限 (默认 1)")
    parser.add_argument("--timeout", type=int, default=5, help="单次网络请求超时秒数")
    parser.add_argument(
        "--authorization-record",
        type=Path,
        default=None,
        help="法定授权凭证 JSON 文件路径 (缺失时外部目标保持 Fail-Closed)",
    )
    return parser.parse_args(args)


def run_pipeline(args: argparse.Namespace) -> int:
    output_dir = args.output_dir.resolve()
    output_dir.mkdir(parents=True, exist_ok=True)

    # 1. 确定授权测试范围 (RoE Scope)
    parsed_base = urlparse(args.base_url)
    target_domain = args.target_domain or parsed_base.hostname or "127.0.0.1"
    # 处理法定授权凭证输入：未提供时返回 None，由 RoEEnforcementGate 对外部目标保持 Fail-Closed
    auth_record = load_authorization_record(args.authorization_record)
    # 破坏性 Fail-Closed（落实 ADR 0007 准则3）：
    # 当前项目尚未定义可信二级人工批准输入机制，因此标准 --authorization-record
    # 输入的 allow_destructive=True 不能凭自写 JSON 自行获得 destructive 权限。
    # 必须立即拒绝（而非静默降级为 False）：拒绝发生在构造 ResearchScope 与
    # HttpTransport 之前，因此不会构造可用于 DELETE 的 scope，不会创建 transport，
    # 不会进入任何网络执行路径。不发明 approval_id/signature/issuer_role 等新模型。
    if auth_record is not None and auth_record.allow_destructive:
        raise AuthorizationPrerequisiteError(
            "allow_destructive=true requires an independently authorized destructive "
            "approval; the standard authorization record input cannot self-grant "
            "destructive permission"
        )
    # 只读优先策略：auth_record is None 或 allow_destructive=False → 只读集合，不含 DELETE。
    allowed_methods = ["GET", "POST", "PUT"]
    scope = ResearchScope(
        target_domain=target_domain,
        allowed_methods=allowed_methods,
        authorization_record=auth_record,
    )

    # 2. 读取任务清单并计算防漂移哈希
    raw_text = args.tasks.read_text(encoding="utf-8")
    data = json.loads(raw_text)
    tasks: List[Dict[str, Any]] = data.get("tasks", []) if isinstance(data, dict) else data
    tasks = tasks[: args.max_tasks]
    plan_options = {"max_tasks": args.max_tasks, "timeout": args.timeout}
    plan_digest = compute_plan_digest(tasks, plan_options)

    run_id = f"RUN-AXIOM-{time.time_ns()}"
    run = ResearchRun(
        run_id=run_id,
        target_root=target_domain,
        scope=scope,
        status=RunStatus.EXECUTING,
    )
    ledger = CoverageLedger(run_id=run_id)
    findings: List[FindingRecord] = []
    known_bounty_fps = set()
    completed_task_keys: List[str] = []

    # 初始化断点对象与微观执行流记录器
    checkpoint = AuditCheckpoint(
        run=run,
        ledger=ledger,
        findings=findings,
        plan_digest=plan_digest,
        total_tasks=len(tasks),
    )
    checkpoint_file = output_dir / "audit_checkpoint.json"
    execution_trace_file = output_dir / "execution.jsonl"

    transport = HttpTransport(scope=scope, default_timeout=args.timeout)
    fresh_verifier = FreshSandboxVerifier(verifier_id="fresh-verifier-prime", scope=scope)
    # 独立复核法官 (身份与物理复验者 fresh-verifier-prime 严格分立)
    independent_verifier = IndependentVerifier(verifier_id="independent-verifier-audit")

    with ExecutionTraceRecorder(
        run_id=run_id,
        output_path=execution_trace_file,
        total_tasks=len(tasks),
        llm_enabled=False,
    ) as trace_recorder:
        for idx, task in enumerate(tasks, 1):
            t_start = time.perf_counter()
            method = task.get("method", "GET").upper()
            path = task.get("path", "/")
            task_id = task.get("task_id", f"task-{idx}")
            cov_id = task.get("coverage_id", f"cov-{idx}")
            attack_class = task.get("attack_class", "authorization")
            target_url = f"{args.base_url.rstrip('/')}{path}"

            unit = CoverageUnit(
                coverage_id=cov_id,
                surface="api",
                boundary="tenant_isolation",
                subsystem="core",
                attack_class=attack_class,
                starting_paths=[path],
                status=CoverageStatus.IN_PROGRESS,
                reviewed_paths=[path],
                check_refs=[f"CHK-{attack_class.upper()}"],
            )
            ledger.add_unit(unit)

            endpoint = EndpointIR(
                method=method,
                path=path,
                endpoint_id=task.get("endpoint_id", f"{method}:{path}"),
                extracted_params=task.get("extracted_params", []),
                tags=task.get("tags", []),
                source_file=task.get("source_file", "app.js"),
                line=task.get("line", 1),
            )

            # 尽早初始化 case 实体，确保复验分支与证据记录生命周期贯通
            case = ResearchCase(case_id=task_id, endpoint=endpoint)

            # 开启微观任务追踪
            trace_recorder.begin_task(index=idx, task=task, endpoint=endpoint)

            try:
                base_resp = transport.request(method=method, url=target_url)
                baseline_obs = DenialObservation(
                    status_code=base_resp.status_code,
                    response_headers=dict(base_resp.headers),
                    body_preview=base_resp.text,
                )
            except Exception as exc:
                baseline_obs = DenialObservation(status_code=0, transport_error=str(exc))

            classification = DeterministicDenialClassifier.classify(baseline_obs)
            context = ResearchLoopContext(
                endpoint=endpoint,
                target_url=target_url,
                baseline_observation=baseline_obs,
                denial_classification=classification,
            )
            config = ResearchLoopConfig(max_turns=10, max_budget=10)

            # 驱动纯函数循环状态机 (并将事件绑定给 trace_recorder)
            loop_res = run_research_loop(
                context=context,
                config=config,
                transport=transport,
                emit=trace_recorder.on_event,
            )

            task_finding: Optional[FindingRecord] = None
            if loop_res.breakthrough_achieved and loop_res.evidence_chain:
                unit.status = CoverageStatus.CANDIDATE
                applied = loop_res.evidence_chain.applied_variant
                cand_obs = loop_res.evidence_chain.candidate_observation

                fp = CandidateFingerprint.from_factors(CanonicalFactors(
                    attack_class=attack_class,
                    boundary="auth_boundary",
                    sink_component=endpoint.endpoint_id,
                    missing_control="missing_access_control",
                ))

                task_finding = FindingRecord(
                    finding_id=f"FINDING-{task_id}",
                    verdict=Verdict.NEEDS_VALIDATION,
                    fingerprint=fp.value,
                    title=f"Access Control Bypass on {endpoint.endpoint_id}",
                    description=f"Automated probe breached security boundary via {applied.variant_id}",
                    endpoint_refs=[endpoint.endpoint_id],
                    evidence_refs=[loop_res.evidence_chain.chain_id],
                    trace=[TraceStep(
                        step_type="sink",
                        file_path=endpoint.source_file or "app.js",
                        line=endpoint.line or 1,
                        scope=endpoint.call_signature or "handler",
                        description="Physical network bypass verified",
                    )],
                    execution=ExecutionRecord(
                        status_code=cand_obs.status_code,
                        method=applied.method,
                        url=applied.url,
                        response_summary=cand_obs.body_preview[:200],
                    ),
                    remediation=Remediation(
                        summary="Enforce strict authorization validation",
                        guidance="Verify user/tenant context before serving protected resources",
                    ),
                    poc_code=loop_res.evidence_chain.poc_code,
                    unresolved_blocker="Pending independent fresh verification",
                )

                # 双盲纯净隔离复验 (Fresh Verification)
                poc_spec = PoCSpecification(
                    poc_type=PoCType.CURL,
                    method=applied.method,
                    target_url=applied.url,
                    headers=applied.headers,
                    payload_bytes=json.dumps(applied.payload).encode("utf-8") if applied.payload else None,
                    expected_status_code=cand_obs.status_code,
                    reproducible_curl=loop_res.evidence_chain.poc_code or f"curl -s -i -X {applied.method} '{applied.url}'",
                )
                # G4 真理加固: 优先使用 case 绑定的原始命题，杜绝硬编码 dummy_inv
                target_inv = (
                    case.invariants[0]
                    if getattr(case, "invariants", None)
                    else SecurityInvariant(
                        invariant_type="auth_boundary",
                        statement=f"Endpoint {endpoint.endpoint_id} must restrict unauthorized access",
                    )
                )

                v_res = fresh_verifier.verify_poc(poc=poc_spec, invariant=target_inv, endpoint=endpoint)
                if v_res.is_reproduced:
                    # 独立复核法官签署因果事实 (originator 与 verifier 身份严格分立)
                    v_sign = independent_verifier.verify(
                        finding=task_finding,
                        originator_id="hunter-loop-agent",
                    )
                    # 单一晋级边：唯一允许产生 CONFIRMED 的合法跃迁入口
                    task_finding = PromotionGate.promote(
                        finding=task_finding,
                        verification_result=v_sign,
                        severity=Severity.HIGH,
                        root_cause="Authentication boundary defeated by variant transformation",
                    )
                    unit.status = CoverageStatus.COVERED

                    bounty_res = BountyEligibilityGate.evaluate(
                        finding=task_finding,
                        scope=scope,
                        known_fingerprints=known_bounty_fps,
                    )
                    if bounty_res.is_eligible:
                        known_bounty_fps.add(task_finding.fingerprint)

                findings.append(task_finding)
            else:
                unit.status = CoverageStatus.COVERED

            elapsed_ms = (time.perf_counter() - t_start) * 1000.0

            # 构造 ResearchExecutionResult 并触发 trace 实时持久化落盘
            for turn in context.turn_history:
                case.record_attempt(
                    payload={},
                    status_code=turn.get("status_code", 0),
                    response_preview=turn.get("response_preview", ""),
                    interpretation=turn.get("family", ""),
                    mutation_reason=turn.get("rationale", ""),
                )
            if loop_res.breakthrough_achieved:
                decision = ResearchDecision(
                    status="vulnerable",
                    rationale=loop_res.evidence_chain.verdict_rationale if loop_res.evidence_chain else "Vulnerability confirmed",
                    sufficiency=EvidenceSufficiency.SUFFICIENT,
                )
            elif str(loop_res.final_verdict.value).upper() == "REJECTED":
                decision = ResearchDecision(
                    status="confirmed",
                    rationale="Security boundary held, probe rejected",
                    sufficiency=EvidenceSufficiency.SUFFICIENT,
                )
            else:
                decision = ResearchDecision(
                    status="inconclusive",
                    rationale="Probe inconclusive",
                    sufficiency=EvidenceSufficiency.INSUFFICIENT,
                )
            case.set_decision(decision)

            exec_res = ResearchExecutionResult(
                evidence=None,
                research_case=case,
                evidence_history=[],
            )

            # 实时原子落盘到 execution.jsonl
            trace_recorder.finalize_task(
                task=task,
                endpoint=endpoint,
                execution_result=exec_res,
                coverage_unit=unit,
                elapsed_ms=elapsed_ms,
                finding=task_finding,
            )

            # 实时原子保存断点到 audit_checkpoint.json
            completed_task_keys.append(task_id)
            checkpoint.completed_task_keys = completed_task_keys
            checkpoint.last_completed_index = idx
            checkpoint.save_atomic(checkpoint_file)

    # 3. 驱动战报只读投影原子化落盘
    run.status = RunStatus.COMPLETED
    projector = ReportProjector(run=run, ledger=ledger, findings=findings)
    projected = projector.project_all(output_dir)

    print(f"[+] 审计完成！Run ID: {run_id}")
    print(f"  ├─ 执行任务数: {len(tasks)}")
    print(f"  ├─ 产出发现数: {len(findings)}")
    print(f"  ├─ 实锤确权数: {sum(1 for f in findings if f.verdict == Verdict.CONFIRMED)}")
    print(f"  ├─ 断点已固化: {checkpoint_file.name}")
    print(f"  ├─ 追踪已落盘: {execution_trace_file.name}")
    print(f"  └─ 交付物落盘于: {output_dir}")
    for name, p in projected.items():
        print(f"     └─ {name}: {p.name}")

    return 0


def main() -> int:
    args = parse_args()
    return run_pipeline(args)


if __name__ == "__main__":
    sys.exit(main())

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
from axiom.ast.extractor import JSEndpointExtractor
from axiom.recon.risk_engine import RiskEngine
from axiom.ast.task import ResearchTask
from axiom.audit.checkpoint import AuditCheckpoint, compute_plan_digest
from axiom.audit.trace import ExecutionTraceRecorder
from axiom.brain.hypothesis import EvidenceSufficiency, ResearchCase, ResearchDecision, ResearchExecutionResult, SecurityInvariant
from axiom.brain.scope import (  # noqa: F401
    AuthorizationPrerequisiteError,
    CanaryAuthorizationRecord,
    ResearchScope,
    load_authorization_record,
)
from axiom.brain.research_loop import ResearchLoopConfig, ResearchLoopContext, run_research_loop
from axiom.findings.models import (
    Candidate,
    CandidateFingerprint,
    CandidateStatus,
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
    BountySubmissionPackage,
    CoverageLedger,
    CoverageStatus,
    CoverageUnit,
    ResearchRun,
    RunStatus,
)
from axiom.reporting.projector import ReportProjector
from axiom.brain.canary_submission_package_integration import (
    CanarySubmissionPackage,
    CanarySubmissionPackageBoundary,
    CanarySubmissionPackageRequest,
    SUBMISSION_PACKAGE_READY_STATUS,
)
# 注：BountySubmissionPackage 现由 Package Boundary 在 prepare_package 内封装，脚本不再直接引用。
from axiom.brain.canary_submission_preparation_integration import (
    CanarySubmissionPreparationResult,
    SUBMISSION_PREPARATION_READY,
)
from axiom.brain.canary_controller import CanaryController
from axiom.brain.canary_runtime_boundary import CanaryRuntimeBoundary
from axiom.brain.canary_runtime_evidence_integration import (
    CanaryRuntimeEvidence,
    RUNTIME_EVIDENCE_READY,
)
from axiom.brain.canary_evidence_verification_integration import (
    CanaryEvidenceVerificationBoundary,
    CanaryEvidenceVerificationRequest,
)
from axiom.brain.canary_verification_receipt_integration import (
    CanaryVerificationReceiptBoundary,
    CanaryVerificationReceiptRequest,
)
from axiom.brain.canary_submission_preparation_integration import (
    CanarySubmissionPreparationBoundary,
    CanarySubmissionPreparationRequest,
)
from axiom.brain.canary_fresh_confirmation_integration import (
    FreshEvidenceConfirmationAdapter,
    FreshEvidenceConfirmationRequest,
)
from axiom.brain.canary_submission_review_handoff_integration import (
    CanarySubmissionReviewHandoffBoundary,
    CanarySubmissionReviewHandoffRequest,
)
from axiom.tools.transport import HttpTransport
from axiom.verifier.candidate_verification import verify_candidate_poc
from axiom.verifier.fresh_verifier import (
    FreshSandboxVerifier,
    PoCSpecification,
    PoCType,
)


def parse_args(args: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Axiom 靶向任务实证审计与金丝雀主控管线")
    parser.add_argument("--tasks", type=Path, required=False, help="靶标任务 JSON/JSONL 文件路径")
    parser.add_argument("--source-js", type=Path, required=False, help="前端 JS 源码文件路径 (自动提纯端点)")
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


def build_submission_handoff_results(
    findings: List[FindingRecord],
    target_scope: str,
    controller: Optional[CanaryController] = None,
    fresh_results: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """为每个已确证 Finding 经生产接线构造真实 CanarySubmissionPackage 并委托人工审核交接边界。

    Task 28 生产接线（独立双盲复验凭证经 11-K -> 11-L -> 11-M 契约链硬门控）：
      - 每个 CONFIRMED Finding 的真实 Canary 证据来自同一 Finding 的生产上下文
        （evidence_refs[0] / endpoint_refs[0] / target_scope）：非伪造证据引用、
        非从 reproduced_curl 猜测目标身份，target/scope 基于真实生产调用上下文。
      - 11-K：CanaryEvidenceVerificationBoundary 只建验证契约（Fail-Closed）。
      - 11-L：CanaryVerificationReceiptBoundary.create_receipt 合法生成 Receipt，
        经合法输入路径（FreshEvidenceConfirmationRequest -> FreshEvidenceConfirmationAdapter ->
        CanaryVerificationReceiptRequest）透传独立复验确认；禁止在调用方手动重建 Receipt。
      - 11-M：CanarySubmissionPreparationBoundary.prepare_submission 合法生成 Preparation Result，
        含 Task 28 独立复验硬门控：fresh 结果缺失 / 未复现 / 不变量非 vulnerable / 未就绪 → BLOCK。
      - CanarySubmissionPackage：经生产接线委托
        （Controller -> RuntimeBoundary -> Package Integration Adapter -> Package Boundary）
        由 CanarySubmissionPackageBoundary.prepare_package(preparation_result）校验生成；
        preparation_result 未就绪 → 该 Boundary 返回 BLOCK（package=None），不伪造 READY。
      - BountySubmissionPackage：由 Package Boundary 在同一 CanarySubmissionPackage 内封装，
        供后续报告投影复用同一实例，满足审核对象与渲染对象身份一致。

    阻断不变量（Fail-Closed）：
      - fresh 结果缺失 / FreshEvidenceConfirmation BLOCK / 11-M Preparation Result 未就绪 →
        阻断该 Finding 草稿（不生成 READY Package、不进入交接、不回退、不伪造）。
      - 提交包缺失/未就绪 → 阻断该 Finding 草稿。
      - 仅对 Verdict.CONFIRMED 的 Finding 生成草稿；其余 Finding 不进入交接边界。

    唯一 Review Handoff 委托路径（禁止旁路直连 adapter）：
        CanaryController -> CanaryRuntimeBoundary ->
        CanarySubmissionReviewHandoffIntegrationAdapter -> CanarySubmissionReviewHandoffBoundary

    仅当调用方未注入 controller 时，缺省构造一条已接好 11-K / 11-L / 11-M / package / review
    handoff 五条 capability boundary 的生产 Controller（复用既有边界原语，不引入第二交接路径，
    不直接构造/调用任何 Adapter；fresh adapter 为 Task 28 新增依赖，单独实例化）。

    fresh_results：{finding.fingerprint: FreshVerificationResult}，来自实际 verifier 输出。
    未注入或某 Finding 缺失 → 该 Finding fresh 结果缺失 → BLOCK。

    不重构 CanaryController / 不引入第二交接路径 / 不伪造验证收据、证据引用或独立复验凭证。

    返回 {finding.fingerprint: {preparation_result, receipt, confirmation, package, handoff}}。
    """
    if controller is None:
        controller = CanaryController(
            runtime_boundary=CanaryRuntimeBoundary(
                canary_evidence_verification_capability_boundary=CanaryEvidenceVerificationBoundary(),
                canary_verification_receipt_capability_boundary=CanaryVerificationReceiptBoundary(),
                canary_submission_preparation_capability_boundary=CanarySubmissionPreparationBoundary(),
                canary_submission_package_capability_boundary=CanarySubmissionPackageBoundary(),
                canary_submission_review_handoff_capability_boundary=CanarySubmissionReviewHandoffBoundary(),
            )
        )
    # Task 28：独立双盲复验确认 adapter（复用 FreshEvidenceConfirmationBoundary，Fail-Closed）。
    fresh_adapter = FreshEvidenceConfirmationAdapter()
    fresh_results = fresh_results or {}
    results: Dict[str, Any] = {}
    for f in findings:
        if f.verdict != Verdict.CONFIRMED:
            continue
        # 真实 Canary 证据：来自同一 Finding 的生产上下文（evidence_refs / endpoint_refs /
        # target_scope），非伪造证据引用、非从 reproduced_curl 猜测目标身份。
        canary_evidence = CanaryRuntimeEvidence(
            receipt_id=f.evidence_refs[0] if f.evidence_refs else "",
            runtime_reference=f.evidence_refs[0] if f.evidence_refs else "",
            target_identity=f.endpoint_refs[0] if f.endpoint_refs else "",
            scope=target_scope,
            evidence_status=RUNTIME_EVIDENCE_READY,
            reason="canary runtime evidence for confirmed finding",
        )
        # Task 28：真实 FreshVerificationResult（来自实际 verifier 输出，按 finding fingerprint
        # 绑定到同一 Finding 的真实 Canary 证据）。fresh 结果缺失 → FreshEvidenceConfirmation
        # BLOCK → 11-M 硬门控 BLOCK → 该 Finding 草稿被阻断。
        fresh_result = fresh_results.get(f.fingerprint)
        confirmation = fresh_adapter.confirm(
            FreshEvidenceConfirmationRequest(
                evidence=canary_evidence,
                fresh_result=fresh_result,
            )
        )
        # 11-K：只建验证契约（Fail-Closed）。
        evidence_result = controller.prepare_canary_evidence_verification(
            CanaryEvidenceVerificationRequest(runtime_evidence=canary_evidence)
        )
        # 11-L：合法 create_receipt（经合法输入路径透传 fresh_confirmation）。
        receipt = controller.prepare_canary_verification_receipt(
            CanaryVerificationReceiptRequest(
                verification_result=evidence_result,
                fresh_confirmation=confirmation,
            )
        )
        # 11-M：合法 prepare_submission（含 Task 28 独立复验硬门控；Gap 1 透传真实 finding）。
        preparation_result = controller.prepare_canary_submission_preparation(
            CanarySubmissionPreparationRequest(verification_receipt=receipt, finding=f)
        )
        # 不变量（Task 28）：preparation 未就绪（fresh 门控 BLOCK）→ 阻断该 Finding 草稿，
        # 不生成 READY Package、不进入交接、不回退、不伪造。
        if getattr(preparation_result, "preparation_status", "") != SUBMISSION_PREPARATION_READY:
            continue
        # 经生产接线委托（Controller -> RuntimeBoundary -> Package Adapter -> Package Boundary）。
        canary_pkg = controller.prepare_canary_submission_package(
            CanarySubmissionPackageRequest(preparation_result=preparation_result)
        )
        # 不变量 4：提交包缺失/未就绪 → 阻断该 Finding 草稿（不回退、不伪造）。
        if (
            canary_pkg is None
            or getattr(canary_pkg, "package_status", "") != SUBMISSION_PACKAGE_READY_STATUS
            or getattr(canary_pkg, "package", None) is None
        ):
            continue
        req = CanarySubmissionReviewHandoffRequest(submission_package=canary_pkg)
        # 经生产接线委托（Controller -> RuntimeBoundary -> Adapter -> Boundary），禁止旁路直连 adapter。
        handoff = controller.prepare_canary_submission_review_handoff(req)
        results[f.fingerprint] = {
            "preparation_result": preparation_result,
            "receipt": receipt,
            "confirmation": confirmation,
            "package": canary_pkg,
            "handoff": handoff,
        }
    return results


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
    # 运行时范围参数由已校验的授权记录决定，与正式外部目标授权契约对齐：
    # - allowed_methods：READ_ONLY_CANARY 记录已（加载器）保证为 GET/HEAD 子集
    #   (ADR 0009)；无记录（本地回环/未授权）保留原有安全默认。
    # - excluded_paths / included_subdomains：透传至 ResearchScope，供 RoE 门禁精确匹配。
    if auth_record is not None:
        allowed_methods = [
            m.upper().strip() for m in auth_record.allowed_methods
        ] or ["GET", "HEAD"]
        excluded_paths = list(auth_record.excluded_paths)
        included_subdomains = list(auth_record.authorized_subdomains)
    else:
        # 无授权记录（本地回环/未授权）：保留原有安全默认。
        allowed_methods = ["GET", "POST", "PUT"]
        excluded_paths = []
        included_subdomains = []
    scope = ResearchScope(
        target_domain=target_domain,
        included_subdomains=included_subdomains,
        excluded_paths=excluded_paths,
        allowed_methods=allowed_methods,
        authorization_record=auth_record,
    )

    # 2. 读取任务清单或从 JS 源码动态提纯并计算防漂移哈希
    if args.source_js:
        print(f"[*] 启动 System-1 漏斗：从 {args.source_js} 提纯端点...")
        extractor = JSEndpointExtractor()
        raw_endpoints = []
        if args.source_js.is_dir():
            js_files = sorted(list(args.source_js.glob("*.js")))
            print(f"[*] 检测到目录输入，共发现 {len(js_files)} 个 JS 脚本，逐一提取...")
            for jf in js_files:
                try:
                    eps = extractor.parse_file(jf)
                    raw_endpoints.extend(eps)
                except Exception as e:
                    print(f"    [-] 跳过解析异常文件 {jf.name}: {e}")
        else:
            raw_endpoints = extractor.parse_file(args.source_js)
        evaluated_endpoints = RiskEngine.evaluate_all(raw_endpoints)
        
        neural_engine = None
        try:
            from axiom.triage.neural_infer import NeuralTriageEngine
            neural_engine = NeuralTriageEngine(model_dir=REPO_ROOT / "models")
            print("[*] 神经引擎 (base-jev) 加载成功，启用双轨评估。")
        except Exception as e:
            print(f"[*] 神经引擎未就绪 ({e})，降级为纯规则评估。")

        tasks_list = []
        for ep in evaluated_endpoints:
            if neural_engine:
                try:
                    pred = neural_engine.predict_endpoint(ep)
                    # 神经预测结果可在此处进一步影响优先级，当前保持与规则引擎协同
                except Exception:
                    pass
            task = ResearchTask.from_endpoint(ep)
            tasks_list.append(task.to_dict())
        tasks = tasks_list
        print(f"[*] 提纯完成：共生成 {len(tasks)} 个靶向任务。")
    elif args.tasks:
        raw_text = args.tasks.read_text(encoding="utf-8")
        data = json.loads(raw_text)
        tasks = data.get("tasks", []) if isinstance(data, dict) else data
    else:
        print("❌ 错误: 必须提供 --tasks 或 --source-js 参数之一！")
        return 1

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
    # Task 28：捕获每个 Finding 的真实 FreshVerificationResult（来自实际 verifier 输出），
    # 按 finding fingerprint 绑定，供生产交接接线（build_submission_handoff_results）经
    # 11-K -> 11-L -> 11-M 契约链硬门控消费。fresh_findings 中缺失的 Finding → fresh 结果
    # 缺失 → FreshEvidenceConfirmation BLOCK → 11-M 硬门控 BLOCK → 该 Finding 草稿被阻断。
    fresh_findings: Dict[str, Any] = {}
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

                # Task 35: 先构造真实 Candidate（携带完整 fingerprint / evidence_refs /
                # endpoint_refs / trace），经 Task 34 真实验证入口 verify_candidate_poc()
                # 将验证尝试与原 Candidate、PoC、Endpoint 和证据引用关联，保留完整
                # fingerprint、evidence_id、artifact SHA-256 与验证来源。
                candidate = Candidate(
                    fingerprint=fp,
                    title=f"Access Control Bypass on {endpoint.endpoint_id}",
                    description=f"Automated probe breached security boundary via {applied.variant_id}",
                    claimed_root_cause="Authentication boundary defeated by variant transformation",
                    endpoint_refs=[endpoint.endpoint_id],
                    evidence_refs=[loop_res.evidence_chain.chain_id],
                    trace=[TraceStep(
                        step_type="sink",
                        file_path=endpoint.source_file or "app.js",
                        line=endpoint.line or 1,
                        scope=endpoint.call_signature or "handler",
                        description="Physical network bypass verified",
                    )],
                    status=CandidateStatus.VALIDATING,
                )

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

                # Task 35: 真实验证尝试（保留完整 fingerprint / evidence_id /
                # artifact SHA-256 / 验证来源）。复现确凿才继续，否则 Fail-Closed。
                attempt = verify_candidate_poc(
                    candidate=candidate,
                    poc=poc_spec,
                    invariant=target_inv,
                    endpoint=endpoint,
                    verifier=fresh_verifier,
                )

                # 不因 REPRODUCED 就跳过独立验证 / 晋级 / 证据门禁：仅当真实复现时，
                # 经独立复核法官签署 + PromotionGate 单一晋级边跃迁至 CONFIRMED。
                if attempt.is_reproduced:
                    # 独立复核法官签署因果事实 (originator 与 verifier 身份严格分立)
                    v_sign = independent_verifier.verify(
                        finding_candidate=candidate,
                        originator_id="hunter-loop-agent",
                    )
                    # 由 Candidate 生成 NEEDS_VALIDATION Finding，携带独立验证依据
                    task_finding = candidate.to_finding_record(
                        run_id=run_id,
                        poc_code=loop_res.evidence_chain.poc_code,
                        verification_summary=v_sign,
                    )
                    # 单一晋级边：唯一允许产生 CONFIRMED 的合法跃迁入口
                    task_finding = PromotionGate.promote(
                        finding=task_finding,
                        verification_result=v_sign,
                        severity=Severity.HIGH,
                        root_cause="Authentication boundary defeated by variant transformation",
                    )
                    # 完整确认发现需携带修复指引，供赏金资格核验 (7-Question Q7) 与提交包消费。
                    task_finding.remediation = Remediation(
                        summary="Add tenant ownership check on object identifier resolution",
                        guidance="Validate request.tenant_id == resource.owner_id before resolving object identifiers",
                    )
                    # Task 28 + Task 35: 捕获真实 FreshVerificationResult（来自 Task 34
                    # attempt.verification，含 content_hash = artifact SHA-256），按 finding
                    # fingerprint 绑定，供生产交接接线经 11-K -> 11-L -> 11-M 契约链硬门控消费。
                    fresh_findings[task_finding.fingerprint] = attempt.verification
                    unit.status = CoverageStatus.COVERED

                    bounty_res = BountyEligibilityGate.evaluate(
                        finding=task_finding,
                        scope=scope,
                        known_fingerprints=known_bounty_fps,
                    )
                    if bounty_res.is_eligible:
                        known_bounty_fps.add(task_finding.fingerprint)
                else:
                    # 未复现 / INCONCLUSIVE / BLOCKED：不晋级、不打包为已确认 Finding，
                    # 但保留完整证据链（fingerprint / evidence_refs / trace / poc）为
                    # NEEDS_VALIDATION Finding，供 NEEDS-VALIDATION.md 与 findings.json
                    # 审计留痕（不伪造晋级，符合 projector 对 NEEDS_VALIDATION 的既有契约）。
                    task_finding = candidate.to_finding_record(
                        run_id=run_id,
                        poc_code=loop_res.evidence_chain.poc_code,
                    )
                    # 执行器缺失等前置门禁阻断原因记入 unresolved_blocker，供下游审计。
                    if attempt.blocked_error is not None:
                        task_finding.unresolved_blocker = (
                            f"{attempt.blocked_error.code}: {attempt.blocked_error.detail}"
                        )
                    unit.status = CoverageStatus.CANDIDATE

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

    # 3.5 人工审核交接边界控制：为每个已确证 Finding 构造真实提交包并调用 Phase 11-O 交接边界
    submission_handoff_results = build_submission_handoff_results(
        findings=findings,
        target_scope=run.scope.target_domain,
        fresh_results=fresh_findings,
    )
    # 3. 驱动战报只读投影原子化落盘
    run.status = RunStatus.COMPLETED
    projector = ReportProjector(
        run=run,
        ledger=ledger,
        findings=findings,
        submission_handoff_results=submission_handoff_results,
    )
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

# -*- coding: utf-8 -*-
"""
CanaryController — Phase 6 Canary Runtime 最编程排层骨架 (minimal vertical slice)。

职责边界（对齐 PHASE6-ORCHESTRATION-BOUNDARY-DESIGN.md / PHASE6-CANARY-MINIMAL-VERTICAL-SLICE-DESIGN.md）：

  负责:
    - state transition（维护 8 状态机，执行转移规则，保证不可回退）
    - gate invocation ordering 的骨架（预留顺序调用入口，不实现构建块）
    - audit append 的骨架（预留追加入口，不实现 I/O）
    - stop handling 的骨架（预留停止信号入口）

  禁止（结构性保证）:
    - load authorization（不读取 configs/local/authorized_canary.json）
    - 修改 finding / verdict（不接触 FindingRecord）
    - 调用网络 / 调用目标（无 socket / http / urllib，纯内存状态机）
    - 生成 bounty submission（不接触 BountySubmissionPackage）

对齐:
    - CANARY-EXECUTION-LIFECYCLE-CONTRACT.md（8 状态机 + 转移规则 + 不可回退）
    - PHASE6-CANARY-MINIMAL-VERTICAL-SLICE-DESIGN.md（安全不变量 INV-AUTH~INV-VERDICT）

本模块为纯状态机：仅依赖 stdlib（enum / typing），不导入任何网络 / 文件 / 构建块模块，
因此天然满足「无网络副作用」与「不创建授权文件」不变量。
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Optional, Set, Union

from axiom.brain.canary_audit_adapter import (
    CanaryAuditAdapter,
    GateAuditEvent,
    GATE_NAME_TO_FACTOR,
)
from axiom.brain.canary_runtime_boundary import CanaryRuntimeBoundary


class CanaryState(str, Enum):
    """Canary 生命周期 8 状态（对齐 CANARY-EXECUTION-LIFECYCLE-CONTRACT §1）。"""

    REQUESTED = "REQUESTED"
    AUTHORIZED = "AUTHORIZED"
    VALIDATED = "VALIDATED"
    RUNNING = "RUNNING"
    STOPPED = "STOPPED"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    TERMINAL = "TERMINAL"


class IllegalTransitionError(Exception):
    """非法状态转移（含不可回退 / 终态不可变）。"""


# 允许的前向转移表（含终态结果固化至 TERMINAL）。
# 终态结果（COMPLETED / STOPPED / FAILED）只能固化至 TERMINAL；TERMINAL 无出边（不可变）。
# 对外暴露为只读视图：调用方不得 mutate（语义冻结，保证控制器转移判定与表一致）。
CANARY_TRANSITIONS: "dict[CanaryState, Set[CanaryState]]" = {
    CanaryState.REQUESTED: {CanaryState.AUTHORIZED},
    CanaryState.AUTHORIZED: {CanaryState.VALIDATED},
    CanaryState.VALIDATED: {CanaryState.RUNNING},
    CanaryState.RUNNING: {
        CanaryState.COMPLETED,
        CanaryState.STOPPED,
        CanaryState.FAILED,
    },
    CanaryState.COMPLETED: {CanaryState.TERMINAL},
    CanaryState.STOPPED: {CanaryState.TERMINAL},
    CanaryState.FAILED: {CanaryState.TERMINAL},
    CanaryState.TERMINAL: set(),
}

_CoercibleState = Union[CanaryState, str]


# Gate Chain 固定调用顺序（对齐 CANARY-GATE-VERIFICATION-CONTRACT §1）：
#   Authorization Check -> Scope Validation -> RoE Enforcement ->
#   Independent Verification -> Promotion Eligibility
GATE_ORDER: tuple[str, ...] = (
    "authorization",
    "scope",
    "roe",
    "verification",
    "promotion",
)


@dataclass(frozen=True)
class GateDecision:
    """单个 gate 的判定结果（由被注入的 gate 返回；Controller 不实现判定逻辑）。"""

    gate: str
    passed: bool
    reason: str = ""


@dataclass(frozen=True)
class GateOutcome:
    """整条 Gate Chain 的聚合判定。verdict ∈ {"ALLOW", "BLOCK"}。

    - verdict == "ALLOW"：全部 gate 通过。
    - verdict == "BLOCK"：任一 gate 失败（或未接线），block_reason 记录失败原因。
    """

    verdict: str  # "ALLOW" | "BLOCK"
    gates_evaluated: tuple[str, ...] = ()
    block_reason: str = ""


@dataclass
class GateContext:
    """Gate Chain 的输入对象（被判定目标上下文 / dependency）。

    Controller 只读 context 并原样透传给各 gate；不修改 context 的任何字段，
    因此天然满足「不修改 finding / verdict」不变量。
    """

    target: str = ""
    method: str = "GET"
    finding: Any = None
    metadata: dict[str, Any] = field(default_factory=dict)


GateCallable = Callable[[GateContext], GateDecision]

# 未接线哨兵：resolve(name) 返回此对象表示该 gate / adapter 未注入。
_UNWIRED_GATE = object()


class CanaryController:
    """Phase 6 Canary 最编程排层骨架：纯状态机，不执行任何 I/O。"""

    __slots__ = (
        "_state",
        "_gates",
        "block_reason",
        "last_outcome",
        "_audit_adapter",
        "audit_events",
        "overall_audit_event",
        "_runtime_boundary",
    )

    def __init__(
        self,
        gates: Optional[dict[str, GateCallable]] = None,
        runtime_boundary: Optional["CanaryRuntimeBoundary"] = None,
    ) -> None:
        # 起始状态：REQUESTED（Pi request 后、AUTHORIZED 前）。
        self._state: CanaryState = CanaryState.REQUESTED
        # Gate Chain 依赖（按 name 注入）；Controller 不实现 gate 判定逻辑，仅按固定顺序调用。
        self._gates: dict[str, GateCallable] = dict(gates) if gates else {}
        # 最近一次 Gate Chain 判定结果（Fail-Closed：未 evaluate 前为 None）。
        self.block_reason: str = ""
        self.last_outcome: Optional[GateOutcome] = None
        # Audit Decision Adapter：每次 gate 决策产生结构化 Audit Decision Record。
        self._audit_adapter: CanaryAuditAdapter = CanaryAuditAdapter()
        self.audit_events: list[GateAuditEvent] = []
        # 整体审计决策（四因子齐全时生成）；区别于单个门禁的局部决策（audit_events）。
        self.overall_audit_event: Optional[GateAuditEvent] = None
        # Evidence Runtime Boundary：terminal state -> Evidence Finalizer -> Binding -> Store。
        # Controller 仅委托（不直接依赖 reporting / runner / network）。
        self._runtime_boundary: CanaryRuntimeBoundary = (
            runtime_boundary if runtime_boundary is not None else CanaryRuntimeBoundary()
        )

    # --------------------------------------------------------------
    # 状态访问
    # --------------------------------------------------------------
    @property
    def state(self) -> CanaryState:
        """当前状态（只读）。"""
        return self._state

    def can_transition_to(self, target: _CoercibleState) -> bool:
        """判断 target 是否为当前状态的允许下一状态。"""
        allowed = CANARY_TRANSITIONS[self._state]
        return self._coerce(target) in allowed

    def is_terminal(self) -> bool:
        """当前是否处于不可变终态 (TERMINAL)。"""
        return self._state == CanaryState.TERMINAL

    # --------------------------------------------------------------
    # 转移
    # --------------------------------------------------------------
    def transition_to(self, target: _CoercibleState) -> CanaryState:
        """
        转移到 target；非法转移（回退 / 跨步 / 终态再转移）抛 IllegalTransitionError。

        转移为纯内存操作：不读文件、不打开 socket、不修改任何构建块对象。
        """
        dst = self._coerce(target)
        allowed = CANARY_TRANSITIONS[self._state]
        if dst not in allowed:
            raise IllegalTransitionError(
                f"Illegal transition {self._state.value} -> {dst.value}; "
                f"allowed from {self._state.value}: "
                f"{sorted(v.value for v in allowed) or '(none)'}"
            )
        self._state = dst
        return self._state

    # --------------------------------------------------------------
    # Gate Chain 编排（对齐 CANARY-GATE-VERIFICATION-CONTRACT §1）
    # --------------------------------------------------------------
    def gate_order(self) -> tuple[str, ...]:
        """固定 Gate Chain 调用顺序（只读）。"""
        return GATE_ORDER

    def _run_chain(self, context: GateContext, resolve: Callable[[str], Any]) -> GateOutcome:
        """
        Gate Chain 共享执行体（gate 注入与 adapter_bundle 共用）。

        resolve(name) -> GateDecision | _UNWIRED_GATE：
          - 返回 _UNWIRED_GATE → 该 gate/adapter 未接线 → Fail-Closed BLOCK。
          - 返回 GateDecision → 经 AT27 AuditAdapter 记录为结构化审计事件。

        语义:
          - 任一 decision.passed == False → 短路返回 BLOCK，block_reason 记录失败原因；
            后续 gate 不再调用（short-circuit）。
          - 任一 gate/adapter 未接线（_UNWIRED_GATE）→ Fail-Closed BLOCK。
          - 全部通过 → ALLOW。

        纯内存操作：不读文件、不打开 socket、不修改 context.finding / verdict、
        不创建 authorization 文件。Controller 不实现任何 gate/adapter 判定逻辑。
        """
        # 单次 Gate Chain 调度的审计事件轨迹（Fail-Closed 语义）。
        self.audit_events = []
        self.overall_audit_event = None
        evaluated: list[str] = []
        # 四个基础 Gate 的真实结果（gate_name 对应因子 -> passed 布尔）。
        base_factors: dict[str, bool] = {}
        for name in GATE_ORDER:
            decision = resolve(name)
            if decision is _UNWIRED_GATE:
                # 未接线 gate/adapter 未产生决策 -> Audit Adapter Fail-Closed 事件。
                self.audit_events.append(self._audit_adapter.record(None))
                outcome = GateOutcome(
                    verdict="BLOCK",
                    gates_evaluated=tuple(evaluated),
                    block_reason=f"gate '{name}' not wired (fail-closed)",
                )
                self._record(outcome)
                return outcome
            evaluated.append(name)
            # 每次 gate 决策 -> 结构化 Audit Decision Record（GateDecision -> Audit Adapter -> Event）。
            self.audit_events.append(self._audit_adapter.record(decision))
            # 收集四个基础 Gate 的真实结果（用于整体审计决策）。
            factor_key = GATE_NAME_TO_FACTOR.get(name)
            if factor_key is not None:
                base_factors[factor_key] = bool(getattr(decision, "passed", False))
            if not decision.passed:
                outcome = GateOutcome(
                    verdict="BLOCK",
                    gates_evaluated=tuple(evaluated),
                    block_reason=f"[{name}] {decision.reason}",
                )
                self._record(outcome)
                return outcome
        # 全部 Gate 通过：四个基础因子真实结果齐备 -> 生成整体审计决策。
        # 若因失败/未接线提前返回，则不生成整体决策（不伪造尚未执行的结果，不用 True 填充缺失因子）。
        if set(base_factors.keys()) == set(GATE_NAME_TO_FACTOR.values()):
            self.overall_audit_event = self._audit_adapter.record_overall_decision(base_factors)
        outcome = GateOutcome(verdict="ALLOW", gates_evaluated=tuple(evaluated))
        self._record(outcome)
        return outcome

    def evaluate(
        self,
        context: GateContext,
        gates: Optional[dict[str, GateCallable]] = None,
        adapter_bundle: Optional[dict[str, "GateAdapter"]] = None,
    ) -> GateOutcome:
        """
        按固定 GATE_ORDER 调用 Gate Chain，返回 ALLOW / BLOCK 聚合判定。

        双入口兼容：
          - adapter_bundle 提供时：按 GATE_ORDER 调用 adapter.evaluate(context)。
          - 否则：保持原 gates 注入兼容（gates 形参优先，缺省回退 self._gates）。

        不变量：
          - 顺序恒由 Controller 固定（GATE_ORDER），调用方不得篡改。
          - 任一 gate/adapter passed == False → 短路 BLOCK。
          - 任一 gate/adapter 未接线 → Fail-Closed BLOCK。
          - 所有决策继续经 AT27 AuditAdapter 产生 audit_events（禁止绕过）。
          - adapter 不改变 verdict（判定由被委托的已有能力提供）。

        纯内存操作：不读文件、不打开 socket、不修改 context.finding / verdict、
        不创建 authorization 文件。Controller 不实现任何 gate/adapter 判定逻辑。
        """
        if adapter_bundle:
            bundle = adapter_bundle if isinstance(adapter_bundle, dict) else {}

            def _resolve_by_adapter(name: str) -> Any:
                adapter = bundle.get(name)
                return adapter.evaluate(context) if adapter is not None else _UNWIRED_GATE

            return self._run_chain(context, _resolve_by_adapter)

        gate_map = gates if gates is not None else self._gates

        def _resolve_by_gate(name: str) -> Any:
            gate = gate_map.get(name)
            return gate(context) if gate is not None else _UNWIRED_GATE

        return self._run_chain(context, _resolve_by_gate)

    def _record(self, outcome: GateOutcome) -> None:
        self.last_outcome = outcome
        self.block_reason = outcome.block_reason

    # --------------------------------------------------------------
    # Evidence Runtime Boundary（terminal state -> binding_id）
    # --------------------------------------------------------------
    def finalize(
        self,
        *,
        terminal_state: str,
        audit_events: Optional[list] = None,
        execution_trace_ref: str = "",
        finding: Optional[Any] = None,
        execution_record: Optional[Any] = None,
        endpoint: Optional[Any] = None,
        target_scope: str = "",
    ) -> str:
        """将 terminal state 闭环装配为 Evidence Binding，返回 binding_id。

        terminal state
              |
              v
        request finalize
              |
              v
        CanaryRuntimeBoundary -> EvidenceFinalizer -> EvidenceBinding -> EvidenceBindingStore
              |
              v
        binding_id

        禁止：controller -> reporting / runner / network（仅委托 runtime boundary）。
        Fail-Closed：非终态 / finalizer 拒绝 / binding 拒绝 -> 向上抛 CanaryRuntimeBoundaryError。
        """
        return self._runtime_boundary.finalize(
            terminal_state=terminal_state,
            audit_events=audit_events,
            execution_trace_ref=execution_trace_ref,
            finding=finding,
            execution_record=execution_record,
            endpoint=endpoint,
            target_scope=target_scope,
        )

    # --------------------------------------------------------------
    # Execution Runner 调用边界（委托 RuntimeBoundary，不直接 import execution adapter）
    # --------------------------------------------------------------
    def prepare_execution(self, request: Any) -> Any:
        """将 ExecutionRequest 转换为 ExecutionContractRef（委托 RuntimeBoundary）。

        Controller -> RuntimeBoundary -> ExecutionAdapter（Controller 不直接 import
        canary_execution_adapter，避免反向/旁路依赖）。
        """
        return self._runtime_boundary.prepare_execution(request)

    def finalize_execution(self, request: Any) -> Any:
        """ExecutionRequest -> ExecutionContractRef -> AuthorizationBinding -> EvidenceReceipt（委托 RuntimeBoundary）。

        Controller -> RuntimeBoundary -> ExecutionAdapter -> ExecutionReceiptBuilder
        （Controller 不直接 import canary_execution_receipt / canary_execution_adapter，
        避免反向/旁路依赖；不直接调用 Runner）。
        """
        return self._runtime_boundary.finalize_execution(request)

    def submit_execution(self, request: Any) -> Any:
        """ExecutionRequest -> Lifecycle -> finalize_execution -> SubmissionPackageRef（委托 RuntimeBoundary）。

        Controller -> RuntimeBoundary -> ExecutionLifecycleGuard / ExecutionAdapter /
        ExecutionReceiptBuilder / SubmissionBoundary
        （Controller 不直接 import canary_execution_lifecycle / canary_submission_boundary，
        避免反向/旁路依赖；不直接调用 Runner；submission 仅建立 contract/ref，不调用外部平台）。
        """
        return self._runtime_boundary.submit_execution(request)

    def authorize_submission(self, submission_package_ref: Any, human_authorization_record: Any) -> Any:
        """SubmissionPackageRef + human authorization record -> AuthorizationDecision（委托 RuntimeBoundary）。

        Controller -> RuntimeBoundary -> SubmissionAuthorizationGate
        （Controller 不直接 import canary_submission_authorization 模块，避免反向/旁路依赖；
        不直接调用 AuthorizationGate；不读取 configs/local/authorized_canary.json；
        不实现真实 bounty submission）。
        """
        return self._runtime_boundary.authorize_submission(submission_package_ref, human_authorization_record)

    def evaluate_activation(
        self,
        submission_authorization: Any,
        evidence_binding: Any,
        execution_contract: Any,
    ) -> Any:
        """Live Canary 激活就绪裁决：submission_authorization + evidence_binding + execution_contract
        -> ActivationDecision（委托 RuntimeBoundary）。

        Controller -> RuntimeBoundary -> CanaryActivationGate
        （Controller 不直接 import canary_activation_gate 模块，避免反向/旁路依赖；
        不直接调用 ActivationGate；不进入真实 Canary 执行；不创建真实 execution；
        不触网 / 不读取 configs/local/authorized_canary.json / 不提交 bounty）。
        """
        return self._runtime_boundary.evaluate_activation(
            submission_authorization, evidence_binding, execution_contract,
        )

    def evaluate_execution_policy(self, request: Any) -> Any:
        """执行策略裁决：execution contract + activation decision + policy -> ControlledExecutionDecision
        （委托 RuntimeBoundary）。

        Controller -> RuntimeBoundary -> ControlledExecutionGate
        （Controller 不直接 import canary_controlled_execution 模块，避免反向/旁路依赖；
        不直接调用 ControlledExecutionGate；不实现真实 Runner；不进入真实执行；
        不生成执行结果；不触网 / 不读取 configs/local/authorized_canary.json / 不提交 bounty）。
        """
        return self._runtime_boundary.evaluate_execution_policy(request)

    def prepare_execution_result(self, execution_decision: Any) -> Any:
        """执行结果引用：ControlledExecutionDecision -> ExecutionResultRef（Runner Adapter 契约，
        委托 RuntimeBoundary）。

        Controller -> RuntimeBoundary -> ExecutionRunnerAdapter
        （Controller 不直接 import canary_execution_runner_adapter 模块，避免反向/旁路依赖；
        不直接调用 Runner；不实现真实 Runner；不进入真实执行；不生成真实执行结果；
        不触网 / 不读取 configs/local/authorized_canary.json / 不修改 evidence / 不提交 bounty）。
        """
        return self._runtime_boundary.prepare_execution_result(execution_decision)

    def prepare_runtime_execution(self, request: Any) -> Any:
        """运行时执行骨架：request -> RuntimeExecutionRecord（ControlledRuntimeExecutor 契约，
        委托 RuntimeBoundary）。

        Controller -> RuntimeBoundary -> ControlledRuntimeExecutor
        （Controller 不直接 import canary_runtime_executor 模块，避免反向/旁路依赖；
        不直接调用 executor；不实现真实 Runner；不连接真实目标 / 不触网 / 不扫描；
        不修改 evidence / 不读取 configs/local / 不提交 bounty）。
        """
        return self._runtime_boundary.prepare_runtime_execution(request)

    def prepare_execution_outcome(self, runtime_execution_record: Any) -> Any:
        """执行结果记录：RuntimeExecutionRecord -> ExecutionOutcomeRecord（ExecutionOutcomeBuilder
        契约，委托 RuntimeBoundary）。

        Controller -> RuntimeBoundary -> ExecutionOutcomeBuilder
        （Controller 不直接 import canary_execution_outcome 模块，避免反向/旁路依赖；
        不直接调用 builder；不实现真实 Runner；不生成 Finding；不调用 EvidenceFinalizer；
        不触网 / 不读取 configs/local / 不修改 evidence / 不提交 bounty）。
        """
        return self._runtime_boundary.prepare_execution_outcome(runtime_execution_record)

    def finalize_evidence(self, execution_outcome: Any) -> Any:
        """证据最终化：ExecutionOutcomeRecord → EvidenceFinalizationRecord（EvidenceFinalizer
        契约，委托 RuntimeBoundary）。

        Controller -> RuntimeBoundary → EvidenceFinalizer
        （Controller 不直接 import canary_evidence_finalization 模块，避免反向/旁路依赖；
        不直接调用 finalizer；不生成 Finding；不提交 bounty；不触网 / 不读取 configs/local；
        不修改既有 evidence binding/finalizer 原语）。
        """
        return self._runtime_boundary.finalize_evidence(execution_outcome)

    def prepare_evidence_commit(self, finalization_record: Any) -> Any:
        """证据 commit：EvidenceFinalizationRecord → EvidenceCommitRef（EvidenceCommitBoundary
        契约，委托 RuntimeBoundary）。

        commit 只是 contract 状态，不是实际 evidence 写入。
        Controller -> RuntimeBoundary → EvidenceCommitBoundary
        （Controller 不直接 import canary_evidence_commit 模块，避免反向/旁路依赖；
        不直接调用 commit boundary；不写入真实 EvidenceStore / 不写 filesystem / 不生成 Finding；
        不提交 bounty；不触发真实 Canary）。
        """
        return self._runtime_boundary.prepare_evidence_commit(finalization_record)

    def prepare_canary_evidence_commit(self, request: Any) -> Any:
        """canary 证据 commit 集成边界：CanaryRuntimeEvidenceRecord -> CanaryEvidenceCommitResult
        （CanaryEvidenceCommitAdapter.commit 契约，委托 RuntimeBoundary，复用已有 EvidenceCommitBoundary）。

        本阶段只连接已有 EvidenceCommitBoundary：不新增 EvidenceStore / 不新增 Evidence Kernel /
        不调用真实 EvidenceStore.write()。
        Controller -> RuntimeBoundary -> CanaryEvidenceCommitAdapter -> EvidenceCommitBoundary
        （Controller 不直接 import canary_evidence_commit_integration 模块，避免反向/旁路依赖；
        不直接调用 canary evidence commit adapter；不既接 PromotionGate / IndependentVerifier 原语；
        不创建真实 Finding / 不调用 FindingStore / 不 persist()；不写入 EvidenceStore；
        不访问 Bounty Submission；不触碰 real canary；不读取 filesystem）。
        """
        return self._runtime_boundary.prepare_canary_evidence_commit(request)

    def prepare_finding_projection(self, commit_ref: Any) -> Any:
        """finding 投影：EvidenceCommitRef → FindingCandidateRef（FindingProjectionBoundary
        契约，委托 RuntimeBoundary）。

        Candidate != Finding：只产生投影引用，不生成正式 Finding。
        Controller -> RuntimeBoundary → FindingProjectionBoundary
        （Controller 不直接 import canary_finding_projection 模块，避免反向/旁路依赖；
        不直接调用 projection boundary；不生成正式 Finding / 不调用 FindingStore / 不 persist()；
        不进入 Bounty Submission；不读取 filesystem；不触发 Live Canary；不修改 EvidenceBinding）。
        """
        return self._runtime_boundary.prepare_finding_projection(commit_ref)

    def prepare_canary_finding_projection(self, request: Any) -> Any:
        """canary finding 投影集成边界：CanaryEvidenceCommitResult -> CanaryFindingProjectionResult
        （CanaryFindingProjectionAdapter.project 契约，委托 RuntimeBoundary，复用已有 FindingProjectionBoundary）。

        Candidate != Finding：只产生投影引用，不生成正式 Finding。
        Controller -> RuntimeBoundary -> CanaryFindingProjectionAdapter -> FindingProjectionBoundary
        （Controller 不直接 import canary_finding_projection_integration 模块，避免反向/旁路依赖；
        不直接调用 projection boundary；不生成正式 Finding / 不调用 FindingStore / 不 persist()；
        不进入 Bounty Submission；不读取 filesystem；不触发 Live Canary；不修改 EvidenceBinding）。
        """
        return self._runtime_boundary.prepare_canary_finding_projection(request)

    def prepare_finding_promotion(self, candidate_ref: Any) -> Any:
        """finding promotion：FindingCandidateRef → FindingPromotionDecision（FindingPromotionBoundary
        契约，委托 RuntimeBoundary）。

        PROMOTION_READY != Finding：只产生裁决，不创建真实 Finding。
        Controller -> RuntimeBoundary → FindingPromotionBoundary
        （Controller 不直接 import canary_finding_promotion 模块，避免反向/旁路依赖；
        不直接调用 promotion boundary；不创建真实 Finding / 不调用 FindingStore / 不 persist()；
        不既接 PromotionGate.promote()；不进入 Bounty Submission；不读取 filesystem；
        不触发 Live Canary；不修改 EvidenceBinding）。
        """
        return self._runtime_boundary.prepare_finding_promotion(candidate_ref)

    def prepare_canary_finding_promotion(self, request: Any) -> Any:
        """canary finding promotion 集成边界：FindingCandidateRef -> CanaryFindingPromotionResult
        （CanaryFindingPromotionAdapter.promote_candidate 契约，委托 RuntimeBoundary，复用已有 FindingPromotionBoundary）。

        PROMOTION_READY != Finding：只产生裁决，不创建真实 Finding。
        Controller -> RuntimeBoundary -> CanaryFindingPromotionAdapter -> FindingPromotionBoundary
        （Controller 不直接 import canary_finding_promotion_integration 模块，避免反向/旁路依赖；
        不直接调用 promotion boundary；不创建真实 Finding / 不调用 FindingStore / 不 persist()；
        不既接 PromotionGate.promote()；不进入 Bounty Submission；不读取 filesystem；
        不触发 Live Canary；不修改 EvidenceBinding）。
        """
        return self._runtime_boundary.prepare_canary_finding_promotion(request)

    def prepare_promotion_handoff(self, promotion_decision: Any) -> Any:
        """finding promotion 交接：FindingPromotionDecision → PromotionHandoffRef
        （FindingPromotionHandoffBoundary 契约，委托 RuntimeBoundary）。

        此模块只是交接边界（handoff boundary），不实现 verifier / gate / finding creation / promotion。
        Controller -> RuntimeBoundary → FindingPromotionHandoffBoundary
        （Controller 不直接 import canary_finding_promotion_handoff 模块，避免反向/旁路依赖；
        不直接调用 handoff boundary；不既接 PromotionGate / IndependentVerifier；
        不创建真实 Finding / 不调用 FindingStore / 不 persist()；不进入 Bounty Submission；
        不读取 filesystem；不触发 Live Canary；不修改 EvidenceBinding）。
        """
        return self._runtime_boundary.prepare_promotion_handoff(promotion_decision)

    def prepare_canary_finding_promotion_handoff(self, request: Any) -> Any:
        """canary finding promotion 交接集成边界：FindingPromotionDecision -> CanaryFindingPromotionHandoffResult
        （CanaryFindingPromotionHandoffAdapter.handoff 契约，委托 RuntimeBoundary，复用已有 FindingPromotionHandoffBoundary）。

        handoff 只是交接引用（PromotionHandoffRef），不执行真实晋级。
        Controller -> RuntimeBoundary -> CanaryFindingPromotionHandoffAdapter -> FindingPromotionHandoffBoundary
        （Controller 不直接 import canary_finding_promotion_handoff_integration 模块，避免反向/旁路依赖；
        不直接调用 handoff boundary；不创建真实 Finding / 不调用 FindingStore / 不 persist()；
        不既接 PromotionGate.promote()；不进入 Bounty Submission；不读取 filesystem；
        不触发 Live Canary；不修改 EvidenceBinding）。
        """
        return self._runtime_boundary.prepare_canary_finding_promotion_handoff(request)

    def prepare_promotion_readiness(self, handoff_ref: Any) -> Any:
        """promotion readiness 就绪性校验：PromotionHandoffRef → PromotionReadinessReceipt
        （PromotionReadinessValidator 契约，委托 RuntimeBoundary）。

        此模块只是就绪性校验边界（readiness boundary），不实现 verifier / gate / finding creation / promotion。
        Controller -> RuntimeBoundary → PromotionReadinessValidator
        （Controller 不直接 import canary_promotion_readiness 模块，避免反向/旁路依赖；
        不直接调用 readiness validator；不既接 PromotionGate / IndependentVerifier；
        不创建真实 Finding / 不调用 FindingStore / 不 persist()；不既接 EvidenceBinding；
        不进入 Bounty Submission；不读取 filesystem；不触发 real canary）。
        """
        return self._runtime_boundary.prepare_promotion_readiness(handoff_ref)

    def prepare_canary_promotion_readiness(self, request: Any) -> Any:
        """canary promotion readiness 集成边界：PromotionHandoffRef -> CanaryPromotionReadinessResult
        （CanaryPromotionReadinessAdapter.evaluate 契约，委托 RuntimeBoundary，复用已有 PromotionReadinessValidator）。

        readiness 只是就绪性校验（PromotionReadinessReceipt），不执行真实晋级。
        Controller -> RuntimeBoundary -> CanaryPromotionReadinessAdapter -> PromotionReadinessValidator
        （Controller 不直接 import canary_promotion_readiness_integration 模块，避免反向/旁路依赖；
        不直接调用 readiness boundary；不创建真实 Finding / 不调用 FindingStore / 不 persist()；
        不既接 PromotionGate.promote()；不进入 Bounty Submission；不读取 filesystem；
        不触发 real canary；不修改 EvidenceBinding）。
        """
        return self._runtime_boundary.prepare_canary_promotion_readiness(request)

    def prepare_promotion_pipeline(self, receipt: Any) -> Any:
        """existing promotion pipeline 连接契约：PromotionReadinessReceipt → PromotionPipelineResult
        （PromotionPipelineAdapter 契约，委托 RuntimeBoundary）。

        本阶段只建立连接契约，不既接 PromotionGate/IndependentVerifier 原语、不创建真实 Finding、
        不调用 bounty API、不触碰真实 Canary。
        Controller -> RuntimeBoundary → PromotionPipelineAdapter
        （Controller 不直接 import canary_promotion_pipeline_adapter 模块，避免反向/旁路依赖；
        不直接调用 pipeline adapter；不既接 PromotionGate / IndependentVerifier；
        不创建真实 Finding / 不调用 FindingStore / 不 persist()；不既接 EvidenceBinding；
        不调用 bounty API；不触碰 real canary；不读取 filesystem）。
        """
        return self._runtime_boundary.prepare_promotion_pipeline(receipt)

    def prepare_canary_promotion_pipeline(self, request: Any) -> Any:
        """canary promotion pipeline 集成边界：PromotionReadinessReceipt -> CanaryPromotionPipelineResult
        （CanaryPromotionPipelineAdapter.evaluate 契约，委托 RuntimeBoundary，复用已有 PromotionPipelineAdapter）。

        pipeline 只是连接契约（PromotionPipelineResult），不执行真实晋级。
        Controller -> RuntimeBoundary -> CanaryPromotionPipelineAdapter -> PromotionPipelineAdapter
        （Controller 不直接 import canary_promotion_pipeline_integration 模块，避免反向/旁路依赖；
        不直接调用 pipeline boundary；不创建真实 Finding / 不调用 FindingStore / 不 persist()；
        不既接 PromotionGate.promote()；不进入 Bounty Submission；不读取 filesystem；
        不触碰真实 Canary；不修改 EvidenceBinding）。
        """
        return self._runtime_boundary.prepare_canary_promotion_pipeline(request)

    def prepare_promotion_pipeline_execution(self, pipeline_result: Any) -> Any:
        """promotion pipeline execution 受控执行调用边界：PromotionPipelineResult →
        PromotionPipelineExecutionResult（PromotionPipelineExecutionAdapter 契约，委托 RuntimeBoundary）。

        本阶段是真实晋级前的最后一个受控边界：只判断执行是否允许，不执行真实晋级。
        Controller -> RuntimeBoundary → PromotionPipelineExecutionAdapter
        （Controller 不直接 import canary_promotion_pipeline_execution 模块，避免反向/旁路依赖；
        不直接调用 execution adapter；不既接 PromotionGate / IndependentVerifier 原语；
        不创建真实 Finding / 不调用 FindingStore / 不 persist()；不既接 EvidenceBinding；
        不提交 bounty；不触碰 real canary；不读取 filesystem）。
        """
        return self._runtime_boundary.prepare_promotion_pipeline_execution(pipeline_result)

    def prepare_canary_promotion_pipeline_execution(self, request: Any) -> Any:
        """canary promotion pipeline execution 集成边界：CanaryPromotionPipelineExecutionRequest →
        CanaryPromotionPipelineExecutionResult（CanaryPromotionPipelineExecutionAdapter.execute 契约，
        委托 RuntimeBoundary，复用已有 PromotionPipelineExecutionAdapter）。

        execution 只是连接契约（PromotionPipelineExecutionResult），不执行真实晋级。
        Controller -> RuntimeBoundary -> CanaryPromotionPipelineExecutionAdapter -> PromotionPipelineExecutionAdapter
        （Controller 不直接 import canary_promotion_pipeline_execution_integration 模块，避免反向/旁路依赖；
        不直接调用 execution boundary；不既接 PromotionGate.promote() / IndependentVerifier.verify()；
        不创建真实 Finding / 不调用 FindingStore / 不 persist()；不既接 EvidenceBinding；
        不提交 bounty；不触碰 real Canary；不读取 filesystem）。
        """
        return self._runtime_boundary.prepare_canary_promotion_pipeline_execution(request)

    def prepare_promotion_execution_handoff(self, execution_result: Any) -> Any:
        """promotion execution handoff 交接凭证：PromotionPipelineExecutionResult → PromotionExecutionReceipt
        （PromotionExecutionHandoffBoundary 契约，委托 RuntimeBoundary）。

        本阶段不是执行真实 Promotion，只建立进入执行阶段前的 receipt contract。
        Controller -> RuntimeBoundary → PromotionExecutionHandoffBoundary
        （Controller 不直接 import canary_promotion_execution_handoff 模块，避免反向/旁路依赖；
        不直接调用 handoff boundary；不既接 PromotionGate / IndependentVerifier 原语；
        不创建真实 Finding / 不调用 FindingStore / 不 persist()；不既接 EvidenceBinding；
        不提交 bounty；不访问真实目标；不触碰 real canary；不读取 filesystem）。
        """
        return self._runtime_boundary.prepare_promotion_execution_handoff(execution_result)

    def prepare_canary_promotion_execution_receipt(self, request: Any) -> Any:
        """canary promotion execution receipt 集成边界：CanaryPromotionExecutionReceiptRequest →
        CanaryPromotionExecutionReceiptResult（CanaryPromotionExecutionReceiptAdapter.create_receipt 契约，
        委托 RuntimeBoundary，复用已有 PromotionExecutionHandoffBoundary）。

        receipt 只是进入执行阶段前的凭证契约（PromotionExecutionReceipt），不执行真实晋级。
        Controller -> RuntimeBoundary -> CanaryPromotionExecutionReceiptAdapter -> PromotionExecutionHandoffBoundary
        （Controller 不直接 import canary_promotion_execution_receipt_integration 模块，避免反向/旁路依赖；
        不直接调用 receipt boundary；不既接 PromotionGate.promote() / IndependentVerifier.verify()；
        不创建真实 Finding / 不调用 FindingStore / 不 persist()；不既接 EvidenceBinding；
        不提交 bounty；不触碰 real Canary；不读取 filesystem）。
        """
        return self._runtime_boundary.prepare_canary_promotion_execution_receipt(request)

    def prepare_human_authorization(self, execution_receipt: Any, authorized: bool = False) -> Any:
        """human authorization 人工授权边界：PromotionExecutionReceipt → HumanAuthorizationDecision
        （HumanAuthorizationBoundary 契约，委托 RuntimeBoundary）。

        本阶段只建立授权合同，不执行真实 Promotion；人工授权为显式信号（authorized 默认 False，
        fail-closed；未授权不得进入 Promotion）。
        Controller -> RuntimeBoundary → HumanAuthorizationBoundary
        （Controller 不直接 import canary_human_authorization 模块，避免反向/旁路依赖；
        不直接调用 authorization boundary；不既接 PromotionGate / IndependentVerifier 原语；
        不创建真实 Finding / 不调用 FindingStore / 不 persist()；不既接 EvidenceBinding；
        不提交 bounty；不访问真实目标；不触碰 real canary；不读取 filesystem）。
        """
        return self._runtime_boundary.prepare_human_authorization(execution_receipt, authorized)

    def prepare_canary_human_authorization(self, request: Any) -> Any:
        """canary human authorization 集成边界：CanaryHumanAuthorizationRequest →
        CanaryHumanAuthorizationResult（CanaryHumanAuthorizationAdapter.evaluate 契约，
        委托 RuntimeBoundary，复用已有 HumanAuthorizationBoundary）。

        authorization 只是进入执行阶段前的人工授权合同（HumanAuthorizationDecision），不执行真实晋级。
        Controller -> RuntimeBoundary -> CanaryHumanAuthorizationAdapter -> HumanAuthorizationBoundary
        （Controller 不直接 import canary_human_authorization_integration 模块，避免反向/旁路依赖；
        不直接调用 authorization boundary；不既接 PromotionGate.promote() / IndependentVerifier.verify()；
        不创建真实 Finding / 不调用 FindingStore / 不 persist()；不既接 EvidenceBinding；
        不提交 bounty；不触碰 real Canary；不读取 filesystem）。
        """
        return self._runtime_boundary.prepare_canary_human_authorization(request)

    def prepare_real_promotion_execution(self, authorization_decision: Any) -> Any:
        """real promotion execution 真实晋级连接边界：HumanAuthorizationDecision → RealPromotionExecutionResult
        （RealPromotionExecutionAdapter 契约，委托 RuntimeBoundary）。

        本阶段只建立真实晋级前的就绪连接契约，不执行真实晋级、不创建真实 Finding。
        Controller -> RuntimeBoundary → RealPromotionExecutionAdapter
        （Controller 不直接 import canary_real_promotion_execution 模块，避免反向/旁路依赖；
        不直接调用 real promotion adapter；不既接 PromotionGate / IndependentVerifier 原语；
        不创建真实 Finding / 不调用 FindingStore / 不 persist()；不既接 EvidenceBinding；
        不调用 bounty API；不访问真实目标；不触碰 real canary；不读取 filesystem）。
        """
        return self._runtime_boundary.prepare_real_promotion_execution(authorization_decision)

    def prepare_canary_real_promotion_execution(self, request: Any) -> Any:
        """canary real promotion execution 集成边界：CanaryRealPromotionExecutionRequest →
        CanaryRealPromotionExecutionResult（CanaryRealPromotionExecutionAdapter.execute 契约，
        委托 RuntimeBoundary，复用已有 RealPromotionExecutionAdapter）。

        execution 只是真实晋级前的就绪连接契约（RealPromotionExecutionResult），不执行真实晋级、不创建真实 Finding。
        Controller -> RuntimeBoundary -> CanaryRealPromotionExecutionAdapter -> RealPromotionExecutionAdapter
        （Controller 不直接 import canary_real_promotion_execution_integration 模块，避免反向/旁路依赖；
        不直接调用 real promotion adapter；不既接 PromotionGate.promote() / IndependentVerifier.verify()；
        不创建真实 Finding / 不调用 FindingStore / 不 persist()；不既接 EvidenceBinding；
        不调用 bounty API；不触碰 real Canary；不读取 filesystem）。
        """
        return self._runtime_boundary.prepare_canary_real_promotion_execution(request)

    def execute_real_promotion(self, authorization_decision: Any) -> Any:
        """real promotion execution 真实执行调用边界：HumanAuthorizationDecision → RealPromotionExecutionReceipt
        （RealPromotionExecutionExecutor 契约，委托 RuntimeBoundary）。

        本阶段是第一个真正调用 PromotionGate.promote() 并经由其创建 Finding 的边界。
        Controller -> RuntimeBoundary → RealPromotionExecutionExecutor
        （Controller 不直接 import canary_real_promotion_executor 模块，避免反向/旁路依赖；
        不直接调用 execution executor；不既接 PromotionGate / IndependentVerifier 原语；
        不创建真实 Finding / 不调用 FindingStore / 不 persist()；不既接 EvidenceBinding；
        不访问 Bounty Submission；不触碰 real canary；不读取 filesystem）。
        """
        return self._runtime_boundary.execute_real_promotion(authorization_decision)

    def prepare_canary_real_promotion_execution_receipt(self, request: Any) -> Any:
        """canary real promotion execution receipt 集成边界：CanaryRealPromotionExecutionReceiptRequest →
        CanaryRealPromotionExecutionReceiptResult（CanaryRealPromotionExecutionReceiptAdapter.create_receipt 契约，
        委托 RuntimeBoundary，复用已有 RealPromotionExecutionExecutor（仅作为 dependency availability gate））。

        receipt 只是真实执行调用前的回执连接契约（RealPromotionExecutionReceipt），不触发真实执行、不创建真实 Finding。
        Controller -> RuntimeBoundary -> CanaryRealPromotionExecutionReceiptAdapter -> RealPromotionExecutionExecutor
        （Controller 不直接 import canary_real_promotion_execution_receipt_integration 模块，避免反向/旁路依赖；
        不直接调用 receipt adapter；不既接 PromotionGate.promote() / IndependentVerifier.verify()；
        不创建真实 Finding / 不调用 FindingStore / 不 persist()；不既接 EvidenceBinding；
        不访问 Bounty Submission；不触碰 real Canary；不读取 filesystem）。
        """
        return self._runtime_boundary.prepare_canary_real_promotion_execution_receipt(request)

    def prepare_authorized_canary(self, real_promotion_execution_result: Any) -> Any:
        """authorized canary 授权准备边界：RealPromotionExecutionResult → CanaryAuthorizationReceipt
        （AuthorizedCanaryPreparationBoundary 契约，委托 RuntimeBoundary）。

        本阶段只建立授权准备契约，不进入真实 live canary 执行。
        Controller -> RuntimeBoundary → AuthorizedCanaryPreparationBoundary
        （Controller 不直接 import canary_authorized_config 模块，避免反向/旁路依赖；
        不直接调用 authorized canary boundary；不既接 PromotionGate / IndependentVerifier 原语；
        不创建真实 Finding / 不调用 FindingStore / 不 persist()；不既接 EvidenceBinding；
        不访问 Bounty Submission；不触碰 real canary；不读取 filesystem）。
        """
        return self._runtime_boundary.prepare_authorized_canary(real_promotion_execution_result)

    def prepare_canary_authorized_canary(self, request: Any) -> Any:
        """canary authorized canary 集成边界：CanaryAuthorizedCanaryRequest →
        CanaryAuthorizedCanaryResult（CanaryAuthorizedCanaryAdapter.prepare_authorization 契约，
        委托 RuntimeBoundary，复用已有 AuthorizedCanaryPreparationBoundary）。

        authorization 只是授权准备合同（CanaryAuthorizationReceipt），不是 Real Live Canary Execution。
        Controller -> RuntimeBoundary -> CanaryAuthorizedCanaryAdapter → AuthorizedCanaryPreparationBoundary
        （Controller 不直接 import canary_authorized_canary_integration 模块，避免反向/旁路依赖；
        不直接调用 authorized canary adapter；不既接 PromotionGate.promote() / IndependentVerifier.verify()；
        不创建真实 Finding / 不调用 FindingStore / 不 persist()；不既接 EvidenceBinding；
        不访问 Bounty Submission；不触碰 real Canary；不读取 filesystem / authorized_canary.json）。
        """
        return self._runtime_boundary.prepare_canary_authorized_canary(request)

    def prepare_canary_execution_plan(self, request: Any) -> Any:
        """canary execution plan 集成边界：CanaryExecutionPlanRequest → CanaryExecutionPlanResult
        （CanaryExecutionPlanAdapter.create_plan 契约，委托 RuntimeBoundary，复用 CanaryExecutionPreparationBoundary）。

        execution plan 只是执行计划合同（CanaryExecutionPlan），不是 Real Canary Execution。
        Controller -> RuntimeBoundary -> CanaryExecutionPlanAdapter → CanaryExecutionPreparationBoundary
        （Controller 不直接 import canary_execution_plan_integration 模块，避免反向/旁路依赖；
        不直接调用 execution plan adapter；不既接 PromotionGate.promote() / IndependentVerifier.verify()；
        不创建真实 Finding / 不调用 FindingStore / 不 persist()；不既接 EvidenceBinding；
        不访问 Bounty Submission；不触碰 real canary；不读取 filesystem / authorized_canary.json；不执行 Canary）。
        """
        return self._runtime_boundary.prepare_canary_execution_plan(request)

    def prepare_canary_execution_plan_receipt(self, canary_authorization_receipt: Any) -> Any:
        """canary 执行准备边界：CanaryAuthorizationReceipt → CanaryExecutionPlan
        （CanaryExecutionPreparationBoundary 契约，委托 RuntimeBoundary）。

        本阶段只生成执行计划，不执行 Canary、不访问真实目标、不提前进入 Real Canary Execution。
        Controller -> RuntimeBoundary → CanaryExecutionPreparationBoundary
        （Controller 不直接 import canary_execution_preparation 模块，避免反向/旁路依赖；
        不直接调用 execution preparation boundary；不既接 PromotionGate / IndependentVerifier 原语；
        不创建真实 Finding / 不调用 FindingStore / 不 persist()；不既接 EvidenceBinding；
        不访问 Bounty Submission；不触碰 real canary；不读取 filesystem）。
        """
        return self._runtime_boundary.prepare_canary_execution_plan_receipt(canary_authorization_receipt)

    def prepare_canary_execution(self, request: Any) -> Any:
        """canary 执行边界：CanaryExecutionRequest -> CanaryExecutionResult
        （CanaryExecutionAdapter.generate 契约，委托 RuntimeBoundary）。

        本阶段只建立 Execution Contract：只生成 CanaryExecutionResult，不进入真实 Canary 执行。
        Controller -> RuntimeBoundary -> CanaryExecutionAdapter
        （Controller 不直接 import canary_execution 模块，避免反向/旁路依赖；
        不直接调用 execution adapter；不既接 PromotionGate / IndependentVerifier 原语；
        不创建真实 Finding / 不调用 FindingStore / 不 persist()；不既接 EvidenceBinding；
        不访问 Bounty Submission；不触碰 real canary；不读取 filesystem）。
        """
        return self._runtime_boundary.prepare_canary_execution(request)

    def prepare_canary_execution_integration(self, request: Any) -> Any:
        """canary 执行集成边界：CanaryExecutionPlan -> CanaryExecutionResult
        （CanaryExecutionIntegrationAdapter.execute 契约，委托 RuntimeBoundary，Phase 11-G）。

        本阶段只建立 Execution Contract：只生成 CanaryExecutionResult，不执行真实 Canary。
        复用 CanaryExecutionAdapter（duck typing），不新建 planner/runner/scheduler/network。
        Controller -> RuntimeBoundary -> CanaryExecutionIntegrationAdapter -> CanaryExecutionAdapter
        （Controller 不直接 import canary_execution_integration 模块，避免反向/旁路依赖；
        不直接调用 execution integration adapter；不既接 PromotionGate / IndependentVerifier 原语；
        不创建真实 Finding / 不调用 FindingStore / 不 persist()；不既接 EvidenceBinding；
        不访问 Bounty Submission；不触碰 real canary；不读取 filesystem）。
        """
        return self._runtime_boundary.prepare_canary_execution_integration(request)

    def prepare_canary_runtime_execution(self, request: Any) -> Any:
        """canary 运行时执行边界：CanaryExecutionResult -> CanaryRuntimeExecutionResult
        （CanaryRuntimeExecutionAdapter.execute 契约，委托 RuntimeBoundary）。

        本阶段只建立 Runtime Contract：只生成 CanaryRuntimeExecutionResult，不进入真实 Canary 执行。
        Controller -> RuntimeBoundary -> CanaryRuntimeExecutionAdapter
        （Controller 不直接 import canary_runtime_execution 模块，避免反向/旁路依赖；
        不直接调用 runtime execution adapter；不既接 PromotionGate / IndependentVerifier 原语；
        不创建真实 Finding / 不调用 FindingStore / 不 persist()；不写入 EvidenceStore；
        不访问 Bounty Submission；不触碰 real canary；不读取 filesystem）。
        """
        return self._runtime_boundary.prepare_canary_runtime_execution(request)

    def prepare_canary_runtime_execution_integration(self, request: Any) -> Any:
        """canary 运行时执行集成边界：CanaryExecutionResult -> CanaryRuntimeExecutionResult
        （CanaryRuntimeExecutionIntegrationAdapter.execute 契约，委托 RuntimeBoundary，Phase 11-H）。

        本阶段只建立 Runtime Execution Contract：只生成 CanaryRuntimeExecutionResult，
        不进入真实运行时执行。复用 CanaryRuntimeExecutionAdapter（duck typing），
        不新建 runtime runner / scheduler / network layer。
        Controller -> RuntimeBoundary -> CanaryRuntimeExecutionIntegrationAdapter -> CanaryRuntimeExecutionAdapter
        （Controller 不直接 import canary_runtime_execution_integration 模块，避免反向/旁路依赖；
        不直接调用 runtime execution integration adapter；不既接 PromotionGate / IndependentVerifier 原语；
        不创建真实 Finding / 不调用 FindingStore / 不 persist()；不写入 EvidenceStore；
        不访问 Bounty Submission；不触碰 real canary；不读取 filesystem）。
        """
        return self._runtime_boundary.prepare_canary_runtime_execution_integration(request)

    def prepare_canary_runtime_execution_receipt_integration(self, request: Any) -> Any:
        """canary 运行时执行回执集成边界：CanaryRuntimeExecutionResult -> CanaryRuntimeExecutionReceipt
        （CanaryRuntimeExecutionReceiptIntegrationAdapter.create_receipt 契约，委托 RuntimeBoundary，Phase 11-I）。

        本阶段只建立 Receipt 凭证契约：只生成 CanaryRuntimeExecutionReceipt，
        不进入真实运行时执行。复用 CanaryRuntimeExecutionReceiptBoundary（duck typing），
        不新建 receipt 引擎 / scheduler / network layer。
        Controller -> RuntimeBoundary -> CanaryRuntimeExecutionReceiptIntegrationAdapter -> CanaryRuntimeExecutionReceiptBoundary
        （Controller 不直接 import canary_runtime_execution_receipt_integration 模块，避免反向/旁路依赖；
        不直接调用 runtime execution receipt integration adapter；不既接 PromotionGate / IndependentVerifier 原语；
        不创建真实 Finding / 不调用 FindingStore / 不 persist()；不写入 EvidenceStore；
        不访问 Bounty Submission；不触碰 real canary；不读取 filesystem）。
        """
        return self._runtime_boundary.prepare_canary_runtime_execution_receipt_integration(request)

    def prepare_canary_runtime_evidence_integration(self, request: Any) -> Any:
        """canary 运行时证据集成边界：CanaryRuntimeExecutionReceipt -> CanaryRuntimeEvidence
        （CanaryRuntimeEvidenceIntegrationAdapter.prepare_evidence 契约，委托 RuntimeBoundary，Phase 11-J）。

        本阶段只建立 Evidence Preparation Contract：将运行时回执转换为证据准备契约，
        只生成 CanaryRuntimeEvidence，不进入真实证据处理。
        Controller -> RuntimeBoundary -> CanaryRuntimeEvidenceIntegrationAdapter -> CanaryRuntimeEvidenceBoundary
        （Controller 不直接 import canary_runtime_evidence_integration 模块，避免反向/旁路依赖；
        不直接调用 runtime evidence integration adapter；不既接 PromotionGate / IndependentVerifier 原语；
        不创建真实 Finding / 不调用 FindingStore / 不 persist()；不写入 EvidenceStore；
        不访问 Bounty Submission；不触碰 real canary；不读取 filesystem）。
        """
        return self._runtime_boundary.prepare_canary_runtime_evidence_integration(request)

    def prepare_canary_runtime_evidence(self, request: Any) -> Any:
        """canary 运行时证据捕获边界：CanaryRuntimeExecutionResult -> CanaryRuntimeEvidenceRecord
        （CanaryRuntimeEvidenceCaptureBoundary.capture 契约，委托 RuntimeBoundary）。

        本阶段只建立 Evidence Capture Contract：只生成 CanaryRuntimeEvidenceRecord，不访问真实目标。
        Controller -> RuntimeBoundary -> CanaryRuntimeEvidenceCaptureBoundary
        （Controller 不直接 import canary_runtime_evidence 模块，避免反向/旁路依赖；
        不直接调用 runtime evidence boundary；不既接 PromotionGate / IndependentVerifier 原语；
        不创建真实 Finding / 不调用 FindingStore / 不 persist()；不写入 EvidenceStore；
        不访问 Bounty Submission；不触碰 real canary；不读取 filesystem）。
        """
        return self._runtime_boundary.prepare_canary_runtime_evidence(request)

    def prepare_canary_evidence_verification(self, request: Any) -> Any:
        """canary 证据验证集成边界：CanaryRuntimeEvidence -> CanaryEvidenceVerificationResult
        （CanaryEvidenceVerificationIntegrationAdapter.verify 契约，委托 RuntimeBoundary，Phase 11-K）。

        本阶段只建立 Evidence Verification Contract：把运行时证据连接到证据验证结果契约，
        只生成 CanaryEvidenceVerificationResult，不进入真实验证。
        Controller -> RuntimeBoundary -> CanaryEvidenceVerificationIntegrationAdapter -> CanaryEvidenceVerificationBoundary
        （Controller 不直接 import canary_evidence_verification_integration 模块，避免反向/旁路依赖；
        不直接调用 evidence verification integration adapter；不既接 PromotionGate / IndependentVerifier 原语；
        不创建真实 Finding / 不调用 FindingStore / 不 persist()；不写入 EvidenceStore；
        不访问 Bounty Submission；不触碰 real canary；不读取 filesystem）。
        """
        return self._runtime_boundary.prepare_canary_evidence_verification(request)

    def prepare_canary_verification_receipt(self, request: Any) -> Any:
        """canary 验证回执集成边界：CanaryEvidenceVerificationResult -> CanaryVerificationReceipt
        （CanaryVerificationReceiptIntegrationAdapter.create_receipt 契约，委托 RuntimeBoundary，Phase 11-L）。

        本阶段只建立 Verification Receipt Contract：把验证结果连接到验证回执契约，
        只生成 CanaryVerificationReceipt，不进入真实验证。
        Controller -> RuntimeBoundary -> CanaryVerificationReceiptIntegrationAdapter -> CanaryVerificationReceiptBoundary
        （Controller 不直接 import canary_verification_receipt_integration 模块，避免反向/旁路依赖；
        不直接调用 verification receipt integration adapter；不既接 PromotionGate / IndependentVerifier 原语；
        不创建真实 Finding / 不调用 FindingStore / 不 persist()；不写入 EvidenceStore；
        不访问 Bounty Submission；不触碰 real canary；不读取 filesystem）。
        """
        return self._runtime_boundary.prepare_canary_verification_receipt(request)

    def prepare_canary_submission_preparation(self, request: Any) -> Any:
        """canary 提交准备集成边界：CanaryVerificationReceipt -> CanarySubmissionPreparationResult
        （CanarySubmissionPreparationIntegrationAdapter.prepare_submission 契约，委托 RuntimeBoundary，Phase 11-M）。

        本阶段只建立 Submission Preparation Contract：把验证回执连接到提交准备契约，
        只生成 CanarySubmissionPreparationResult，不进入真实 bounty submission。
        Controller -> RuntimeBoundary -> CanarySubmissionPreparationIntegrationAdapter -> CanarySubmissionPreparationBoundary
        （Controller 不直接 import canary_submission_preparation_integration 模块，避免反向/旁路依赖；
        不直接调用 submission preparation integration adapter；不既接 PromotionGate / IndependentVerifier 原语；
        不创建真实 Finding / 不调用 FindingStore / 不 persist()；不写入 EvidenceStore；
        不访问 Bounty Submission；不触碰 real canary；不读取 filesystem）。
        """
        return self._runtime_boundary.prepare_canary_submission_preparation(request)

    def prepare_canary_submission_package(self, request: Any) -> Any:
        """canary 提交包集成边界：CanarySubmissionPreparationResult -> CanarySubmissionPackage
        （CanarySubmissionPackageIntegrationAdapter.prepare_package 契约，委托 RuntimeBoundary，Phase 11-N）。

        本阶段只建立 Submission Package Contract：把提交准备结果连接到提交包契约，
        只生成 CanarySubmissionPackage（复用既有 BountySubmissionPackage package engine），
        不进入真实 bounty submission。
        Controller -> RuntimeBoundary -> CanarySubmissionPackageIntegrationAdapter -> CanarySubmissionPackageBoundary
        （Controller 不直接 import canary_submission_package_integration 模块，避免反向/旁路依赖；
        不直接调用 submission package integration adapter；不既接 PromotionGate / IndependentVerifier 原语；
        不创建真实 Finding / 不调用 FindingStore / 不 persist()；不写入 EvidenceStore；
        不访问 Bounty Submission；不触碰 real canary；不读取 filesystem）。
        """
        return self._runtime_boundary.prepare_canary_submission_package(request)

    def prepare_canary_submission_review_handoff(self, request: Any) -> Any:
        """canary 审核交接集成边界：CanarySubmissionPackage → 人工审核交接结果
        （CanarySubmissionReviewHandoffIntegrationAdapter.review_handoff 契约，委托 RuntimeBoundary）。

        本阶段只建立 Review Handoff Contract：把既有 CanarySubmissionPackage 接入人工审核交接边界，
        只生成 CanarySubmissionReviewHandoffResult（HUMAN_REVIEW_REQUIRED / BLOCK），
        不实现真实审核平台、自动批准或外部赏金提交。
        Controller -> RuntimeBoundary -> CanarySubmissionReviewHandoffIntegrationAdapter ->
        CanarySubmissionReviewHandoffBoundary
        （Controller 不直接 import canary_submission_review_handoff_integration 模块，避免反向/旁路依赖；
        不直接调用 review handoff integration adapter；不既接 PromotionGate / IndependentVerifier 原语；
        不创建真实 Finding / 不调用 FindingStore / 不 persist()；不写入 EvidenceStore；
        不访问 Bounty Submission；不触碰 real canary；不读取 filesystem；不触网）。
        """
        return self._runtime_boundary.prepare_canary_submission_review_handoff(request)

    # --------------------------------------------------------------
    # 辅助
    # --------------------------------------------------------------
    @staticmethod
    def _coerce(value: _CoercibleState) -> CanaryState:
        if isinstance(value, CanaryState):
            return value
        try:
            return CanaryState(value)
        except ValueError as exc:
            raise IllegalTransitionError(f"Unknown canary state: {value!r}") from exc

    def __repr__(self) -> str:  # pragma: no cover - 调试辅助
        return f"CanaryController(state={self._state.value})"

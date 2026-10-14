# -*- coding: utf-8 -*-
"""
CanaryRuntimeBoundary — terminal state → Evidence Runtime Boundary 最小闭环（AT33-36）。

对齐 PHASE6-FINAL-EVIDENCE-PACKAGE-BOUNDARY.md：

    terminal state
          |
          v
    request finalize
          |
          v
    CanaryRuntimeBoundary（本模块）
          |
          v
    EvidenceFinalizer -> EvidenceBinding -> EvidenceBindingStore
          |
          v
    binding_id

职责：
  - 接收 terminal state。
  - 调用 EvidenceFinalizer 装配 FinalEvidencePackageRef。
  - 调用 EvidenceBinding 绑定 EvidenceBindingRecord。
  - 调用 EvidenceBindingStore 保存（append-only）。
  - 返回 binding_id。

依赖方向（单向向下，不新增反向依赖）：
  CanaryController -> CanaryRuntimeBoundary -> EvidenceFinalizer -> EvidenceBinding ->
  EvidenceBindingStore

本模块不 import canary_controller（避免循环依赖）；仅 import 下游证据原语。

禁止（结构性保证）：
  - 修改 finding / verdict / evidence（只读 pulling，委托既有原语）。
  - 自己计算 verifier（不触发 verifier；透传 EvidenceBindingRecord.verifier_signature）。
  - 自己生成 audit digest（透传 EvidenceFinalizer 计算的 audit_digest）。
  - 自己判定终态准入以外的逻辑（仅做 terminal-state 准入 + 委托）。
  - 触网（不 import socket/http/urllib/requests）。
  - 写授权文件（不读写 configs/local/authorized_canary.json）。
  - 执行 runner（不 import run_targeted_audit）。
  - 自动提交 bounty（仅返回 binding_id；提交由人工完成）。

终态准入：仅 {COMPLETED, FAILED, BLOCKED, STOPPED} 可 finalize；非终态（RUNNING / REQUESTED /
AUTHORIZED / VALIDATED 等）→ CanaryRuntimeBoundaryError（Fail-Closed）。
"""
from __future__ import annotations

from typing import Any, Optional

from axiom.brain.canary_execution_adapter import (
    BLOCK,
    CONTRACT_READY,
    ExecutionContractRef,
    ExecutionRequest,
    ExecutionRunnerAdapter,
)
from axiom.brain.canary_execution_receipt import (
    AUTHORIZED,
    EvidenceReceipt,
    ExecutionReceiptBuilder,
)
from axiom.brain.canary_execution_lifecycle import (  # noqa: F401
    LIFECYCLE_BLOCKED,
    LIFECYCLE_COMPLETED,
    LIFECYCLE_EXECUTING,
    LIFECYCLE_SUBMITTED,
    ExecutionLifecycleGuard,
)
from axiom.brain.canary_submission_boundary import (  # noqa: F401
    SUBMISSION_BLOCKED,
    SUBMISSION_PREPARED,
    SubmissionBoundary,
    SubmissionPackageRef,
)
from axiom.brain.canary_submission_authorization import (  # noqa: F401
    AuthorizationDecision,
    SubmissionAuthorizationGate,
)
from axiom.brain.canary_activation_gate import (  # noqa: F401
    ActivationDecision,
    CanaryActivationGate,
)
from axiom.brain.canary_controlled_execution import (  # noqa: F401
    ControlledExecutionDecision,
    ControlledExecutionGate,
)
from axiom.brain.canary_evidence_binding import EvidenceBinding
from axiom.brain.canary_evidence_binding_store import EvidenceBindingStore
from axiom.brain.canary_evidence_finalizer import EvidenceFinalizer
from axiom.brain.canary_runtime_executor import (  # noqa: F401
    RuntimeExecutionRecord,
    ControlledRuntimeExecutor,
)
from axiom.brain.canary_execution_outcome import (  # noqa: F401
    ExecutionOutcomeRecord,
    ExecutionOutcomeBuilder,
)
from axiom.brain.canary_evidence_finalization import (  # noqa: F401
    EvidenceFinalizationRecord,
    EvidenceFinalizationRequest,
    EVIDENCE_READY,
    # 证据最终化 finalizer（canary_evidence_finalization，非 canary_evidence_finalizer 的
    # 真实 EvidenceFinalizer 原语）；为避免与第 90 行真实 EvidenceFinalizer 同名 shadowing，
    # 显式别名 FinalizationFinalizer。
    EvidenceFinalizer as FinalizationFinalizer,
)
from axiom.brain.canary_evidence_commit import (  # noqa: F401
    EvidenceCommitRef,
    EvidenceCommitBoundary,
)
from axiom.brain.canary_evidence_commit_integration import (  # noqa: F401
    CanaryEvidenceCommitResult,
    CanaryEvidenceCommitAdapter,
)
from axiom.brain.canary_finding_projection import (  # noqa: F401
    FindingCandidateRef,
    FindingProjectionBoundary,
)
from axiom.brain.canary_finding_projection_integration import (  # noqa: F401
    CanaryFindingProjectionResult,
    CanaryFindingProjectionAdapter,
)
from axiom.brain.canary_finding_promotion import (  # noqa: F401
    FindingPromotionDecision,
    FindingPromotionBoundary,
)
from axiom.brain.canary_finding_promotion_integration import (  # noqa: F401
    CanaryFindingPromotionResult,
    CanaryFindingPromotionAdapter,
)
from axiom.brain.canary_finding_promotion_handoff import (  # noqa: F401
    PromotionHandoffRef,
    FindingPromotionHandoffBoundary,
)
from axiom.brain.canary_finding_promotion_handoff_integration import (  # noqa: F401
    CanaryFindingPromotionHandoffResult,
    CanaryFindingPromotionHandoffAdapter,
)
from axiom.brain.canary_promotion_readiness import (  # noqa: F401
    PromotionReadinessReceipt,
    PromotionReadinessValidator,
)
from axiom.brain.canary_promotion_readiness_integration import (  # noqa: F401
    CanaryPromotionReadinessResult,
    CanaryPromotionReadinessAdapter,
)
from axiom.brain.canary_promotion_pipeline_adapter import (  # noqa: F401
    PromotionPipelineResult,
    PromotionPipelineAdapter,
)
from axiom.brain.canary_promotion_pipeline_integration import (  # noqa: F401
    CanaryPromotionPipelineResult,
    CanaryPromotionPipelineAdapter,
)
from axiom.brain.canary_promotion_pipeline_execution import (  # noqa: F401
    EXECUTION_BLOCKED,
    PromotionPipelineExecutionResult,
    PromotionPipelineExecutionAdapter,
)
from axiom.brain.canary_promotion_pipeline_execution_integration import (  # noqa: F401
    CanaryPromotionPipelineExecutionAdapter,
    CanaryPromotionPipelineExecutionResult,
)
from axiom.brain.canary_promotion_execution_handoff import (  # noqa: F401
    PromotionExecutionReceipt,
    PromotionExecutionHandoffBoundary,
)
from axiom.brain.canary_promotion_execution_receipt_integration import (  # noqa: F401
    RECEIPT_BLOCKED,
    CanaryPromotionExecutionReceiptAdapter,
    CanaryPromotionExecutionReceiptResult,
)
from axiom.brain.canary_human_authorization import (  # noqa: F401
    HumanAuthorizationDecision,
    HumanAuthorizationBoundary,
)
from axiom.brain.canary_human_authorization_integration import (  # noqa: F401
    AUTHORIZATION_READY,
    BLOCK,
    CanaryHumanAuthorizationAdapter,
    CanaryHumanAuthorizationResult,
)
from axiom.brain.canary_real_promotion_execution import (  # noqa: F401
    RealPromotionExecutionResult,
    RealPromotionExecutionAdapter,
)
from axiom.brain.canary_real_promotion_execution_integration import (  # noqa: F401
    REAL_PROMOTION_EXECUTION_BLOCKED,
    REAL_PROMOTION_EXECUTION_READY,
    CanaryRealPromotionExecutionAdapter,
    CanaryRealPromotionExecutionResult,
)
from axiom.brain.canary_real_promotion_executor import (  # noqa: F401
    RealPromotionExecutionReceipt,
    RealPromotionExecutionExecutor,
)
from axiom.brain.canary_real_promotion_execution_receipt_integration import (  # noqa: F401
    RECEIPT_BLOCKED,
    RECEIPT_READY,
    CanaryRealPromotionExecutionReceiptAdapter,
    CanaryRealPromotionExecutionReceiptResult,
)
from axiom.brain.canary_authorized_config import (  # noqa: F401
    CANARY_AUTHORIZATION_READY,
    CanaryAuthorizationReceipt,
    AuthorizedCanaryPreparationBoundary,
)
from axiom.brain.canary_authorized_canary_integration import (  # noqa: F401
    AUTHORIZATION_BLOCKED,
    AUTHORIZATION_READY,
    CanaryAuthorizedCanaryAdapter,
    CanaryAuthorizedCanaryResult,
)
from axiom.brain.canary_execution_preparation import (  # noqa: F401
    CanaryExecutionPlan,
    CanaryExecutionPreparationBoundary,
)
from axiom.brain.canary_execution_plan_integration import (  # noqa: F401
    EXECUTION_PLAN_BLOCKED,
    EXECUTION_PLAN_READY,
    CanaryExecutionPlanAdapter,
    CanaryExecutionPlanResult,
)
from axiom.brain.canary_execution import (  # noqa: F401
    CanaryExecutionResult,
    CanaryExecutionAdapter,
)
from axiom.brain.canary_execution_integration import (  # noqa: F401
    CanaryExecutionIntegrationAdapter,
)
from axiom.brain.canary_runtime_execution import (  # noqa: F401
    CanaryRuntimeExecutionResult,
    CanaryRuntimeExecutionAdapter,
)
from axiom.brain.canary_runtime_execution_integration import (  # noqa: F401
    CanaryRuntimeExecutionIntegrationAdapter,
)
from axiom.brain.canary_runtime_execution_receipt_integration import (  # noqa: F401
    CanaryRuntimeExecutionReceiptIntegrationAdapter,
    CanaryRuntimeExecutionReceiptResult,
)
from axiom.brain.canary_runtime_execution_receipt import (  # noqa: F401
    CanaryRuntimeExecutionReceiptBoundary,
)
from axiom.brain.canary_runtime_evidence_integration import (  # noqa: F401
    CanaryRuntimeEvidenceIntegrationAdapter,
    CanaryRuntimeEvidence,
    CanaryRuntimeEvidenceBoundary,
    RUNTIME_EVIDENCE_BLOCKED,
)
from axiom.brain.canary_evidence_verification_integration import (  # noqa: F401
    CanaryEvidenceVerificationIntegrationAdapter,
    CanaryEvidenceVerificationResult,
    CanaryEvidenceVerificationBoundary,
    EVIDENCE_VERIFICATION_BLOCKED,
)
from axiom.brain.canary_verification_receipt_integration import (  # noqa: F401
    CanaryVerificationReceiptIntegrationAdapter,
    CanaryVerificationReceipt,
    CanaryVerificationReceiptBoundary,
    VERIFICATION_RECEIPT_BLOCKED,
)
from axiom.brain.canary_submission_preparation_integration import (  # noqa: F401
    CanarySubmissionPreparationIntegrationAdapter,
    CanarySubmissionPreparationResult,
    CanarySubmissionPreparationBoundary,
    SUBMISSION_PREPARATION_BLOCKED,
)
from axiom.brain.canary_submission_package_integration import (  # noqa: F401
    CanarySubmissionPackageIntegrationAdapter,
    CanarySubmissionPackageRequest,
    CanarySubmissionPackage,
    SUBMISSION_PACKAGE_BLOCKED,
)
from axiom.brain.canary_submission_review_handoff_integration import (  # noqa: F401
    CanarySubmissionReviewHandoffIntegrationAdapter,
    CanarySubmissionReviewHandoffBoundary,
    CanarySubmissionReviewHandoffResult,
    SUBMISSION_REVIEW_HANDOFF_BLOCKED,
)
from axiom.brain.canary_runtime_evidence import (  # noqa: F401
    CanaryRuntimeEvidenceRecord,
    CanaryRuntimeEvidenceCaptureBoundary,
)
from axiom.brain.canary_execution_runner_adapter import (  # noqa: F401
    ExecutionResultRef,
    ExecutionRunnerAdapter,  # AT76-85 adapter（ControlledExecutionDecision -> ExecutionResultRef）；
    # 与 AT37-40 canary_execution_adapter 的 ExecutionRunnerAdapter 同名；AT37-40 逻辑仅通过
    # duck typing（._execution_adapter.prepare）消费，不受 shadowing 影响（仅类型注解为形式）。
)

# 可 finalize 的终态结果（对齐 PHASE6-FINAL-EVIDENCE-PACKAGE-BOUNDARY.md）。
FINALIZE_ALLOWED_STATES = frozenset({"COMPLETED", "FAILED", "BLOCKED", "STOPPED"})


class CanaryRuntimeBoundaryError(Exception):
    """Runtime Boundary 错误（Fail-Closed）。"""


class CanaryRuntimeBoundary:
    """CanaryRuntimeBoundary — terminal state → Evidence Runtime Boundary 最小闭环。

    接收 terminal state，调用 EvidenceFinalizer -> EvidenceBinding -> EvidenceBindingStore，
    返回 binding_id。只读 pulling 既有证据原语；不修改 finding/verdict/evidence；
    不自己计算 verifier / 生成 audit digest；不触网 / 不写授权文件 / 不执行 runner。

    支持依赖注入（finalizer/binding/store），便于测试与替换后端。
    """

    __slots__ = (
        "_finalizer",
        "_binding",
        "_store",
        "_execution_adapter",
        "_receipt_builder",
        "_lifecycle_guard",
        "_submission_boundary",
        "_submission_gate",
        "_activation_gate",
        "_controlled_execution_gate",
        "_execution_runner_adapter",
        "_runtime_executor",
        "_execution_outcome_builder",
        "_evidence_finalizer",
        "_evidence_commit_boundary",
        "_canary_evidence_commit_adapter",
        "_finding_projection_boundary",
        "_canary_finding_projection_adapter",
        "_finding_promotion_boundary",
        "_canary_finding_promotion_adapter",
        "_finding_promotion_handoff_boundary",
        "_canary_finding_promotion_handoff_adapter",
        "_promotion_readiness_validator",
        "_canary_promotion_readiness_adapter",
        "_promotion_pipeline_adapter",
        "_canary_promotion_pipeline_adapter",
        "_promotion_pipeline_execution_adapter",
        "_canary_promotion_pipeline_execution_adapter",
        "_promotion_execution_handoff_boundary",
        "_canary_promotion_execution_receipt_adapter",
        "_human_authorization_boundary",
        "_canary_human_authorization_adapter",
        "_real_promotion_execution_adapter",
        "_canary_real_promotion_execution_adapter",
        "_real_promotion_execution_executor",
        "_canary_real_promotion_execution_receipt_adapter",
        "_authorized_canary_boundary",
        "_canary_authorized_canary_adapter",
        "_execution_preparation_boundary",
        "_canary_execution_plan_adapter",
        "_canary_execution_adapter",
        "_canary_execution_integration_adapter",
        "_canary_runtime_execution_adapter",
        "_canary_runtime_execution_integration_adapter",
        "_canary_runtime_execution_receipt_integration_adapter",
        "_canary_runtime_evidence_integration_adapter",
        "_canary_runtime_evidence_boundary",
        "_canary_evidence_verification_integration_adapter",
        "_canary_verification_receipt_integration_adapter",
        "_canary_submission_preparation_integration_adapter",
        "_canary_submission_package_integration_adapter",
        "_canary_submission_review_handoff_integration_adapter",
    )

    def __init__(
        self,
        finalizer: Optional[EvidenceFinalizer] = None,
        binding: Optional[EvidenceBinding] = None,
        store: Optional[EvidenceBindingStore] = None,
        execution_adapter: Optional[ExecutionRunnerAdapter] = None,
        receipt_builder: Optional[ExecutionReceiptBuilder] = None,
        lifecycle_guard: Optional[ExecutionLifecycleGuard] = None,
        submission_boundary: Optional[SubmissionBoundary] = None,
        submission_gate: Optional[SubmissionAuthorizationGate] = None,
        activation_gate: Optional[CanaryActivationGate] = None,
        controlled_execution_gate: Optional[ControlledExecutionGate] = None,
        execution_runner_adapter: Optional[ExecutionRunnerAdapter] = None,
        runtime_executor: Optional[ControlledRuntimeExecutor] = None,
        execution_outcome_builder: Optional[ExecutionOutcomeBuilder] = None,
        evidence_finalizer: Optional[FinalizationFinalizer] = None,
        evidence_commit_boundary: Optional[EvidenceCommitBoundary] = None,
        canary_evidence_commit_adapter: Optional[CanaryEvidenceCommitAdapter] = None,
        finding_projection_boundary: Optional[FindingProjectionBoundary] = None,
        canary_finding_projection_adapter: Optional[CanaryFindingProjectionAdapter] = None,
        finding_promotion_boundary: Optional[FindingPromotionBoundary] = None,
        canary_finding_promotion_adapter: Optional[CanaryFindingPromotionAdapter] = None,
        finding_promotion_handoff_boundary: Optional[FindingPromotionHandoffBoundary] = None,
        canary_finding_promotion_handoff_adapter: Optional[CanaryFindingPromotionHandoffAdapter] = None,
        promotion_readiness_validator: Optional[PromotionReadinessValidator] = None,
        canary_promotion_readiness_adapter: Optional[CanaryPromotionReadinessAdapter] = None,
        promotion_pipeline_adapter: Optional[PromotionPipelineAdapter] = None,
        canary_promotion_pipeline_adapter: Optional[CanaryPromotionPipelineAdapter] = None,
        promotion_pipeline_execution_adapter: Optional[PromotionPipelineExecutionAdapter] = None,
        canary_promotion_pipeline_execution_adapter: Optional[CanaryPromotionPipelineExecutionAdapter] = None,
        promotion_execution_handoff_boundary: Optional[PromotionExecutionHandoffBoundary] = None,
        canary_promotion_execution_receipt_adapter: Optional[CanaryPromotionExecutionReceiptAdapter] = None,
        human_authorization_boundary: Optional[HumanAuthorizationBoundary] = None,
        canary_human_authorization_adapter: Optional[CanaryHumanAuthorizationAdapter] = None,
        real_promotion_execution_adapter: Optional[RealPromotionExecutionAdapter] = None,
        canary_real_promotion_execution_adapter: Optional[CanaryRealPromotionExecutionAdapter] = None,
        real_promotion_execution_executor: Optional[RealPromotionExecutionExecutor] = None,
        canary_real_promotion_execution_receipt_adapter: Optional[CanaryRealPromotionExecutionReceiptAdapter] = None,
        authorized_canary_boundary: Optional[AuthorizedCanaryPreparationBoundary] = None,
        canary_authorized_canary_adapter: Optional[CanaryAuthorizedCanaryAdapter] = None,
        execution_preparation_boundary: Optional[CanaryExecutionPreparationBoundary] = None,
        canary_execution_plan_adapter: Optional[CanaryExecutionPlanAdapter] = None,
        canary_execution_adapter: Optional[CanaryExecutionAdapter] = None,
        canary_execution_integration_adapter: Optional[CanaryExecutionIntegrationAdapter] = None,
        canary_runtime_execution_adapter: Optional[CanaryRuntimeExecutionAdapter] = None,
        canary_runtime_execution_integration_adapter: Optional[
            CanaryRuntimeExecutionIntegrationAdapter
        ] = None,
        canary_runtime_execution_receipt_boundary: Optional[
            CanaryRuntimeExecutionReceiptBoundary
        ] = None,
        canary_runtime_execution_receipt_integration_adapter: Optional[
            CanaryRuntimeExecutionReceiptIntegrationAdapter
        ] = None,
        canary_runtime_evidence_boundary: Optional[CanaryRuntimeEvidenceCaptureBoundary] = None,
        canary_runtime_evidence_integration_adapter: Optional[
            CanaryRuntimeEvidenceIntegrationAdapter
        ] = None,
        canary_runtime_evidence_capability_boundary: Optional[
            CanaryRuntimeEvidenceBoundary
        ] = None,
        canary_evidence_verification_integration_adapter: Optional[
            CanaryEvidenceVerificationIntegrationAdapter
        ] = None,
        canary_evidence_verification_capability_boundary: Optional[
            CanaryEvidenceVerificationBoundary
        ] = None,
        canary_verification_receipt_integration_adapter: Optional[
            CanaryVerificationReceiptIntegrationAdapter
        ] = None,
        canary_verification_receipt_capability_boundary: Optional[
            CanaryVerificationReceiptBoundary
        ] = None,
        canary_submission_preparation_integration_adapter: Optional[
            CanarySubmissionPreparationIntegrationAdapter
        ] = None,
        canary_submission_preparation_capability_boundary: Optional[
            CanarySubmissionPreparationBoundary
        ] = None,
        canary_submission_package_integration_adapter: Optional[
            CanarySubmissionPackageIntegrationAdapter
        ] = None,
        canary_submission_package_capability_boundary: Optional[
            CanarySubmissionPackageBoundary
        ] = None,
        canary_submission_review_handoff_integration_adapter: Optional[
            CanarySubmissionReviewHandoffIntegrationAdapter
        ] = None,
        canary_submission_review_handoff_capability_boundary: Optional[
            CanarySubmissionReviewHandoffBoundary
        ] = None,
    ) -> None:
        self._finalizer = finalizer or EvidenceFinalizer()
        self._binding = binding or EvidenceBinding()
        self._store = store or EvidenceBindingStore()
        # 可选 execution adapter（执行 Runner 调用边界）；缺省 None -> prepare_execution Fail-Closed Block。
        self._execution_adapter = execution_adapter
        # 可选 receipt builder（ExecutionContractRef -> AuthorizationBinding -> EvidenceReceipt）；
        # 缺省 ExecutionReceiptBuilder()。
        self._receipt_builder = receipt_builder or ExecutionReceiptBuilder()
        # 可选 lifecycle guard（仅正向、不可回退的执行生命周期转移）；缺省 ExecutionLifecycleGuard()。
        self._lifecycle_guard = lifecycle_guard or ExecutionLifecycleGuard()
        # 可选 submission boundary（ExecutionReceipt -> SubmissionPackageRef，仅建立 contract/ref）；
        # 缺省 SubmissionBoundary()。
        self._submission_boundary = submission_boundary or SubmissionBoundary()
        # 可选 submission authorization gate（SubmissionPackageRef + human authorization ->
        # AuthorizationDecision，Human Authorization Boundary）；缺省 None -> authorize_submission
        # Fail-Closed Block。
        self._submission_gate = submission_gate
        # 可选 activation gate（activation readiness 裁决，只建立 activation decision boundary；
        # 不进入真实 Canary 执行）；缺省 None -> evaluate_activation Fail-Closed Block。
        self._activation_gate = activation_gate
        # 可选 controlled execution gate（execution policy 裁决，只建立 Runner 接口契约；
        # 不实现真实 Runner）；缺省 None -> evaluate_execution_policy Fail-Closed Block。
        self._controlled_execution_gate = controlled_execution_gate
        # 可选 execution runner adapter（ControlledExecutionDecision -> ExecutionResultRef，
        # 只建 Runner Adapter 契约，不实现真实 Runner）；缺省 None -> prepare_execution_result
        # Fail-Closed Block。
        self._execution_runner_adapter = execution_runner_adapter
        # 可选 runtime executor（运行时执行骨架：request -> RuntimeExecutionRecord；
        # 只建骨架，不连接真实目标 / 不实现真实 Runner）；缺省 None -> prepare_runtime_execution
        # Fail-Closed Block。
        self._runtime_executor = runtime_executor
        # 可选 execution outcome builder（RuntimeExecutionRecord -> ExecutionOutcomeRecord，
        # 只建执行结果边界，不连接真实 Runner / 不生成 Finding / 不调用 EvidenceFinalizer）；
        # 缺省 None -> prepare_execution_outcome Fail-Closed Block。
        self._execution_outcome_builder = execution_outcome_builder
        # 可选 evidence finalizer（ExecutionOutcomeRecord → EvidenceFinalizationRecord，
        # 只建证据最终化边界，不修改既有 evidence binding/finalizer 原语；不生成 Finding；
        # 不提交 bounty；不触网 / 不读取 configs/local）；缺省 None -> finalize_evidence
        # Fail-Closed Block。
        self._evidence_finalizer = evidence_finalizer
        # 可选 evidence commit boundary（EvidenceFinalizationRecord → EvidenceCommitRef，
        # 只建 commit contract/ref，不写入真实 EvidenceStore / 不写 filesystem / 不生成 Finding；
        # 不提交 bounty；不触发真实 Canary）；缺省 None -> prepare_evidence_commit
        # Fail-Closed Block。
        self._evidence_commit_boundary = evidence_commit_boundary
        self._canary_evidence_commit_adapter = canary_evidence_commit_adapter
        # 可选 finding projection boundary（EvidenceCommitRef → FindingCandidateRef，
        # 只建投影引用（Candidate != Finding），不生成正式 Finding / 不调用 FindingStore；
        # 不进入 Bounty Submission；不读取 filesystem；不触发 Live Canary；不修改 EvidenceBinding）；
        # 缺省 None -> prepare_finding_projection Fail-Closed Block。
        self._finding_projection_boundary = finding_projection_boundary
        self._canary_finding_projection_adapter = canary_finding_projection_adapter
        # 可选 finding promotion boundary（FindingCandidateRef → FindingPromotionDecision，
        # 只建 promotion 裁决（PROMOTION_READY != Finding），不创建真实 Finding / 不调用
        # FindingStore / 不既接 PromotionGate.promote()；不进入 Bounty Submission；
        # 不读取 filesystem；不触发 Live Canary；不修改 EvidenceBinding）；
        # 缺省 None -> prepare_finding_promotion Fail-Closed Block。
        self._finding_promotion_boundary = finding_promotion_boundary
        self._canary_finding_promotion_adapter = canary_finding_promotion_adapter
        # 可选 finding promotion handoff boundary（FindingPromotionDecision →
        # PromotionHandoffRef，只建交接引用（PROMOTION_READY != Finding），不既接 PromotionGate；
        # 不既接 IndependentVerifier；不创建真实 Finding / 不调用 FindingStore；不进入
        # Bounty Submission；不读取 filesystem；不触发 Live Canary；不修改 EvidenceBinding）；
        # 缺省 None -> prepare_promotion_handoff Fail-Closed Block。
        self._finding_promotion_handoff_boundary = finding_promotion_handoff_boundary
        self._canary_finding_promotion_handoff_adapter = canary_finding_promotion_handoff_adapter
        # 可选 promotion readiness validator（PromotionHandoffRef → PromotionReadinessReceipt，
        # 只建就绪性收据（PROMOTION_READY != Finding），不既接 PromotionGate / IndependentVerifier；
        # 不创建真实 Finding / 不调用 FindingStore；不既接 EvidenceBinding；不进入 Bounty
        # Submission；不读取 filesystem；不触发 real canary）；缺省 None -> prepare_promotion_readiness
        # Fail-Closed Block。
        self._promotion_readiness_validator = promotion_readiness_validator
        self._canary_promotion_readiness_adapter = canary_promotion_readiness_adapter
        # 可选 existing promotion pipeline adapter（PromotionReadinessReceipt → PromotionPipelineResult，
        # 只建立连接契约（pipeline_status ∈ {PIPELINE_READY, PIPELINE_UNAVAILABLE}），不既接
        # PromotionGate / IndependentVerifier 原语、不创建真实 Finding / 不调用 FindingStore / 不
        # persist()；不既接 EvidenceBinding；不调用 bounty API；不触碰真实 Canary；不读取 filesystem）；
        # 可选 existing promotion pipeline adapter（PromotionReadinessReceipt → PromotionPipelineResult，
        # 只建立连接契约（pipeline_status ∈ {PIPELINE_READY, PIPELINE_UNAVAILABLE}），不既接
        # PromotionGate / IndependentVerifier 原语、不创建真实 Finding / 不调用 FindingStore / 不
        # persist()；不既接 EvidenceBinding；不调用 bounty API；不触碰真实 Canary；不读取 filesystem）；
        # 缺省 None -> prepare_promotion_pipeline Fail-Closed Block。
        self._promotion_pipeline_adapter = promotion_pipeline_adapter
        self._canary_promotion_pipeline_adapter = canary_promotion_pipeline_adapter
        # 可选 promotion pipeline execution adapter（PromotionPipelineResult → PromotionPipelineExecutionResult，
        # 受控执行调用边界（execution_status ∈ {EXECUTION_ALLOWED, BLOCK}），只判断执行是否允许、不执行真实
        # 晋级、不既接 PromotionGate / IndependentVerifier 原语、不创建真实 Finding / 不调用 FindingStore / 不
        # persist()；不既接 EvidenceBinding；不提交 bounty；不触碰真实 Canary；不读取 filesystem）；
        # 可选 promotion pipeline execution adapter（PromotionPipelineResult → PromotionPipelineExecutionResult，
        # 受控执行调用边界（execution_status ∈ {EXECUTION_ALLOWED, BLOCK}），只判断执行是否允许、不执行真实
        # 晋级、不既接 PromotionGate / IndependentVerifier 原语、不创建真实 Finding / 不调用 FindingStore / 不
        # persist()；不既接 EvidenceBinding；不提交 bounty；不触碰真实 Canary；不读取 filesystem）；
        # 缺省 None -> prepare_promotion_pipeline_execution Fail-Closed Block。
        self._promotion_pipeline_execution_adapter = promotion_pipeline_execution_adapter
        self._canary_promotion_pipeline_execution_adapter = canary_promotion_pipeline_execution_adapter
        # 可选 promotion execution handoff boundary（PromotionPipelineExecutionResult → PromotionExecutionReceipt，
        # 只建立进入执行阶段前的 receipt contract（handoff_status ∈ {HANDOFF_READY, BLOCK}），不执行真实晋级、
        # 不既接 PromotionGate / IndependentVerifier 原语、不创建真实 Finding / 不调用 FindingStore / 不 persist()；
        # 不既接 EvidenceBinding；不提交 bounty；不访问真实目标；不触碰真实 Canary；不读取 filesystem）；
        # 可选 promotion execution handoff boundary（PromotionPipelineExecutionResult → PromotionExecutionReceipt，
        # 只建立进入执行阶段前的 receipt contract（handoff_status ∈ {HANDOFF_READY, BLOCK}），不执行真实晋级、
        # 不既接 PromotionGate / IndependentVerifier 原语、不创建真实 Finding / 不调用 FindingStore / 不 persist()；
        # 不既接 EvidenceBinding；不提交 bounty；不访问真实目标；不触碰真实 Canary；不读取 filesystem）；
        # 缺省 None -> prepare_promotion_execution_handoff Fail-Closed Block。
        self._promotion_execution_handoff_boundary = promotion_execution_handoff_boundary
        self._canary_promotion_execution_receipt_adapter = canary_promotion_execution_receipt_adapter
        # 可选 human authorization boundary（PromotionExecutionReceipt → HumanAuthorizationDecision，
        # 人工授权边界（status ∈ {AUTHORIZATION_GRANTED, AUTHORIZATION_BLOCKED, BLOCK}），只判断是否已获人工授权、
        # 不执行真实晋级、不既接 PromotionGate / IndependentVerifier 原语、不创建真实 Finding / 不调用 FindingStore / 不
        # persist()；不既接 EvidenceBinding；不提交 bounty；不访问真实目标；不触碰真实 Canary；不读取 filesystem；
        # 人工授权为显式信号（authorized 默认 False，fail-closed；禁止自动授权 / 默认 allow / 绕人工确认）；
        # 缺省 None -> prepare_human_authorization Fail-Closed Block。
        self._human_authorization_boundary = human_authorization_boundary
        self._canary_human_authorization_adapter = canary_human_authorization_adapter
        # 可选 real promotion execution adapter（HumanAuthorizationDecision → RealPromotionExecutionResult，
        # 真实晋级连接边界（execution_status ∈ {PROMOTION_EXECUTION_READY, BLOCK}），只检查是否允许进入现有
        # PromotionGate 的真实晋级执行、不执行真实晋级、不既接 PromotionGate / IndependentVerifier 原语、
        # 不创建真实 Finding / 不调用 FindingStore / 不 persist()；不既接 EvidenceBinding；不调用 bounty API；
        # 不访问真实目标；不触碰真实 Canary；不读取 filesystem；PromotionGate 仅通过依赖注入引用；
        # 可选 real promotion execution adapter（HumanAuthorizationDecision → RealPromotionExecutionResult，
        # 真实晋级连接边界（execution_status ∈ {PROMOTION_EXECUTION_READY, BLOCK}），只检查是否允许进入现有
        # PromotionGate 的真实晋级执行、不执行真实晋级、不既接 PromotionGate / IndependentVerifier 原语、
        # 不创建真实 Finding / 不调用 FindingStore / 不 persist()；不既接 EvidenceBinding；不调用 bounty API；
        # 不访问真实目标；不触碰真实 Canary；不读取 filesystem；PromotionGate 仅通过依赖注入引用；
        # 缺省 None -> prepare_real_promotion_execution Fail-Closed Block。
        self._real_promotion_execution_adapter = real_promotion_execution_adapter
        self._canary_real_promotion_execution_adapter = canary_real_promotion_execution_adapter
        # 可选 real promotion execution executor（HumanAuthorizationDecision → RealPromotionExecutionReceipt，
        # 真实执行调用边界（execution_status ∈ {EXECUTION_ACCEPTED, BLOCK}），仅调用现有 PromotionGate.promote()
        # （唯一 Finding 晋级入口）、不复制 gate 逻辑、不直接创建 Finding / 不 persist() / 不访问 FindingStore；
        # 不既接 IndependentVerifier / findings / EvidenceBinding；不访问 Bounty Submission；不触碰 Live Canary；
        # 不读取 filesystem；PromotionGate 仅通过依赖注入引用；
        # 缺省 None -> prepare_real_promotion_execution Fail-Closed Block。
        self._real_promotion_execution_executor = real_promotion_execution_executor
        self._canary_real_promotion_execution_receipt_adapter = canary_real_promotion_execution_receipt_adapter
        self._authorized_canary_boundary = authorized_canary_boundary
        self._canary_authorized_canary_adapter = canary_authorized_canary_adapter
        self._execution_preparation_boundary = execution_preparation_boundary
        self._canary_execution_plan_adapter = canary_execution_plan_adapter
        self._canary_execution_adapter = canary_execution_adapter
        if canary_execution_integration_adapter is not None:
            self._canary_execution_integration_adapter = canary_execution_integration_adapter
        elif canary_execution_adapter is not None:
            # 复用已有 CanaryExecutionAdapter（Phase 9-D）构建执行集成边界。
            self._canary_execution_integration_adapter = CanaryExecutionIntegrationAdapter(
                canary_execution_adapter=canary_execution_adapter
            )
        else:
            self._canary_execution_integration_adapter = None
        self._canary_runtime_execution_adapter = canary_runtime_execution_adapter
        if canary_runtime_execution_integration_adapter is not None:
            self._canary_runtime_execution_integration_adapter = (
                canary_runtime_execution_integration_adapter
            )
        elif canary_runtime_execution_adapter is not None:
            # 复用已有 CanaryRuntimeExecutionAdapter（Phase 9-E）构建运行时执行集成边界。
            self._canary_runtime_execution_integration_adapter = (
                CanaryRuntimeExecutionIntegrationAdapter(
                    canary_runtime_execution_adapter=canary_runtime_execution_adapter
                )
            )
        else:
            self._canary_runtime_execution_integration_adapter = None
        if canary_runtime_execution_receipt_integration_adapter is not None:
            self._canary_runtime_execution_receipt_integration_adapter = (
                canary_runtime_execution_receipt_integration_adapter
            )
        elif canary_runtime_execution_receipt_boundary is not None:
            # 复用已有 CanaryRuntimeExecutionReceiptBoundary（Phase 11-I）构建运行时执行回执集成边界。
            self._canary_runtime_execution_receipt_integration_adapter = (
                CanaryRuntimeExecutionReceiptIntegrationAdapter(
                    canary_runtime_execution_receipt_boundary=canary_runtime_execution_receipt_boundary
                )
            )
        else:
            self._canary_runtime_execution_receipt_integration_adapter = None
        if canary_runtime_evidence_integration_adapter is not None:
            self._canary_runtime_evidence_integration_adapter = (
                canary_runtime_evidence_integration_adapter
            )
        elif canary_runtime_evidence_capability_boundary is not None:
            # 复用已有 CanaryRuntimeEvidenceBoundary（Phase 11-J）构建运行时证据集成边界。
            self._canary_runtime_evidence_integration_adapter = (
                CanaryRuntimeEvidenceIntegrationAdapter(
                    canary_runtime_evidence_capability_boundary=canary_runtime_evidence_capability_boundary
                )
            )
        else:
            self._canary_runtime_evidence_integration_adapter = None
        self._canary_runtime_evidence_boundary = canary_runtime_evidence_boundary
        if canary_evidence_verification_integration_adapter is not None:
            self._canary_evidence_verification_integration_adapter = (
                canary_evidence_verification_integration_adapter
            )
        elif canary_evidence_verification_capability_boundary is not None:
            # 复用已有 CanaryEvidenceVerificationBoundary（Phase 11-K）构建证据验证集成边界。
            self._canary_evidence_verification_integration_adapter = (
                CanaryEvidenceVerificationIntegrationAdapter(
                    canary_evidence_verification_capability_boundary=canary_evidence_verification_capability_boundary
                )
            )
        else:
            self._canary_evidence_verification_integration_adapter = None
        if canary_verification_receipt_integration_adapter is not None:
            self._canary_verification_receipt_integration_adapter = (
                canary_verification_receipt_integration_adapter
            )
        elif canary_verification_receipt_capability_boundary is not None:
            # 复用已有 CanaryVerificationReceiptBoundary（Phase 11-L）构建验证回执集成边界。
            self._canary_verification_receipt_integration_adapter = (
                CanaryVerificationReceiptIntegrationAdapter(
                    canary_verification_receipt_capability_boundary=canary_verification_receipt_capability_boundary
                )
            )
        else:
            self._canary_verification_receipt_integration_adapter = None
        if canary_submission_preparation_integration_adapter is not None:
            self._canary_submission_preparation_integration_adapter = (
                canary_submission_preparation_integration_adapter
            )
        elif canary_submission_preparation_capability_boundary is not None:
            # 复用已有 CanarySubmissionPreparationBoundary（Phase 11-M）构建提交准备集成边界。
            self._canary_submission_preparation_integration_adapter = (
                CanarySubmissionPreparationIntegrationAdapter(
                    canary_submission_preparation_capability_boundary=canary_submission_preparation_capability_boundary
                )
            )
        else:
            self._canary_submission_preparation_integration_adapter = None
        if canary_submission_package_integration_adapter is not None:
            self._canary_submission_package_integration_adapter = (
                canary_submission_package_integration_adapter
            )
        elif canary_submission_package_capability_boundary is not None:
            # 复用已有 CanarySubmissionPackageBoundary（Phase 11-N）构建提交包集成边界。
            self._canary_submission_package_integration_adapter = (
                CanarySubmissionPackageIntegrationAdapter(
                    canary_submission_package_capability_boundary=canary_submission_package_capability_boundary
                )
            )
        else:
            self._canary_submission_package_integration_adapter = None
        if canary_submission_review_handoff_integration_adapter is not None:
            self._canary_submission_review_handoff_integration_adapter = (
                canary_submission_review_handoff_integration_adapter
            )
        elif canary_submission_review_handoff_capability_boundary is not None:
            # 复用已有 CanarySubmissionReviewHandoffBoundary 构建审核交接集成边界。
            self._canary_submission_review_handoff_integration_adapter = (
                CanarySubmissionReviewHandoffIntegrationAdapter(
                    canary_submission_review_handoff_capability_boundary=canary_submission_review_handoff_capability_boundary
                )
            )
        else:
            self._canary_submission_review_handoff_integration_adapter = None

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

        Fail-Closed：
          - 非终态（terminal_state ∉ FINALIZE_ALLOWED_STATES）→ CanaryRuntimeBoundaryError。
          - EvidenceFinalizer / EvidenceBinding 拒绝（非 ALLOW）→ CanaryRuntimeBoundaryError。
        """
        # 终态准入（Fail-Closed）。
        if terminal_state not in FINALIZE_ALLOWED_STATES:
            raise CanaryRuntimeBoundaryError(
                f"non-terminal state cannot finalize: {terminal_state}"
            )

        # 1. EvidenceFinalizer 装配 FinalEvidencePackageRef（audit digest 由 finalizer 生成，本模块不自己生成）。
        package_ref = self._finalizer.finalize(
            terminal_state=terminal_state,
            audit_events=audit_events,
            execution_trace_ref=execution_trace_ref,
            finding=finding,
            execution_record=execution_record,
            endpoint=endpoint,
            target_scope=target_scope,
        )
        if getattr(package_ref, "status", "") != "ALLOW":
            raise CanaryRuntimeBoundaryError(
                f"evidence finalizer refused: {getattr(package_ref, 'reason', '')}"
            )

        # 2. EvidenceBinding 绑定（verifier signature 来自既有 verification，本模块不自己计算 verifier）。
        record = self._binding.bind(package_ref)
        if getattr(record, "status", "") != "ALLOW":
            raise CanaryRuntimeBoundaryError(
                f"evidence binding refused: {getattr(record, 'reason', '')}"
            )

        # 3. EvidenceBindingStore 保存（append-only），返回 binding_id。
        return self._store.save(record)

    def prepare_execution(self, request: Optional[ExecutionRequest]) -> ExecutionContractRef:
        """将 ExecutionRequest 转换为 ExecutionContractRef（执行 Runner 调用边界，不调用 runner）。

        依赖方向：RuntimeBoundary -> ExecutionAdapter（本模块导入 execution adapter）。
        Controller 不直接 import execution adapter（仅委托 RuntimeBoundary）。

        Fail-Closed：
          - 未配 execution_adapter -> BLOCK（reason="no execution adapter wired"）。
          - 配 adapter -> 委托 adapter.prepare(request)（adapter 内部 Fail-Closed）。
        """
        if self._execution_adapter is None:
            return ExecutionContractRef(
                contract_id="",
                target_scope="",
                approved_methods=(),
                evidence_ref=None,
                status=BLOCK,
                reason="no execution adapter wired",
            )
        return self._execution_adapter.prepare(request)

    def finalize_execution(self, request: Optional[ExecutionRequest]) -> EvidenceReceipt:
        """ExecutionRequest -> ExecutionContractRef -> AuthorizationBinding -> EvidenceReceipt。

        依赖方向：RuntimeBoundary -> ExecutionAdapter -> ExecutionReceiptBuilder。
        Controller 不直接 import receipt/adapter 模块（仅委托 RuntimeBoundary）。

        Fail-Closed：
          - 未配 execution_adapter -> EvidenceReceipt(BLOCK)。
          - contract 非 CONTRACT_READY -> EvidenceReceipt(BLOCK)。
          - authorization 失败 -> EvidenceReceipt(BLOCK)。
        """
        if self._execution_adapter is None:
            return EvidenceReceipt(
                receipt_id="", contract_id="", authorized_reference="", status=BLOCK,
                reason="no execution adapter wired",
            )
        contract = self._execution_adapter.prepare(request)
        if getattr(contract, "status", "") != CONTRACT_READY:
            return EvidenceReceipt(
                receipt_id="", contract_id="", authorized_reference="", status=BLOCK,
                reason=f"contract not ready: {getattr(contract, 'status', '')}",
            )
        authorization = self._receipt_builder.bind_authorization(contract, request.authorized_context)
        if getattr(authorization, "status", "") != AUTHORIZED:
            return EvidenceReceipt(
                receipt_id="", contract_id="", authorized_reference="", status=BLOCK,
                reason=f"authorization failed: {getattr(authorization, 'reason', '')}",
            )
        return self._receipt_builder.receipt(authorization)

    def submit_execution(self, request: Optional[ExecutionRequest]) -> SubmissionPackageRef:
        """ExecutionRequest -> Lifecycle -> finalize_execution -> SubmissionPackageRef。

        依赖方向：RuntimeBoundary -> ExecutionLifecycleGuard / ExecutionAdapter /
        ExecutionReceiptBuilder / SubmissionBoundary。
        Controller 不直接 import lifecycle/submission 模块（仅委托 RuntimeBoundary；不直接调用 Runner）。

        闭环：STARTED -> EXECUTING -> [finalize_execution] -> COMPLETED -> [submission] -> SUBMITTED。

        Fail-Closed：
          - 未配 execution_adapter -> SubmissionPackageRef(BLOCK)。
          - receipt 未就绪 / submission 失败 -> Lifecycle 转 BLOCKED + SubmissionPackageRef(BLOCK)。
        """
        if self._execution_adapter is None:
            return self._submission_block("no execution adapter wired")
        # STARTED -> EXECUTING
        lifecycle = self._lifecycle_guard.create(request)
        lifecycle = self._lifecycle_guard.transition(lifecycle, LIFECYCLE_EXECUTING)
        # finalize -> receipt
        receipt = self.finalize_execution(request)
        if getattr(receipt, "status", "") != "RECEIPT_READY":
            self._lifecycle_guard.transition(lifecycle, LIFECYCLE_BLOCKED)
            return self._submission_block(f"receipt not ready: {getattr(receipt, 'reason', '')}")
        # EXECUTING -> COMPLETED
        lifecycle = self._lifecycle_guard.transition(lifecycle, LIFECYCLE_COMPLETED)
        # submission (仅建立 contract/ref，不调用外部平台)
        submission = self._submission_boundary.prepare(receipt, request.target_scope)
        if getattr(submission, "status", "") != SUBMISSION_PREPARED:
            self._lifecycle_guard.transition(lifecycle, LIFECYCLE_BLOCKED)
            return self._submission_block(f"submission failed: {getattr(submission, 'reason', '')}")
        # COMPLETED -> SUBMITTED
        self._lifecycle_guard.transition(lifecycle, LIFECYCLE_SUBMITTED)
        return submission

    def _submission_block(self, reason: str) -> SubmissionPackageRef:
        """Fail-Closed：构造一个 BLOCK submission package ref。"""
        return SubmissionPackageRef(
            submission_id="",
            receipt_id="",
            contract_id="",
            target_scope="",
            authorized_reference="",
            platform_ref=None,
            status=SUBMISSION_BLOCKED,
            reason=reason,
        )

    def authorize_submission(
        self,
        submission_package_ref: Any,
        human_authorization_record: Any,
    ) -> AuthorizationDecision:
        """SubmissionPackageRef + human authorization record -> AuthorizationDecision。

        依赖方向：RuntimeBoundary -> SubmissionAuthorizationGate。
        Controller 不直接 import canary_submission_authorization 模块（仅委托 RuntimeBoundary；
        不直接调用 AuthorizationGate）。

        Fail-Closed：
          - 未配 submission_gate -> AuthorizationDecision(BLOCK)。
          - submission_package_ref 缺失 / human record 缺失 / 非 APPROVED -> BLOCK。
        """
        if self._submission_gate is None:
            return self._authorization_block("no submission authorization gate wired")
        return self._submission_gate.authorize(submission_package_ref, human_authorization_record)

    def _authorization_block(self, reason: str) -> AuthorizationDecision:
        """Fail-Closed：构造一个 BLOCK 授权裁决。"""
        return AuthorizationDecision(
            authorized=False,
            authorized_by="",
            authorized_at="",
            reason=reason,
            status="BLOCK",
        )

    def evaluate_activation(
        self,
        submission_authorization: Any,
        evidence_binding: Any,
        execution_contract: Any,
    ) -> ActivationDecision:
        """Live Canary 激活就绪裁决：submission_authorization + evidence_binding + execution_contract
        -> ActivationDecision。

        依赖方向：RuntimeBoundary -> CanaryActivationGate。
        Controller 不直接 import canary_activation_gate 模块（仅委托 RuntimeBoundary；
        不直接调用 ActivationGate；不进入真实 Canary 执行）。

        Fail-Closed：
          - 未配 activation_gate -> ActivationDecision(BLOCK)。
          - 缺 submission authorization / evidence binding / execution contract / authorization
            != ALLOW -> BLOCK。
        """
        if self._activation_gate is None:
            return self._activation_block("no activation gate wired")
        return self._activation_gate.activate(
            submission_authorization, evidence_binding, execution_contract,
        )

    def _activation_block(self, reason: str) -> ActivationDecision:
        """Fail-Closed：构造一个 BLOCK 激活裁决。"""
        return ActivationDecision(
            status="BLOCK",
            reason=reason,
            authorization_ref=None,
            submission_ref=None,
            evidence_binding_id=None,
        )

    def evaluate_execution_policy(self, request: Any) -> ControlledExecutionDecision:
        """执行策略裁决：execution contract + activation decision + policy -> ControlledExecutionDecision。

        依赖方向：RuntimeBoundary -> ControlledExecutionGate。
        Controller 不直接 import canary_controlled_execution 模块（仅委托 RuntimeBoundary；
        不直接调用 ControlledExecutionGate；不实现真实 Runner；不进入真实执行）。

        Fail-Closed：
          - 未配 controlled_execution_gate -> ControlledExecutionDecision(BLOCK)。
          - 缺 activation decision / activation != ALLOW / 缺 execution contract / policy
            不匹配 -> BLOCK。
        """
        if self._controlled_execution_gate is None:
            return self._controlled_execution_block("no controlled execution gate wired")
        return self._controlled_execution_gate.evaluate(request)

    def _controlled_execution_block(self, reason: str) -> ControlledExecutionDecision:
        """Fail-Closed：构造一个 BLOCK 执行策略裁决。"""
        return ControlledExecutionDecision(
            status="BLOCK",
            reason=reason,
            authorization_ref=None,
            activation_ref=None,
            target_scope=None,
        )

    def prepare_execution_result(self, execution_decision: Any) -> ExecutionResultRef:
        """执行结果引用：ControlledExecutionDecision -> ExecutionResultRef（Runner Adapter 契约）。

        依赖方向：RuntimeBoundary -> ExecutionRunnerAdapter。
        Controller 不直接 import canary_execution_runner_adapter 模块（仅委托 RuntimeBoundary；
        不直接调用 Runner；不实现真实 Runner；不进入真实执行）。

        Fail-Closed：
          - 未配 execution_runner_adapter -> ExecutionResultRef(BLOCK)。
          - 缺 execution decision / decision != ALLOW -> BLOCK。
        """
        if self._execution_runner_adapter is None:
            return self._execution_result_block("no execution runner adapter wired")
        return self._execution_runner_adapter.prepare(execution_decision)

    def _execution_result_block(self, reason: str) -> ExecutionResultRef:
        """Fail-Closed：构造一个 BLOCK 执行结果引用。"""
        return ExecutionResultRef(
            result_id="",
            execution_contract_ref="",
            execution_policy_ref="",
            status="BLOCK",
            reason=reason,
        )

    def prepare_runtime_execution(self, request: Any) -> RuntimeExecutionRecord:
        """运行时执行骨架：request -> RuntimeExecutionRecord（ControlledRuntimeExecutor 契约）。

        依赖方向：RuntimeBoundary -> ControlledRuntimeExecutor。
        Controller 不直接 import canary_runtime_executor 模块（仅委托 RuntimeBoundary；
        不直接调用 executor；不实现真实 Runner；不连接真实目标 / 不触网 / 不扫描）。

        Fail-Closed：
          - 未配 runtime_executor -> RuntimeExecutionRecord(BLOCK)。
          - 缺 authorization / 缺 execution contract -> BLOCK。
        """
        if self._runtime_executor is None:
            return self._runtime_execution_block("no runtime executor wired")
        return self._runtime_executor.prepare(request)

    def _runtime_execution_block(self, reason: str) -> RuntimeExecutionRecord:
        """Fail-Closed：构造一个 BLOCK 运行时执行记录。"""
        return RuntimeExecutionRecord(
            execution_id="",
            status="BLOCK",
            started_at="",
            finished_at="",
            result_ref=None,
            receipt_ref=None,
        )

    def prepare_execution_outcome(self, runtime_execution_record: Any) -> ExecutionOutcomeRecord:
        """执行结果记录：RuntimeExecutionRecord -> ExecutionOutcomeRecord（ExecutionOutcomeBuilder 契约）。

        依赖方向：RuntimeBoundary -> ExecutionOutcomeBuilder。
        Controller 不直接 import canary_execution_outcome 模块（仅委托 RuntimeBoundary；
        不直接调用 builder；不实现真实 Runner；不生成 Finding；不调用 EvidenceFinalizer；
        不触网 / 不读取 configs/local / 不修改 evidence）。

        Fail-Closed：
          - 未配 execution_outcome_builder -> ExecutionOutcomeRecord(BLOCK)。
          - 缺 runtime record / status != EXECUTION_READY / execution_id 缺失 → BLOCK。
        """
        if self._execution_outcome_builder is None:
            return self._execution_outcome_block("no execution outcome builder wired")
        return self._execution_outcome_builder.build(runtime_execution_record)

    def _execution_outcome_block(self, reason: str) -> ExecutionOutcomeRecord:
        """Fail-Closed：构造一个 BLOCK 执行结果记录。"""
        return ExecutionOutcomeRecord(
            execution_id="",
            execution_status="",
            target_scope="",
            observations_ref=None,
            evidence_ref=None,
            created_at="",
            status="BLOCK",
            reason=reason,
        )

    def finalize_evidence(self, execution_outcome: Any) -> EvidenceFinalizationRecord:
        """证据最终化：ExecutionOutcomeRecord → EvidenceFinalizationRecord（EvidenceFinalizer 契约）。

        依赖方向：RuntimeBoundary → EvidenceFinalizer。
        Controller 不直接 import canary_evidence_finalization 模块（仅委托 RuntimeBoundary；
        不直接调用 finalizer；不生成 Finding；不提交 bounty；不触网 / 不读取 configs/local；
        不修改既有 evidence binding/finalizer 原语）。

        Fail-Closed：
          - 未配 evidence_finalizer → EvidenceFinalizationRecord(BLOCK)。
          - 缺 outcome / status != OUTCOME_READY / execution_id 缺失 → BLOCK。
        """
        if self._evidence_finalizer is None:
            return self._evidence_finalization_block("no evidence finalizer wired")
        return self._evidence_finalizer.finalize(execution_outcome)

    def _evidence_finalization_block(self, reason: str) -> EvidenceFinalizationRecord:
        """Fail-Closed：构造一个 BLOCK 证据最终化记录。"""
        return EvidenceFinalizationRecord(
            execution_id="",
            evidence_anchor="",
            status="BLOCK",
            reason=reason,
            created_at="",
            outcome_id=None,
        )

    def prepare_evidence_commit(self, finalization_record: Any) -> EvidenceCommitRef:
        """证据 commit：EvidenceFinalizationRecord → EvidenceCommitRef（EvidenceCommitBoundary 契约）。

        commit 只是 contract 状态，不是实际 evidence 写入。
        依赖方向：RuntimeBoundary → EvidenceCommitBoundary。
        Controller 不直接 import canary_evidence_commit 模块（仅委托 RuntimeBoundary；
        不直接调用 commit boundary；不写入真实 EvidenceStore / 不写 filesystem / 不生成 Finding；
        不提交 bounty；不触发真实 Canary）。

        Fail-Closed：
          - 未配 evidence_commit_boundary → EvidenceCommitRef(BLOCK)。
          - 缺 finalization_record / status != EVIDENCE_READY / execution_id 缺失 → BLOCK。
        """
        if self._evidence_commit_boundary is None:
            return self._evidence_commit_block("no evidence commit boundary wired")
        return self._evidence_commit_boundary.commit(finalization_record)

    def prepare_canary_evidence_commit(self, request: Any) -> CanaryEvidenceCommitResult:
        """canary 证据 commit 集成边界：CanaryRuntimeEvidenceRecord -> CanaryEvidenceCommitResult
        （CanaryEvidenceCommitAdapter.commit 契约，复用已有 EvidenceCommitBoundary）。

        本阶段只连接已有 EvidenceCommitBoundary：不新增 EvidenceStore / 不新增 Evidence Kernel /
        不调用真实 EvidenceStore.write()。
        依赖方向：RuntimeBoundary -> CanaryEvidenceCommitAdapter -> EvidenceCommitBoundary。
        Controller 不直接 import canary_evidence_commit_integration 模块（仅委托 RuntimeBoundary；
        不直接调用 canary evidence commit adapter；不既接 PromotionGate / IndependentVerifier 原语；
        不创建真实 Finding / 不调用 FindingStore / 不 persist()；不写入 EvidenceStore；
        不访问 Bounty Submission；不触碰 real canary；不读取 filesystem）。

        Fail-Closed：
          - 未配 canary_evidence_commit_adapter → CanaryEvidenceCommitResult(BLOCK)。
          - request 缺失 / runtime_evidence_record 缺失 / capture_status 未就绪 /
            evidence_reference 缺失 → BLOCK。
        """
        if self._canary_evidence_commit_adapter is None:
            return self._canary_evidence_commit_block("no canary evidence commit adapter wired")
        return self._canary_evidence_commit_adapter.commit(request)

    def _canary_evidence_commit_block(self, reason: str) -> CanaryEvidenceCommitResult:
        """Fail-Closed：构造一个 BLOCK 证据 commit 结果。"""
        return CanaryEvidenceCommitResult(
            commit_status="BLOCK",
            evidence_commit_ref=None,
            reason=reason,
        )

    def _evidence_commit_block(self, reason: str) -> EvidenceCommitRef:
        """Fail-Closed：构造一个 BLOCK commit 引用。"""
        return EvidenceCommitRef(
            commit_id="",
            evidence_ref="",
            status="BLOCK",
            reason=reason,
        )

    def prepare_finding_projection(self, commit_ref: Any) -> FindingCandidateRef:
        """finding 投影：EvidenceCommitRef → FindingCandidateRef（FindingProjectionBoundary 契约）。

        Candidate != Finding：只产生投影引用，不生成正式 Finding。
        依赖方向：RuntimeBoundary → FindingProjectionBoundary。
        Controller 不直接 import canary_finding_projection 模块（仅委托 RuntimeBoundary；
        不直接调用 projection boundary；不生成正式 Finding / 不调用 FindingStore / 不 persist()；
        不进入 Bounty Submission；不读取 filesystem；不触发 Live Canary；不修改 EvidenceBinding）。

        Fail-Closed：
          - 未配 finding_projection_boundary → FindingCandidateRef(BLOCK)。
          - 缺 commit_ref / status != COMMIT_READY / execution_id 缺失 → BLOCK。
        """
        if self._finding_projection_boundary is None:
            return self._finding_projection_block("no finding projection boundary wired")
        return self._finding_projection_boundary.project(commit_ref)

    def prepare_canary_finding_projection(self, request: Any) -> CanaryFindingProjectionResult:
        """canary finding 投影集成边界：CanaryEvidenceCommitResult -> CanaryFindingProjectionResult
        （CanaryFindingProjectionAdapter.project 契约，复用已有 FindingProjectionBoundary）。

        Candidate != Finding：只产生投影引用，不生成正式 Finding。
        本阶段只连接已有 FindingProjectionBoundary：不新建 Finding model / 不直接 Finding() / 不直接 FindingStore。
        依赖方向：RuntimeBoundary -> CanaryFindingProjectionAdapter -> FindingProjectionBoundary。
        Controller 不直接 import canary_finding_projection_integration 模块（仅委托 RuntimeBoundary；
        不直接调用 projection boundary；不生成正式 Finding / 不调用 FindingStore / 不 persist()；
        不进入 Bounty Submission；不读取 filesystem；不触发 Live Canary；不修改 EvidenceBinding）。

        Fail-Closed：
          - 未配 canary_finding_projection_adapter → CanaryFindingProjectionResult(BLOCK)。
          - request 缺失 / evidence_commit_result 缺失 / commit_status 未就绪 / evidence_commit_ref 缺失 → BLOCK。
        """
        if self._canary_finding_projection_adapter is None:
            return self._canary_finding_projection_block("no canary finding projection adapter wired")
        return self._canary_finding_projection_adapter.project(request)

    def _canary_finding_projection_block(self, reason: str) -> CanaryFindingProjectionResult:
        """Fail-Closed：构造一个 BLOCK finding 投影结果。"""
        return CanaryFindingProjectionResult(
            projection_status="BLOCK",
            finding_candidate_ref=None,
            reason=reason,
        )

    def _finding_projection_block(self, reason: str) -> FindingCandidateRef:
        """Fail-Closed：构造一个 BLOCK 候选引用。"""
        return FindingCandidateRef(
            candidate_id="",
            evidence_ref="",
            execution_id="",
            status="BLOCK",
            reason=reason,
        )

    def prepare_finding_promotion(self, candidate_ref: Any) -> FindingPromotionDecision:
        """finding promotion：FindingCandidateRef → FindingPromotionDecision（FindingPromotionBoundary
        契约）。

        PROMOTION_READY != Finding：只产生裁决，不创建真实 Finding。
        依赖方向：RuntimeBoundary → FindingPromotionBoundary。
        Controller 不直接 import canary_finding_promotion 模块（仅委托 RuntimeBoundary；
        不直接调用 promotion boundary；不创建真实 Finding / 不调用 FindingStore / 不 persist()；
        不既接 PromotionGate.promote()；不进入 Bounty Submission；不读取 filesystem；
        不触发 Live Canary；不修改 EvidenceBinding）。

        Fail-Closed：
          - 未配 finding_promotion_boundary → FindingPromotionDecision(BLOCK)。
          - 缺 candidate_ref / status != CANDIDATE_READY / evidence_ref 缺失 → BLOCK。
        """
        if self._finding_promotion_boundary is None:
            return self._finding_promotion_block("no finding promotion boundary wired")
        return self._finding_promotion_boundary.evaluate(candidate_ref)

    def prepare_canary_finding_promotion(self, request: Any) -> CanaryFindingPromotionResult:
        """canary finding promotion 集成边界：FindingCandidateRef -> CanaryFindingPromotionResult
        （CanaryFindingPromotionAdapter.promote_candidate 契约，复用已有 FindingPromotionBoundary）。

        PROMOTION_READY != Finding：只产生裁决，不创建真实 Finding。
        本阶段只连接已有 FindingPromotionBoundary：不新建 Finding model / 不直接 Finding() / 不直接 FindingStore。
        依赖方向：RuntimeBoundary -> CanaryFindingPromotionAdapter -> FindingPromotionBoundary。
        Controller 不直接 import canary_finding_promotion_integration 模块（仅委托 RuntimeBoundary；
        不直接调用 promotion boundary；不创建真实 Finding / 不调用 FindingStore / 不 persist()；
        不既接 PromotionGate.promote()；不进入 Bounty Submission；不读取 filesystem；
        不触发 Live Canary；不修改 EvidenceBinding）。

        Fail-Closed：
          - 未配 canary_finding_promotion_adapter → CanaryFindingPromotionResult(BLOCK)。
          - request 缺失 / finding_candidate_ref 缺失 / candidate 无效 / decision 不可用 → BLOCK。
        """
        if self._canary_finding_promotion_adapter is None:
            return self._canary_finding_promotion_block("no canary finding promotion adapter wired")
        return self._canary_finding_promotion_adapter.promote_candidate(request)

    def _canary_finding_promotion_block(self, reason: str) -> CanaryFindingPromotionResult:
        """Fail-Closed：构造一个 BLOCK finding promotion 结果。"""
        return CanaryFindingPromotionResult(
            promotion_status="BLOCK",
            finding_promotion_decision=None,
            reason=reason,
        )

    def _finding_promotion_block(self, reason: str) -> FindingPromotionDecision:
        """Fail-Closed：构造一个 BLOCK promotion 裁决。"""
        return FindingPromotionDecision(
            candidate_id="",
            status="BLOCK",
            reason=reason,
            verifier_required=True,
        )

    def prepare_promotion_handoff(self, promotion_decision: Any) -> PromotionHandoffRef:
        """finding promotion 交接：FindingPromotionDecision → PromotionHandoffRef
        （FindingPromotionHandoffBoundary 契约）。

        此模块只是交接边界（handoff boundary），不实现 verifier / gate / finding creation / promotion。
        依赖方向：RuntimeBoundary → FindingPromotionHandoffBoundary。
        Controller 不直接 import canary_finding_promotion_handoff 模块（仅委托 RuntimeBoundary；
        不直接调用 handoff boundary；不既接 PromotionGate / IndependentVerifier；
        不创建真实 Finding / 不调用 FindingStore / 不 persist()；不进入 Bounty Submission；
        不读取 filesystem；不触发 Live Canary；不修改 EvidenceBinding）。

        Fail-Closed：
          - 未配 finding_promotion_handoff_boundary → PromotionHandoffRef(BLOCK)。
          - 缺 promotion_decision / status != PROMOTION_READY / candidate_id 缺失 → BLOCK。
        """
        if self._finding_promotion_handoff_boundary is None:
            return self._finding_promotion_handoff_block("no finding promotion handoff boundary wired")
        return self._finding_promotion_handoff_boundary.evaluate(promotion_decision)

    def prepare_canary_finding_promotion_handoff(self, request: Any) -> CanaryFindingPromotionHandoffResult:
        """canary finding promotion 交接集成边界：FindingPromotionDecision -> CanaryFindingPromotionHandoffResult
        （CanaryFindingPromotionHandoffAdapter.handoff 契约，复用已有 FindingPromotionHandoffBoundary）。

        handoff 只是交接引用（PromotionHandoffRef），不执行真实晋级。
        本阶段只连接已有 FindingPromotionHandoffBoundary：不新建 handoff 机制 / 不直接 Finding() / 不直接 FindingStore。
        依赖方向：RuntimeBoundary -> CanaryFindingPromotionHandoffAdapter -> FindingPromotionHandoffBoundary。
        Controller 不直接 import canary_finding_promotion_handoff_integration 模块（仅委托 RuntimeBoundary；
        不直接调用 handoff boundary；不创建真实 Finding / 不调用 FindingStore / 不 persist()；
        不既接 PromotionGate.promote()；不进入 Bounty Submission；不读取 filesystem；
        不触发 Live Canary；不修改 EvidenceBinding）。

        Fail-Closed：
          - 未配 canary_finding_promotion_handoff_adapter → CanaryFindingPromotionHandoffResult(BLOCK)。
          - request 缺失 / finding_promotion_decision 缺失 / decision 无效 / handoff boundary 不可用 → BLOCK。
        """
        if self._canary_finding_promotion_handoff_adapter is None:
            return self._canary_finding_promotion_handoff_block("no canary finding promotion handoff adapter wired")
        return self._canary_finding_promotion_handoff_adapter.handoff(request)

    def _canary_finding_promotion_handoff_block(self, reason: str) -> CanaryFindingPromotionHandoffResult:
        """Fail-Closed：构造一个 BLOCK finding promotion 交接结果。"""
        return CanaryFindingPromotionHandoffResult(
            handoff_status="BLOCK",
            promotion_handoff_ref=None,
            reason=reason,
        )

    def _finding_promotion_handoff_block(self, reason: str) -> PromotionHandoffRef:
        """Fail-Closed：构造一个 BLOCK 交接引用。"""
        return PromotionHandoffRef(
            candidate_id="",
            handoff_status="BLOCK",
            reason=reason,
        )

    def prepare_promotion_readiness(self, handoff_ref: Any) -> PromotionReadinessReceipt:
        """promotion readiness 就绪性校验：PromotionHandoffRef → PromotionReadinessReceipt
        （PromotionReadinessValidator 契约）。

        此模块只是就绪性校验边界（readiness boundary），不实现 verifier / gate / finding creation / promotion。
        依赖方向：RuntimeBoundary → PromotionReadinessValidator。
        Controller 不直接 import canary_promotion_readiness 模块（仅委托 RuntimeBoundary；
        不直接调用 readiness validator；不既接 PromotionGate / IndependentVerifier；
        不创建真实 Finding / 不调用 FindingStore / 不 persist()；不既接 EvidenceBinding；
        不进入 Bounty Submission；不读取 filesystem；不触发 real canary）。

        Fail-Closed：
          - 未配 promotion_readiness_validator → PromotionReadinessReceipt(BLOCK)。
          - 缺 handoff_ref / handoff_status != READY_FOR_EXISTING_PROMOTION_PIPELINE / candidate_id 缺失 → BLOCK。
        """
        if self._promotion_readiness_validator is None:
            return self._promotion_readiness_block("no promotion readiness validator wired")
        return self._promotion_readiness_validator.validate(handoff_ref)

    def prepare_canary_promotion_readiness(self, request: Any) -> CanaryPromotionReadinessResult:
        """canary promotion readiness 集成边界：PromotionHandoffRef -> CanaryPromotionReadinessResult
        （CanaryPromotionReadinessAdapter.evaluate 契约，复用已有 PromotionReadinessValidator）。

        readiness 只是就绪性校验（PromotionReadinessReceipt），不执行真实晋级。
        本阶段只连接已有 PromotionReadinessValidator：不新建 readiness 引擎 / 不新建 receipt 生成器 / 不新建 approval 机制。
        依赖方向：RuntimeBoundary -> CanaryPromotionReadinessAdapter -> PromotionReadinessValidator。
        Controller 不直接 import canary_promotion_readiness_integration 模块（仅委托 RuntimeBoundary；
        不直接调用 readiness boundary；不创建真实 Finding / 不调用 FindingStore / 不 persist()；
        不既接 PromotionGate.promote()；不进入 Bounty Submission；不读取 filesystem；
        不触发 real canary；不修改 EvidenceBinding）。

        Fail-Closed：
          - 未配 canary_promotion_readiness_adapter → CanaryPromotionReadinessResult(BLOCK)。
          - request 缺失 / promotion_handoff_ref 缺失 / handoff state 无效 / readiness boundary 不可用 → BLOCK。
        """
        if self._canary_promotion_readiness_adapter is None:
            return self._canary_promotion_readiness_block("no canary promotion readiness adapter wired")
        return self._canary_promotion_readiness_adapter.evaluate(request)

    def _canary_promotion_readiness_block(self, reason: str) -> CanaryPromotionReadinessResult:
        """Fail-Closed：构造一个 BLOCK promotion readiness 结果。"""
        return CanaryPromotionReadinessResult(
            readiness_status="BLOCK",
            promotion_readiness_receipt=None,
            reason=reason,
        )

    def _promotion_readiness_block(self, reason: str) -> PromotionReadinessReceipt:
        """Fail-Closed：构造一个 BLOCK 就绪性收据。"""
        return PromotionReadinessReceipt(
            candidate_id="",
            status="BLOCK",
            reason=reason,
        )

    def prepare_promotion_pipeline(self, receipt: Any) -> PromotionPipelineResult:
        """existing promotion pipeline 连接契约：PromotionReadinessReceipt → PromotionPipelineResult
        （PromotionPipelineAdapter 契约）。

        本阶段只建立连接契约，不既接 PromotionGate/IndependentVerifier 原语、不创建真实 Finding、
        不调用 bounty API、不触碰真实 Canary。
        依赖方向：RuntimeBoundary → PromotionPipelineAdapter。
        Controller 不直接 import canary_promotion_pipeline_adapter 模块（仅委托 RuntimeBoundary；
        不直接调用 pipeline adapter；不既接 PromotionGate / IndependentVerifier；
        不创建真实 Finding / 不调用 FindingStore / 不 persist()；不既接 EvidenceBinding；
        不调用 bounty API；不触碰 real canary；不读取 filesystem）。

        Fail-Closed：
          - 未配 promotion_pipeline_adapter → PromotionPipelineResult(BLOCK)。
          - 缺 receipt / status != READY_FOR_PROMOTION_PIPELINE → BLOCK。
          - promotion_gate / independent_verifier 引用缺失 → PIPELINE_UNAVAILABLE。
        """
        if self._promotion_pipeline_adapter is None:
            return self._promotion_pipeline_block("no promotion pipeline adapter wired")
        return self._promotion_pipeline_adapter.evaluate(receipt)

    def prepare_canary_promotion_pipeline(self, request: Any) -> CanaryPromotionPipelineResult:
        """canary promotion pipeline 集成边界：PromotionReadinessReceipt -> CanaryPromotionPipelineResult
        （CanaryPromotionPipelineAdapter.evaluate 契约，复用已有 PromotionPipelineAdapter）。

        pipeline 只是连接契约（PromotionPipelineResult），不执行真实晋级。
        本阶段只连接已有 PromotionPipelineAdapter：不新建 pipeline 引擎 / 不新建 result 生成器 / 不新建 approval 机制。
        依赖方向：RuntimeBoundary -> CanaryPromotionPipelineAdapter -> PromotionPipelineAdapter。
        Controller 不直接 import canary_promotion_pipeline_integration 模块（仅委托 RuntimeBoundary；
        不直接调用 pipeline boundary；不创建真实 Finding / 不调用 FindingStore / 不 persist()；
        不既接 PromotionGate.promote()；不进入 Bounty Submission；不读取 filesystem；
        不触碰真实 Canary；不修改 EvidenceBinding）。

        Fail-Closed：
          - 未配 canary_promotion_pipeline_adapter → CanaryPromotionPipelineResult(BLOCK)。
          - request 缺失 / promotion_readiness_receipt 缺失 / receipt status 无效 / pipeline adapter 依赖不可用 → BLOCK。
        """
        if self._canary_promotion_pipeline_adapter is None:
            return self._canary_promotion_pipeline_block("no canary promotion pipeline adapter wired")
        return self._canary_promotion_pipeline_adapter.evaluate(request)

    def _canary_promotion_pipeline_block(self, reason: str) -> CanaryPromotionPipelineResult:
        """Fail-Closed：构造一个 BLOCK promotion pipeline 结果。"""
        return CanaryPromotionPipelineResult(
            pipeline_status="BLOCK",
            promotion_pipeline_result=None,
            reason=reason,
        )

    def _promotion_pipeline_block(self, reason: str) -> PromotionPipelineResult:
        """Fail-Closed：构造一个 BLOCK 流水线结果。"""
        return PromotionPipelineResult(
            candidate_id="",
            pipeline_status="BLOCK",
            reason=reason,
        )

    def prepare_promotion_pipeline_execution(self, pipeline_result: Any) -> PromotionPipelineExecutionResult:
        """promotion pipeline execution 受控执行调用边界：PromotionPipelineResult →
        PromotionPipelineExecutionResult（PromotionPipelineExecutionAdapter 契约）。

        本阶段是真实晋级前的最后一个受控边界：只判断执行是否允许，不执行真实晋级。
        依赖方向：RuntimeBoundary → PromotionPipelineExecutionAdapter。
        Controller 不直接 import canary_promotion_pipeline_execution 模块（仅委托 RuntimeBoundary；
        不直接调用 execution adapter；不既接 PromotionGate / IndependentVerifier 原语；
        不创建真实 Finding / 不调用 FindingStore / 不 persist()；不既接 EvidenceBinding；
        不提交 bounty；不触碰 real canary；不读取 filesystem）。

        Fail-Closed：
          - 未配 promotion_pipeline_execution_adapter → PromotionPipelineExecutionResult(BLOCK)。
          - 缺 pipeline_result / status != PIPELINE_READY → BLOCK。
        """
        if self._promotion_pipeline_execution_adapter is None:
            return self._promotion_pipeline_execution_block("no promotion pipeline execution adapter wired")
        return self._promotion_pipeline_execution_adapter.evaluate(pipeline_result)

    def prepare_canary_promotion_pipeline_execution(
        self, request: Any
    ) -> CanaryPromotionPipelineExecutionResult:
        """canary promotion pipeline execution 受控执行调用边界：CanaryPromotionPipelineExecutionRequest →
        CanaryPromotionPipelineExecutionResult（复用已有 PromotionPipelineExecutionAdapter）。

        本阶段是真实晋级前的最后一个受控边界：只判断执行是否允许，不执行真实晋级。
        依赖方向：RuntimeBoundary → CanaryPromotionPipelineExecutionAdapter → PromotionPipelineExecutionAdapter。
        Controller 不直接 import canary_promotion_pipeline_execution_integration 模块（仅委托 RuntimeBoundary；
        不直接调用 execution adapter；不既接 PromotionGate / IndependentVerifier 原语；
        不创建真实 Finding / 不调用 FindingStore / 不 persist()；不既接 EvidenceBinding；
        不提交 bounty；不触碰 real canary；不读取 filesystem）。

        Fail-Closed：
          - request 缺失 → CanaryPromotionPipelineExecutionResult(BLOCK)。
          - promotion_pipeline_result 缺失 / status != PIPELINE_READY → BLOCK。
          - 未配 canary_promotion_pipeline_execution_adapter → BLOCK。
        """
        if self._canary_promotion_pipeline_execution_adapter is None:
            return self._canary_promotion_pipeline_execution_block("no canary promotion pipeline execution adapter wired")
        return self._canary_promotion_pipeline_execution_adapter.execute(request)

    def _canary_promotion_pipeline_execution_block(self, reason: str) -> CanaryPromotionPipelineExecutionResult:
        """canary promotion pipeline execution Fail-Closed：构造一个 BLOCK 执行结果。"""
        return CanaryPromotionPipelineExecutionResult(
            execution_status=EXECUTION_BLOCKED,
            promotion_pipeline_execution_result=None,
            reason=reason,
        )

    def _promotion_pipeline_execution_block(self, reason: str) -> PromotionPipelineExecutionResult:
        """Fail-Closed：构造一个 BLOCK 执行结果。"""
        return PromotionPipelineExecutionResult(
            candidate_id="",
            execution_status="BLOCK",
            reason=reason,
        )

    def prepare_promotion_execution_handoff(self, execution_result: Any) -> PromotionExecutionReceipt:
        """promotion execution handoff 交接凭证：PromotionPipelineExecutionResult → PromotionExecutionReceipt
        （PromotionExecutionHandoffBoundary 契约）。

        本阶段不是执行真实 Promotion，只建立进入执行阶段前的 receipt contract。
        依赖方向：RuntimeBoundary → PromotionExecutionHandoffBoundary。
        Controller 不直接 import canary_promotion_execution_handoff 模块（仅委托 RuntimeBoundary；
        不直接调用 handoff boundary；不既接 PromotionGate / IndependentVerifier 原语；
        不创建真实 Finding / 不调用 FindingStore / 不 persist()；不既接 EvidenceBinding；
        不提交 bounty；不访问真实目标；不触碰 real canary；不读取 filesystem）。

        Fail-Closed：
          - 未配 promotion_execution_handoff_boundary → PromotionExecutionReceipt(BLOCK)。
          - 缺 execution_result / status != EXECUTION_ALLOWED → BLOCK。
        """
        if self._promotion_execution_handoff_boundary is None:
            return self._promotion_execution_handoff_block("no promotion execution handoff boundary wired")
        return self._promotion_execution_handoff_boundary.evaluate(execution_result)

    def prepare_canary_promotion_execution_receipt(
        self, request: Any
    ) -> CanaryPromotionExecutionReceiptResult:
        """canary promotion execution receipt 凭证契约：CanaryPromotionExecutionReceiptRequest →
        CanaryPromotionExecutionReceiptResult（复用已有 PromotionExecutionHandoffBoundary）。

        本阶段不是执行真实 Promotion，只建立进入执行阶段前的 receipt contract。
        依赖方向：RuntimeBoundary → CanaryPromotionExecutionReceiptAdapter → PromotionExecutionHandoffBoundary。
        Controller 不直接 import canary_promotion_execution_receipt_integration 模块（仅委托 RuntimeBoundary；
        不直接调用 receipt boundary；不既接 PromotionGate / IndependentVerifier 原语；
        不创建真实 Finding / 不调用 FindingStore / 不 persist()；不既接 EvidenceBinding；
        不提交 bounty；不触碰 real canary；不读取 filesystem）。

        Fail-Closed：
          - request 缺失 → CanaryPromotionExecutionReceiptResult(BLOCK)。
          - promotion_pipeline_execution_result 缺失 / status != EXECUTION_ALLOWED → BLOCK。
          - 未配 canary_promotion_execution_receipt_adapter → BLOCK。
        """
        if self._canary_promotion_execution_receipt_adapter is None:
            return self._canary_promotion_execution_receipt_block("no canary promotion execution receipt adapter wired")
        return self._canary_promotion_execution_receipt_adapter.create_receipt(request)

    def _canary_promotion_execution_receipt_block(self, reason: str) -> CanaryPromotionExecutionReceiptResult:
        """canary promotion execution receipt Fail-Closed：构造一个 BLOCK 凭证结果。"""
        return CanaryPromotionExecutionReceiptResult(
            receipt_status=RECEIPT_BLOCKED,
            promotion_execution_receipt=None,
            reason=reason,
        )

    def _promotion_execution_handoff_block(self, reason: str) -> PromotionExecutionReceipt:
        """Fail-Closed：构造一个 BLOCK 交接凭证。"""
        return PromotionExecutionReceipt(
            candidate_id="",
            handoff_status="BLOCK",
            reason=reason,
        )

    def prepare_human_authorization(self, execution_receipt: Any, authorized: bool = False) -> HumanAuthorizationDecision:
        """human authorization 人工授权边界：PromotionExecutionReceipt → HumanAuthorizationDecision
        （HumanAuthorizationBoundary 契约）。

        本阶段只建立授权合同，不执行真实 Promotion；人工授权为显式信号（authorized 默认 False，
        fail-closed；未授权不得进入 Promotion）。
        依赖方向：RuntimeBoundary → HumanAuthorizationBoundary。
        Controller 不直接 import canary_human_authorization 模块（仅委托 RuntimeBoundary；
        不直接调用 authorization boundary；不既接 PromotionGate / IndependentVerifier 原语；
        不创建真实 Finding / 不调用 FindingStore / 不 persist()；不既接 EvidenceBinding；
        不提交 bounty；不访问真实目标；不触碰 real canary；不读取 filesystem）。

        Fail-Closed：
          - 未配 human_authorization_boundary → HumanAuthorizationDecision(BLOCK)。
          - 缺 execution_receipt / status != HANDOFF_READY → BLOCK。
          - 未人工授权 → AUTHORIZATION_BLOCKED。
        """
        if self._human_authorization_boundary is None:
            return self._human_authorization_block("no human authorization boundary wired")
        return self._human_authorization_boundary.evaluate(execution_receipt, authorized)

    def prepare_canary_human_authorization(self, request: Any) -> CanaryHumanAuthorizationResult:
        """canary human authorization 人工授权合同：CanaryHumanAuthorizationRequest →
        CanaryHumanAuthorizationResult（复用已有 HumanAuthorizationBoundary）。

        本阶段只建立授权合同，不执行真实 Promotion；人工授权为显式信号（canary 流程预授权 authorized=True，
        fail-closed；未授权不得进入 Promotion）。
        依赖方向：RuntimeBoundary → CanaryHumanAuthorizationAdapter → HumanAuthorizationBoundary。
        Controller 不直接 import canary_human_authorization_integration 模块（仅委托 RuntimeBoundary；
        不直接调用 authorization boundary；不既接 PromotionGate / IndependentVerifier 原语；
        不创建真实 Finding / 不调用 FindingStore / 不 persist()；不既接 EvidenceBinding；
        不提交 bounty；不触碰 real canary；不读取 filesystem）。

        Fail-Closed：
          - request 缺失 → CanaryHumanAuthorizationResult(BLOCK)。
          - promotion_execution_receipt 缺失 / status != HANDOFF_READY → BLOCK。
          - 未配 canary_human_authorization_adapter → BLOCK。
        """
        if self._canary_human_authorization_adapter is None:
            return self._canary_human_authorization_block("no canary human authorization adapter wired")
        return self._canary_human_authorization_adapter.evaluate(request)

    def _canary_human_authorization_block(self, reason: str) -> CanaryHumanAuthorizationResult:
        """canary human authorization Fail-Closed：构造一个 BLOCK 授权结果。"""
        return CanaryHumanAuthorizationResult(
            authorization_status=BLOCK,
            human_authorization_decision=None,
            reason=reason,
        )

    def _human_authorization_block(self, reason: str) -> HumanAuthorizationDecision:
        """Fail-Closed：构造一个 BLOCK 授权决定。"""
        return HumanAuthorizationDecision(
            candidate_id="",
            status="BLOCK",
            reason=reason,
        )

    def prepare_real_promotion_execution(self, authorization_decision: Any) -> RealPromotionExecutionResult:
        """real promotion execution 真实晋级连接边界：HumanAuthorizationDecision → RealPromotionExecutionResult
        （RealPromotionExecutionAdapter 契约）。

        本阶段只建立真实晋级前的就绪连接契约，不执行真实晋级、不创建真实 Finding。
        依赖方向：RuntimeBoundary → RealPromotionExecutionAdapter。
        Controller 不直接 import canary_real_promotion_execution 模块（仅委托 RuntimeBoundary；
        不直接调用 real promotion adapter；不既接 PromotionGate / IndependentVerifier 原语；
        不创建真实 Finding / 不调用 FindingStore / 不 persist()；不既接 EvidenceBinding；
        不调用 bounty API；不访问真实目标；不触碰 real canary；不读取 filesystem）。

        Fail-Closed：
          - 未配 real_promotion_execution_adapter → RealPromotionExecutionResult(BLOCK)。
          - 缺 authorization_decision / status != AUTHORIZATION_GRANTED → BLOCK。
          - PromotionGate 引用缺失 → BLOCK。
        """
        if self._real_promotion_execution_adapter is None:
            return self._real_promotion_execution_block("no real promotion execution adapter wired")
        return self._real_promotion_execution_adapter.evaluate(authorization_decision)

    def prepare_canary_real_promotion_execution(self, request: Any) -> CanaryRealPromotionExecutionResult:
        """canary real promotion execution 真实晋级连接契约：CanaryRealPromotionExecutionRequest →
        CanaryRealPromotionExecutionResult（复用已有 RealPromotionExecutionAdapter）。

        本阶段只建立真实晋级前的就绪连接契约，不执行真实晋级、不创建真实 Finding。
        依赖方向：RuntimeBoundary → CanaryRealPromotionExecutionAdapter → RealPromotionExecutionAdapter。
        Controller 不直接 import canary_real_promotion_execution_integration 模块（仅委托 RuntimeBoundary；
        不直接调用 real promotion adapter；不既接 PromotionGate / IndependentVerifier 原语；
        不创建真实 Finding / 不调用 FindingStore / 不 persist()；不既接 EvidenceBinding；
        不调用 bounty API；不触碰 real canary；不读取 filesystem）。

        Fail-Closed：
          - request 缺失 → CanaryRealPromotionExecutionResult(BLOCK)。
          - human_authorization_decision 缺失 / status != AUTHORIZATION_GRANTED → BLOCK。
          - execution receipt 缺失 / 未配 canary_real_promotion_execution_adapter → BLOCK。
        """
        if self._canary_real_promotion_execution_adapter is None:
            return self._canary_real_promotion_execution_block("no canary real promotion execution adapter wired")
        return self._canary_real_promotion_execution_adapter.execute(request)

    def _canary_real_promotion_execution_block(self, reason: str) -> CanaryRealPromotionExecutionResult:
        """canary real promotion execution Fail-Closed：构造一个 BLOCK 执行结果。"""
        return CanaryRealPromotionExecutionResult(
            execution_status=REAL_PROMOTION_EXECUTION_BLOCKED,
            real_promotion_execution_result=None,
            reason=reason,
        )

    def _real_promotion_execution_block(self, reason: str) -> RealPromotionExecutionResult:
        """Fail-Closed：构造一个 BLOCK 执行结果。"""
        return RealPromotionExecutionResult(
            candidate_id="",
            execution_status="BLOCK",
            reason=reason,
        )

    def execute_real_promotion(self, authorization_decision: Any) -> RealPromotionExecutionReceipt:
        """real promotion execution 真实执行调用边界：HumanAuthorizationDecision → RealPromotionExecutionReceipt
        （RealPromotionExecutionExecutor 契约）。

        本阶段是第一个真正调用 PromotionGate.promote() 并经由其创建 Finding 的边界。
        依赖方向：RuntimeBoundary → RealPromotionExecutionExecutor。
        Controller 不直接 import canary_real_promotion_executor 模块（仅委托 RuntimeBoundary；
        不直接调用 execution executor；不既接 PromotionGate / IndependentVerifier 原语；
        不创建真实 Finding / 不调用 FindingStore / 不 persist()；不既接 EvidenceBinding；
        不访问 Bounty Submission；不触碰 real canary；不读取 filesystem）。

        Fail-Closed：
          - 未配 real_promotion_execution_executor → RealPromotionExecutionReceipt(BLOCK)。
          - 缺 authorization_decision / status != AUTHORIZATION_GRANTED → BLOCK。
          - PromotionGate 引用缺失 → BLOCK；gate 拒绝（promote 返回 None）→ BLOCK。
        """
        if self._real_promotion_execution_executor is None:
            return self._real_promotion_execution_receipt_block("no real promotion execution executor wired")
        return self._real_promotion_execution_executor.execute(authorization_decision)

    def prepare_canary_real_promotion_execution_receipt(
        self, request: Any
    ) -> CanaryRealPromotionExecutionReceiptResult:
        """canary real promotion execution receipt 回执连接契约：CanaryRealPromotionExecutionReceiptRequest →
        CanaryRealPromotionExecutionReceiptResult（复用已有 RealPromotionExecutionExecutor，仅作为 dependency availability gate）。

        本阶段只建立真实执行调用前的回执连接契约，不触发真实执行、不创建真实 Finding。
        依赖方向：RuntimeBoundary → CanaryRealPromotionExecutionReceiptAdapter → RealPromotionExecutionExecutor。
        Controller 不直接 import canary_real_promotion_execution_receipt_integration 模块（仅委托 RuntimeBoundary；
        不直接调用 receipt adapter；不既接 PromotionGate / IndependentVerifier 原语；
        不创建真实 Finding / 不调用 FindingStore / 不 persist()；不既接 EvidenceBinding；
        不访问 Bounty Submission；不触碰 real canary；不读取 filesystem）。

        Fail-Closed：
          - request 缺失 → CanaryRealPromotionExecutionReceiptResult(BLOCK)。
          - real_promotion_execution_result 缺失 / execution_status != PROMOTION_EXECUTION_READY → BLOCK。
          - 未配 canary_real_promotion_execution_receipt_adapter → BLOCK。
        """
        if self._canary_real_promotion_execution_receipt_adapter is None:
            return self._canary_real_promotion_execution_receipt_block("no canary real promotion execution receipt adapter wired")
        return self._canary_real_promotion_execution_receipt_adapter.create_receipt(request)

    def _canary_real_promotion_execution_receipt_block(
        self, reason: str
    ) -> CanaryRealPromotionExecutionReceiptResult:
        """canary real promotion execution receipt Fail-Closed：构造一个 BLOCK 回执结果。"""
        return CanaryRealPromotionExecutionReceiptResult(
            receipt_status=RECEIPT_BLOCKED,
            real_promotion_execution_receipt=None,
            reason=reason,
        )

    def _real_promotion_execution_receipt_block(self, reason: str) -> RealPromotionExecutionReceipt:
        """Fail-Closed：构造一个 BLOCK 执行回执。"""
        return RealPromotionExecutionReceipt(
            candidate_id="",
            execution_status="BLOCK",
            finding=None,
            reason=reason,
        )

    def prepare_authorized_canary(self, real_promotion_execution_result: Any) -> CanaryAuthorizationReceipt:
        """authorized canary 授权准备边界：RealPromotionExecutionResult → CanaryAuthorizationReceipt
        （AuthorizedCanaryPreparationBoundary 契约）。

        本阶段只建立授权准备契约，不进入真实 live canary 执行。
        依赖方向：RuntimeBoundary → AuthorizedCanaryPreparationBoundary。
        Controller 不直接 import canary_authorized_config 模块（仅委托 RuntimeBoundary；
        不直接调用 authorized canary boundary；不既接 PromotionGate / IndependentVerifier 原语；
        不创建真实 Finding / 不调用 FindingStore / 不 persist()；不既接 EvidenceBinding；
        不访问 Bounty Submission；不触碰 real canary；不读取 filesystem）。

        Fail-Closed：
          - 未配 authorized_canary_boundary → CanaryAuthorizationReceipt(BLOCK)。
          - 缺 real_promotion_execution_result / status != EXECUTION_ACCEPTED → BLOCK。
          - config 缺失 / target_identity / scope / expiration 任一缺失 → BLOCK。
        """
        if self._authorized_canary_boundary is None:
            return self._authorized_canary_block("no authorized canary boundary wired")
        return self._authorized_canary_boundary.evaluate(real_promotion_execution_result)

    def prepare_canary_authorized_canary(self, request: Any) -> CanaryAuthorizedCanaryResult:
        """canary authorized canary 授权准备契约：CanaryAuthorizedCanaryRequest →
        CanaryAuthorizedCanaryResult（复用已有 AuthorizedCanaryPreparationBoundary）。

        本阶段只建立授权准备契约，不进入真实 live canary 执行。
        依赖方向：RuntimeBoundary → CanaryAuthorizedCanaryAdapter → AuthorizedCanaryPreparationBoundary。
        Controller 不直接 import canary_authorized_canary_integration 模块（仅委托 RuntimeBoundary；
        不直接调用 authorized canary adapter；不既接 PromotionGate / IndependentVerifier 原语；
        不创建真实 Finding / 不调用 FindingStore / 不 persist()；不既接 EvidenceBinding；
        不访问 Bounty Submission；不触碰 real canary；不读取 filesystem / authorized_canary.json）。

        Fail-Closed：
          - request 缺失 → CanaryAuthorizedCanaryResult(BLOCK)。
          - real_promotion_execution_receipt 缺失 / status != EXECUTION_ACCEPTED → BLOCK。
          - 未配 canary_authorized_canary_adapter → BLOCK。
        """
        if self._canary_authorized_canary_adapter is None:
            return self._canary_authorized_canary_block("no canary authorized canary adapter wired")
        return self._canary_authorized_canary_adapter.prepare_authorization(request)

    def _canary_authorized_canary_block(self, reason: str) -> CanaryAuthorizedCanaryResult:
        """canary authorized canary Fail-Closed：构造一个 BLOCK 授权结果。"""
        return CanaryAuthorizedCanaryResult(
            authorization_status=AUTHORIZATION_BLOCKED,
            canary_authorization_receipt=None,
            reason=reason,
        )

    def _authorized_canary_block(self, reason: str) -> CanaryAuthorizationReceipt:
        """Fail-Closed：构造一个 BLOCK 授权准备回执。"""
        return CanaryAuthorizationReceipt(
            target_identity="",
            scope="",
            expiration="",
            authorization_status="BLOCK",
            reason=reason,
        )

    def prepare_canary_execution_plan(self, request: Any) -> CanaryExecutionPlanResult:
        """canary execution plan 集成契约：CanaryExecutionPlanRequest → CanaryExecutionPlanResult（复用 CanaryExecutionPlanAdapter）。

        本阶段只生成执行计划，不执行 Canary、不访问真实目标、不提前进入 Real Canary Execution。
        依赖方向：RuntimeBoundary → CanaryExecutionPlanAdapter → CanaryExecutionPreparationBoundary。
        Controller 不直接 import canary_execution_plan_integration 模块（仅委托 RuntimeBoundary；
        不直接调用 execution plan adapter；不既接 PromotionGate / IndependentVerifier 原语；
        不创建真实 Finding / 不调用 FindingStore / 不 persist()；不既接 EvidenceBinding；
        不访问 Bounty Submission；不触碰 real canary；不读取 filesystem / authorized_canary.json；不执行 Canary。

        Fail-Closed：
          - request 缺失 → CanaryExecutionPlanResult(BLOCK)。
          - canary_authorization_receipt 缺失 / status != CANARY_AUTHORIZATION_GRANTED → BLOCK。
          - 未配 canary_execution_plan_adapter → BLOCK。
        """
        if self._canary_execution_plan_adapter is None:
            return self._canary_execution_plan_block("no canary execution plan adapter wired")
        return self._canary_execution_plan_adapter.create_plan(request)

    def _canary_execution_plan_block(self, reason: str) -> CanaryExecutionPlanResult:
        """canary execution plan Fail-Closed：构造一个 BLOCK 执行计划契约结果。"""
        return CanaryExecutionPlanResult(
            plan_status=EXECUTION_PLAN_BLOCKED,
            canary_execution_plan=None,
            reason=reason,
        )

    def prepare_canary_execution_plan_receipt(self, canary_authorization_receipt: Any) -> CanaryExecutionPlan:
        """canary 执行准备边界：CanaryAuthorizationReceipt → CanaryExecutionPlan
        （CanaryExecutionPreparationBoundary 契约）。

        本阶段只生成执行计划，不执行 Canary、不访问真实目标、不提前进入 Real Canary Execution。
        依赖方向：RuntimeBoundary → CanaryExecutionPreparationBoundary。
        Controller 不直接 import canary_execution_preparation 模块（仅委托 RuntimeBoundary；
        不直接调用 execution preparation boundary；不既接 PromotionGate / IndependentVerifier 原语；
        不创建真实 Finding / 不调用 FindingStore / 不 persist()；不既接 EvidenceBinding；
        不访问 Bounty Submission；不触碰 real canary；不读取 filesystem）。

        Fail-Closed：
          - 未配 execution_preparation_boundary → CanaryExecutionPlan(BLOCK)。
          - 缺 canary_authorization_receipt / status != CANARY_AUTHORIZATION_GRANTED → BLOCK。
          - target_identity / scope / expiration 任一缺失 → BLOCK。
        """
        if self._execution_preparation_boundary is None:
            return self._execution_preparation_block("no canary execution preparation boundary wired")
        return self._execution_preparation_boundary.evaluate(canary_authorization_receipt)

    def _execution_preparation_block(self, reason: str) -> CanaryExecutionPlan:
        """Fail-Closed：构造一个 BLOCK 执行计划。"""
        return CanaryExecutionPlan(
            target_identity="",
            scope="",
            expiration="",
            preparation_status="BLOCK",
            reason=reason,
        )

    def prepare_canary_execution(self, request: Any) -> CanaryExecutionResult:
        """canary 执行边界：CanaryExecutionRequest -> CanaryExecutionResult
        （CanaryExecutionAdapter.generate 契约）。

        本阶段只建立 Execution Contract：只生成 CanaryExecutionResult，不进入真实 Canary 执行。
        依赖方向：RuntimeBoundary -> CanaryExecutionAdapter。
        Controller 不直接 import canary_execution 模块（仅委托 RuntimeBoundary；
        不直接调用 execution adapter；不既接 PromotionGate / IndependentVerifier 原语；
        不创建真实 Finding / 不调用 FindingStore / 不 persist()；不既接 EvidenceBinding；
        不访问 Bounty Submission；不触碰 real canary；不读取 filesystem）。

        Fail-Closed：
          - 未配 execution_adapter → CanaryExecutionResult(BLOCK)。
          - request 缺失 / execution_plan 缺失 / execution_mode 缺失 /
            preparation_status 未就绪 → BLOCK。
        """
        if self._canary_execution_adapter is None:
            return self._execution_adapter_block("no canary execution adapter wired")
        return self._canary_execution_adapter.generate(request)

    def prepare_canary_execution_integration(self, request: Any) -> CanaryExecutionResult:
        """canary 执行集成边界：CanaryExecutionPlan -> CanaryExecutionResult
        （CanaryExecutionIntegrationAdapter.execute 契约，Phase 11-G）。

        本阶段只建立 Execution Contract：只生成 CanaryExecutionResult，不执行真实 Canary。
        复用 CanaryExecutionAdapter（duck typing），不新建 planner/runner/scheduler/network。
        依赖方向：RuntimeBoundary -> CanaryExecutionIntegrationAdapter -> CanaryExecutionAdapter。
        Controller 不直接 import canary_execution_integration 模块（仅委托 RuntimeBoundary）。

        Fail-Closed：
          - 未配 _canary_execution_integration_adapter → CanaryExecutionResult(BLOCK)。
          - request 缺失 / execution_plan 缺失 / preparation_status 未就绪 /
            execution adapter 缺失 → BLOCK。
        """
        if self._canary_execution_integration_adapter is None:
            return self._execution_adapter_block(
                "canary execution integration adapter unavailable"
            )
        return self._canary_execution_integration_adapter.execute(request)

    def prepare_canary_runtime_execution(self, request: Any) -> CanaryRuntimeExecutionResult:
        """canary 运行时执行边界：CanaryExecutionResult -> CanaryRuntimeExecutionResult
        （CanaryRuntimeExecutionAdapter.execute 契约）。

        本阶段只建立 Runtime Contract：只生成 CanaryRuntimeExecutionResult，不进入真实 Canary 执行。
        依赖方向：RuntimeBoundary -> CanaryRuntimeExecutionAdapter。
        Controller 不直接 import canary_runtime_execution 模块（仅委托 RuntimeBoundary；
        不直接调用 runtime execution adapter；不既接 PromotionGate / IndependentVerifier 原语；
        不创建真实 Finding / 不调用 FindingStore / 不 persist()；不写入 EvidenceStore；
        不访问 Bounty Submission；不触碰 real canary；不读取 filesystem）。

        Fail-Closed：
          - 未配 canary_runtime_execution_adapter → CanaryRuntimeExecutionResult(BLOCK)。
          - request 缺失 / execution_result 缺失 / execution_result.status 未就绪 /
            runtime_mode 缺失 → BLOCK。
        """
        if self._canary_runtime_execution_adapter is None:
            return self._canary_runtime_execution_adapter_block("no canary runtime execution adapter wired")
        return self._canary_runtime_execution_adapter.execute(request)

    def prepare_canary_runtime_execution_integration(self, request: Any) -> CanaryRuntimeExecutionResult:
        """canary 运行时执行集成边界：CanaryExecutionResult -> CanaryRuntimeExecutionResult
        （CanaryRuntimeExecutionIntegrationAdapter.execute 契约，Phase 11-H）。

        本阶段只建立 Runtime Execution Contract：只生成 CanaryRuntimeExecutionResult，
        不进入真实运行时执行。复用 CanaryRuntimeExecutionAdapter（duck typing），
        不新建 runtime runner / scheduler / network layer。
        依赖方向：RuntimeBoundary -> CanaryRuntimeExecutionIntegrationAdapter -> CanaryRuntimeExecutionAdapter。
        Controller 不直接 import canary_runtime_execution_integration 模块（仅委托 RuntimeBoundary）。

        Fail-Closed：
          - 未配 _canary_runtime_execution_integration_adapter → CanaryRuntimeExecutionResult(BLOCK)。
          - request 缺失 / execution_result 缺失 / execution_status 未就绪 /
            runtime execution adapter 缺失 → BLOCK。
        """
        if self._canary_runtime_execution_integration_adapter is None:
            return self._canary_runtime_execution_adapter_block(
                "canary runtime execution integration adapter unavailable"
            )
        return self._canary_runtime_execution_integration_adapter.execute(request)

    def prepare_canary_runtime_execution_receipt_integration(
        self, request: Any
    ) -> CanaryRuntimeExecutionReceiptResult:
        """canary 运行时执行回执集成边界：CanaryRuntimeExecutionResult -> CanaryRuntimeExecutionReceipt
        （CanaryRuntimeExecutionReceiptIntegrationAdapter.create_receipt 契约，Phase 11-I）。

        本阶段只建立 Receipt 凭证契约：只生成 CanaryRuntimeExecutionReceipt，
        不进入真实运行时执行。复用 CanaryRuntimeExecutionReceiptBoundary（duck typing），
        不新建 receipt 引擎 / scheduler / network layer。
        依赖方向：RuntimeBoundary -> CanaryRuntimeExecutionReceiptIntegrationAdapter ->
        CanaryRuntimeExecutionReceiptBoundary。
        Controller 不直接 import canary_runtime_execution_receipt_integration 模块（仅委托 RuntimeBoundary）。

        Fail-Closed：
          - 未配 _canary_runtime_execution_receipt_integration_adapter → CanaryRuntimeExecutionReceiptResult(BLOCK)。
          - request 缺失 / runtime_execution_result 缺失 / runtime_execution_status 未就绪 /
            receipt capability 缺失 → BLOCK。
        """
        if self._canary_runtime_execution_receipt_integration_adapter is None:
            return self._canary_runtime_execution_receipt_block(
                "canary runtime execution receipt integration adapter unavailable"
            )
        return self._canary_runtime_execution_receipt_integration_adapter.create_receipt(request)

    def prepare_canary_runtime_evidence_integration(self, request: Any) -> CanaryRuntimeEvidence:
        """CanaryRuntimeEvidenceRequest -> CanaryRuntimeEvidence（委托 CanaryRuntimeEvidenceIntegrationAdapter）。

        Controller 不直接 import canary_runtime_evidence_integration 模块（仅委托 RuntimeBoundary）。

        Fail-Closed：
          - 未配 _canary_runtime_evidence_integration_adapter → CanaryRuntimeEvidence(BLOCK)。
          - request 缺失 / runtime_receipt 缺失 / receipt status 未就绪 /
            evidence capability 缺失 → BLOCK。
        """
        if self._canary_runtime_evidence_integration_adapter is None:
            return self._canary_runtime_evidence_integration_block(
                "canary runtime evidence integration adapter unavailable"
            )
        return self._canary_runtime_evidence_integration_adapter.prepare_evidence(request)

    def _canary_runtime_evidence_integration_block(
        self, reason: str
    ) -> CanaryRuntimeEvidence:
        """Fail-Closed：构造一个 BLOCK 运行时证据准备合同结果。"""
        return CanaryRuntimeEvidence(
            receipt_id="",
            runtime_reference="",
            target_identity="",
            scope="",
            evidence_status=RUNTIME_EVIDENCE_BLOCKED,
            reason=reason,
        )

    def prepare_canary_evidence_verification(self, request: Any) -> CanaryEvidenceVerificationResult:
        """CanaryEvidenceVerificationRequest -> CanaryEvidenceVerificationResult（委托 CanaryEvidenceVerificationIntegrationAdapter）。

        Controller 不直接 import canary_evidence_verification_integration 模块（仅委托 RuntimeBoundary）。

        Fail-Closed：
          - 未配 _canary_evidence_verification_integration_adapter → CanaryEvidenceVerificationResult(BLOCK)。
          - request 缺失 / runtime_evidence 缺失 / evidence status 未就绪 /
            verification capability 缺失 → BLOCK。
        """
        if self._canary_evidence_verification_integration_adapter is None:
            return self._canary_evidence_verification_integration_block(
                "canary evidence verification integration adapter unavailable"
            )
        return self._canary_evidence_verification_integration_adapter.verify(request)

    def _canary_evidence_verification_integration_block(
        self, reason: str
    ) -> CanaryEvidenceVerificationResult:
        """Fail-Closed：构造一个 BLOCK 证据验证结果合同结果。"""
        return CanaryEvidenceVerificationResult(
            evidence_id="",
            target_identity="",
            scope="",
            verification_status=EVIDENCE_VERIFICATION_BLOCKED,
            reason=reason,
        )

    def prepare_canary_verification_receipt(self, request: Any) -> CanaryVerificationReceipt:
        """CanaryVerificationReceiptRequest -> CanaryVerificationReceipt（委托 CanaryVerificationReceiptIntegrationAdapter）。

        Controller 不直接 import canary_verification_receipt_integration 模块（仅委托 RuntimeBoundary）。

        Fail-Closed：
          - 未配 _canary_verification_receipt_integration_adapter → CanaryVerificationReceipt(BLOCK)。
          - request 缺失 / verification_result 缺失 / verification status 未就绪 /
            receipt capability 缺失 → BLOCK。
        """
        if self._canary_verification_receipt_integration_adapter is None:
            return self._canary_verification_receipt_block(
                "canary verification receipt integration adapter unavailable"
            )
        return self._canary_verification_receipt_integration_adapter.create_receipt(request)

    def _canary_verification_receipt_block(
        self, reason: str
    ) -> CanaryVerificationReceipt:
        """Fail-Closed：构造一个 BLOCK 验证回执合同结果。"""
        return CanaryVerificationReceipt(
            evidence_id="",
            target_identity="",
            scope="",
            receipt_status=VERIFICATION_RECEIPT_BLOCKED,
            reason=reason,
        )

    def prepare_canary_submission_preparation(self, request: Any) -> CanarySubmissionPreparationResult:
        """CanarySubmissionPreparationRequest -> CanarySubmissionPreparationResult（委托 CanarySubmissionPreparationIntegrationAdapter）。

        Controller 不直接 import canary_submission_preparation_integration 模块（仅委托 RuntimeBoundary）。

        Fail-Closed：
          - 未配 _canary_submission_preparation_integration_adapter → CanarySubmissionPreparationResult(BLOCK)。
          - request 缺失 / verification_receipt 缺失 / receipt status 未就绪 /
            preparation capability 缺失 → BLOCK。
        """
        if self._canary_submission_preparation_integration_adapter is None:
            return self._canary_submission_preparation_block(
                "canary submission preparation integration adapter unavailable"
            )
        return self._canary_submission_preparation_integration_adapter.prepare_submission(request)

    def _canary_submission_preparation_block(
        self, reason: str
    ) -> CanarySubmissionPreparationResult:
        """Fail-Closed：构造一个 BLOCK 提交准备结果合同结果。"""
        return CanarySubmissionPreparationResult(
            evidence_id="",
            target_identity="",
            scope="",
            preparation_status=SUBMISSION_PREPARATION_BLOCKED,
            reason=reason,
        )

    def prepare_canary_submission_package(
        self, request: Any
    ) -> CanarySubmissionPackage:
        """CanarySubmissionPreparationResult → CanarySubmissionPackage（Phase 11-N）。

        Fail-Closed：
          - 未配 _canary_submission_package_integration_adapter → CanarySubmissionPackage(BLOCK)。
          - request 缺失 / preparation_result 缺失 / preparation status 未就绪 /
            package capability 缺失 → BLOCK。
        """
        if self._canary_submission_package_integration_adapter is None:
            return self._canary_submission_package_block(
                "canary submission package integration adapter unavailable"
            )
        return self._canary_submission_package_integration_adapter.prepare_package(request)

    def _canary_submission_package_block(
        self, reason: str
    ) -> CanarySubmissionPackage:
        """Fail-Closed：构造一个 BLOCK 提交包合同结果。"""
        return CanarySubmissionPackage(
            evidence_id="",
            target_identity="",
            scope="",
            package_status=SUBMISSION_PACKAGE_BLOCKED,
            package=None,
            reason=reason,
        )

    def prepare_canary_submission_review_handoff(
        self, request: Any
    ) -> CanarySubmissionReviewHandoffResult:
        """CanarySubmissionPackage → 人工审核交接结果（委托 CanarySubmissionReviewHandoffIntegrationAdapter）。

        Controller 不直接 import canary_submission_review_handoff_integration 模块（仅委托 RuntimeBoundary）。

        Fail-Closed：
          - 未配 _canary_submission_review_handoff_integration_adapter → CanarySubmissionReviewHandoffResult(BLOCK)。
          - request 缺失 / submission_package 缺失 / package 非 READY / 标识为空 /
            底层报告缺失 / 底层报告无 callable render_markdown / capability 缺失 → BLOCK。
        """
        if self._canary_submission_review_handoff_integration_adapter is None:
            return self._canary_submission_review_handoff_block(
                "canary submission review handoff integration adapter unavailable"
            )
        return self._canary_submission_review_handoff_integration_adapter.review_handoff(request)

    def _canary_submission_review_handoff_block(
        self, reason: str
    ) -> CanarySubmissionReviewHandoffResult:
        """Fail-Closed：构造一个 BLOCK 审核交接结果合同结果。"""
        return CanarySubmissionReviewHandoffResult(
            handoff_status=SUBMISSION_REVIEW_HANDOFF_BLOCKED,
            submission_package=None,
            evidence_id="",
            target_identity="",
            scope="",
            reason=reason,
        )

    def _canary_runtime_execution_receipt_block(
        self, reason: str
    ) -> CanaryRuntimeExecutionReceiptResult:
        """Fail-Closed：构造一个 BLOCK 运行时执行回执结果。"""
        return CanaryRuntimeExecutionReceiptResult(
            receipt_status="BLOCK",
            runtime_execution_receipt=None,
            reason=reason,
        )

    def prepare_canary_runtime_evidence(self, request: Any) -> CanaryRuntimeEvidenceRecord:
        """canary 运行时证据捕获边界：CanaryRuntimeExecutionResult -> CanaryRuntimeEvidenceRecord
        （CanaryRuntimeEvidenceCaptureBoundary.capture 契约）。

        本阶段只建立 Evidence Capture Contract：只生成 CanaryRuntimeEvidenceRecord，不访问真实目标。
        依赖方向：RuntimeBoundary -> CanaryRuntimeEvidenceCaptureBoundary。
        Controller 不直接 import canary_runtime_evidence 模块（仅委托 RuntimeBoundary；
        不直接调用 runtime evidence boundary；不既接 PromotionGate / IndependentVerifier 原语；
        不创建真实 Finding / 不调用 FindingStore / 不 persist()；不写入 EvidenceStore；
        不访问 Bounty Submission；不触碰 real canary；不读取 filesystem）。

        Fail-Closed：
          - 未配 canary_runtime_evidence_boundary → CanaryRuntimeEvidenceRecord(BLOCK)。
          - request 缺失 / runtime_execution_result 缺失 / runtime_status 未就绪 /
            evidence_reference 缺失 → BLOCK。
        """
        if self._canary_runtime_evidence_boundary is None:
            return self._canary_runtime_evidence_block("no canary runtime evidence boundary wired")
        return self._canary_runtime_evidence_boundary.capture(request)

    def _canary_runtime_evidence_block(self, reason: str) -> CanaryRuntimeEvidenceRecord:
        """Fail-Closed：构造一个 BLOCK 证据捕获记录。"""
        return CanaryRuntimeEvidenceRecord(
            target_identity="",
            scope="",
            runtime_status="",
            evidence_reference="",
            capture_status="BLOCK",
            reason=reason,
        )

    def _canary_runtime_execution_adapter_block(self, reason: str) -> CanaryRuntimeExecutionResult:
        """Fail-Closed：构造一个 BLOCK 运行时执行结果。"""
        return CanaryRuntimeExecutionResult(
            execution_status="BLOCK",
            target_identity="",
            scope="",
            runtime_reference="",
            reason=reason,
        )

    def _execution_adapter_block(self, reason: str) -> CanaryExecutionResult:
        """Fail-Closed：构造一个 BLOCK 执行结果。"""
        return CanaryExecutionResult(
            execution_status="BLOCK",
            target_identity="",
            scope="",
            evidence_reference="",
            reason=reason,
        )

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
from axiom.brain.canary_evidence_binding import EvidenceBinding
from axiom.brain.canary_evidence_binding_store import EvidenceBindingStore
from axiom.brain.canary_evidence_finalizer import EvidenceFinalizer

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

    __slots__ = ("_finalizer", "_binding", "_store", "_execution_adapter", "_receipt_builder")

    def __init__(
        self,
        finalizer: Optional[EvidenceFinalizer] = None,
        binding: Optional[EvidenceBinding] = None,
        store: Optional[EvidenceBindingStore] = None,
        execution_adapter: Optional[ExecutionRunnerAdapter] = None,
        receipt_builder: Optional[ExecutionReceiptBuilder] = None,
    ) -> None:
        self._finalizer = finalizer or EvidenceFinalizer()
        self._binding = binding or EvidenceBinding()
        self._store = store or EvidenceBindingStore()
        # 可选 execution adapter（执行 Runner 调用边界）；缺省 None -> prepare_execution Fail-Closed Block。
        self._execution_adapter = execution_adapter
        # 可选 receipt builder（ExecutionContractRef -> AuthorizationBinding -> EvidenceReceipt）；
        # 缺省 ExecutionReceiptBuilder()。
        self._receipt_builder = receipt_builder or ExecutionReceiptBuilder()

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

# -*- coding: utf-8 -*-
"""
SubmissionBoundary：ExecutionReceipt → SubmissionPackageRef 绑定（AT46-50）。

对齐 Phase 6 AT46-50：ExecutionReceipt → SubmissionPackageRef 绑定 + Submission Boundary Contract。

职责：
  - SubmissionPackageRef（frozen）：提交引用（submission_id / receipt_id / contract_id /
    target_scope / authorized_reference / platform_ref(optional) / status / reason）。
  - SubmissionBoundary.prepare(receipt, target_scope)：装配 ExecutionReceipt → SubmissionPackageRef。

关键约束（AT46-50 #7）：
  - Submission 只能建立 contract/ref，**不允许调用外部平台**。
  - platform_ref 保留字段，但本模块不触达任何外部提交平台（不触网 / 不 socket / 不 HTTP）。

禁止：
  - 调用外部 bounty 平台（不 import requests/httpx/socket/urllib；无 submit 网络调用）。
  - 自动提交（仅构建 SubmissionPackageRef，status=SUBMISSION_PREPARED 表示「提交契约已装配」，
    非「已提交」）。
  - 修改 receipt / verdict（只读 pulling receipt 字段）。
  - scope 扩大（target_scope 精确透传入参，不 endswith / 通配 / 父域扩展）。
  - 重新判定 verdict / verifier（authorized_reference 仅透传）。

依赖方向：本模块不 import canary_runtime_boundary / canary_execution_receipt（仅 duck typing
读取 receipt 字段；避免循环依赖）。
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional

# 提交状态。
SUBMISSION_PREPARED = "SUBMISSION_PREPARED"
SUBMISSION_BLOCKED = "SUBMISSION_BLOCKED"

# Fail-Closed 原因。
_MISSING_RECEIPT_REASON = "missing execution receipt"
_RECEIPT_NOT_READY_REASON = "receipt not ready"
_MISSING_SUBMISSION_REASON = "missing submission binding"


@dataclass(frozen=True)
class SubmissionPackageRef:
    """SubmissionPackageRef（frozen）：提交引用。

    status ∈ {"SUBMISSION_PREPARED", "SUBMISSION_BLOCKED"}。
    """

    submission_id: str
    receipt_id: str
    contract_id: str
    target_scope: str
    authorized_reference: str
    platform_ref: Optional[str] = None
    status: str = ""  # "SUBMISSION_PREPARED" | "SUBMISSION_BLOCKED"
    reason: str = ""


class SubmissionBoundary:
    """ExecutionReceipt → SubmissionPackageRef 装配（仅建立 contract/ref，不调用外部平台）。"""

    __slots__ = ()

    def prepare(self, receipt: Any, target_scope: str) -> SubmissionPackageRef:
        """将 ExecutionReceipt + target_scope 装配为 SubmissionPackageRef。

        Fail-Closed：receipt 缺失 / 非 RECEIPT_READY → BLOCK。
        """
        if receipt is None:
            return self._block(_MISSING_RECEIPT_REASON)
        if getattr(receipt, "status", "") != "RECEIPT_READY":
            return self._block(f"{_RECEIPT_NOT_READY_REASON}: {getattr(receipt, 'status', '')}")
        return SubmissionPackageRef(
            submission_id=self._submission_id(receipt),
            receipt_id=str(getattr(receipt, "receipt_id", "")),
            contract_id=str(getattr(receipt, "contract_id", "")),
            # 精确透传：不扩大 scope。
            target_scope=str(target_scope),
            authorized_reference=str(getattr(receipt, "authorized_reference", "")),
            platform_ref=None,  # 外部平台保留字段；本模块不触达。
            status=SUBMISSION_PREPARED,
        )

    # ------------------------------------------------------------------
    # 内部辅助（只读 pulling，不修改 source）
    # ------------------------------------------------------------------
    @staticmethod
    def _submission_id(receipt: Any) -> str:
        """submission_id：由 receipt_id + authorized_reference 确定性派生（占位，未触网）。"""
        payload = f"{getattr(receipt, 'receipt_id', '')}|{getattr(receipt, 'authorized_reference', '')}".encode("utf-8")
        return f"submission:{len(payload):x}"

    @staticmethod
    def _block(reason: str) -> SubmissionPackageRef:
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

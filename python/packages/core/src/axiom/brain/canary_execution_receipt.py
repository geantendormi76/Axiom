# -*- coding: utf-8 -*-
"""
ExecutionReceipt 运行时闭环（AT41-45）：ExecutionContractRef → Authorization Binding → Evidence Receipt。

对齐 Phase 6 AT41-45：

    ExecutionContractRef（AT37-40）
          |
          v
    AuthorizationBinding（绑定 authorization 引用）
          |
          v
    EvidenceReceipt（执行回执）

依赖方向（单向，禁止 Controller 直接调用 Runner / 直接 import receipt 模块）：
    Controller -> RuntimeBoundary -> ExecutionAdapter -> ExecutionReceiptBuilder

本模块职责：
  - AuthorizationBindingRecord（frozen）：绑定 authorization 引用到 execution contract。
  - EvidenceReceipt（frozen）：执行回执（contract_id / authorized_reference / evidence_ref / status）。
  - ExecutionReceiptBuilder：装配 ExecutionContractRef -> AuthorizationBinding -> EvidenceReceipt。

禁止（结构性保证）：
  - 实现真实 Runner（不 import run_targeted_audit；无 run/execute 方法）。
  - 触网（不 import socket/http/urllib/requests；纯内存装配）。
  - scope 扩大（target_scope 精确透传 contract.target_scope）。
  - 修改 authorization / verdict（只读 pulling contract / authorized_context 字段）。
  - 自己判定 verdict（authorized_reference 仅透传，不重新验证）。
  - 重新计算 verifier / audit digest（透传）。

依赖方向：本模块 import canary_execution_adapter（CONTRACT_READY / BLOCK），不反向 import
canary_runtime_boundary / canary_controller（避免循环依赖）。
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any, Optional

from axiom.brain.canary_execution_adapter import BLOCK, CONTRACT_READY

# 回执状态。
AUTHORIZED = "AUTHORIZED"
RECEIPT_READY = "RECEIPT_READY"

# Fail-Closed 原因。
_MISSING_CONTRACT_REASON = "missing execution contract"
_CONTRACT_NOT_READY_REASON = "contract not ready"
_MISSING_AUTH_REASON = "missing authorized context"
_MISSING_AUTH_REF_REASON = "missing authorization reference"
_MISSING_AUTHORIZATION_REASON = "missing authorization binding"
_AUTHORIZATION_NOT_AUTHORIZED_REASON = "authorization not authorized"


@dataclass(frozen=True)
class AuthorizationBindingRecord:
    """Authorization Binding（frozen）：绑定 authorization 引用到 execution contract。

    status ∈ {"BLOCK", "AUTHORIZED"}。
    """

    authorization_reference: str
    target_scope: str
    contract_id: str
    status: str = ""  # "BLOCK" | "AUTHORIZED"
    reason: str = ""


@dataclass(frozen=True)
class EvidenceReceipt:
    """Evidence Receipt（frozen）：执行回执。

    status ∈ {"BLOCK", "RECEIPT_READY"}。
    """

    receipt_id: str
    contract_id: str
    authorized_reference: str
    evidence_ref: Optional[str] = None
    status: str = ""  # "BLOCK" | "RECEIPT_READY"
    reason: str = ""


class ExecutionReceiptBuilder:
    """ExecutionContractRef -> AuthorizationBinding -> EvidenceReceipt 装配（不调用 runner）。

    只读 pulling contract / authorized_context 字段；不修改 source；不扩大 scope；
    不重新判定 verdict / verifier。
    """

    __slots__ = ()

    def bind_authorization(self, contract: Any, authorized_context: Any) -> AuthorizationBindingRecord:
        """将 ExecutionContractRef + authorized_context 装配为 AuthorizationBindingRecord。

        Fail-Closed：contract 缺失 / 非 CONTRACT_READY / authorized_context 缺失 /
        无 authorization 引用 → BLOCK。
        """
        if contract is None:
            return self._auth_block(_MISSING_CONTRACT_REASON)
        if getattr(contract, "status", "") != CONTRACT_READY:
            return self._auth_block(f"{_CONTRACT_NOT_READY_REASON}: {getattr(contract, 'status', '')}")
        if authorized_context is None:
            return self._auth_block(_MISSING_AUTH_REASON)
        auth_ref = self._auth_reference(authorized_context)
        if not auth_ref:
            return self._auth_block(_MISSING_AUTH_REF_REASON)
        return AuthorizationBindingRecord(
            authorization_reference=auth_ref,
            # 精确透传：不扩大 scope。
            target_scope=str(getattr(contract, "target_scope", "")),
            contract_id=str(getattr(contract, "contract_id", "")),
            status=AUTHORIZED,
        )

    def receipt(self, authorization: Any, evidence_ref: Optional[str] = None) -> EvidenceReceipt:
        """将 AuthorizationBindingRecord 装配为 EvidenceReceipt。

        Fail-Closed：authorization 缺失 / 非 AUTHORIZED → BLOCK。
        """
        if authorization is None:
            return self._receipt_block(_MISSING_AUTHORIZATION_REASON)
        if getattr(authorization, "status", "") != AUTHORIZED:
            return self._receipt_block(f"{_AUTHORIZATION_NOT_AUTHORIZED_REASON}: {getattr(authorization, 'status', '')}")
        return EvidenceReceipt(
            receipt_id=self._receipt_id(authorization),
            contract_id=str(getattr(authorization, "contract_id", "")),
            authorized_reference=str(getattr(authorization, "authorization_reference", "")),
            evidence_ref=evidence_ref,
            status=RECEIPT_READY,
        )

    # ------------------------------------------------------------------
    # 内部辅助（只读 pulling，不修改 source）
    # ------------------------------------------------------------------
    @staticmethod
    def _auth_reference(ctx: Any) -> str:
        """authorization 引用：duck typing 读取（authorization_reference / authorized_reference / auth_reference）。"""
        for attr in ("authorization_reference", "authorized_reference", "auth_reference"):
            val = getattr(ctx, attr, None)
            if val:
                return str(val)
        return ""

    @staticmethod
    def _receipt_id(authorization: AuthorizationBindingRecord) -> str:
        """receipt_id：由 authorization_reference + contract_id 确定性派生（SHA-256）。"""
        payload = f"{getattr(authorization, 'authorization_reference', '')}|{getattr(authorization, 'contract_id', '')}".encode("utf-8")
        return hashlib.sha256(payload).hexdigest()

    @staticmethod
    def _auth_block(reason: str) -> AuthorizationBindingRecord:
        """Fail-Closed：构造一个 BLOCK authorization binding。"""
        return AuthorizationBindingRecord(
            authorization_reference="",
            target_scope="",
            contract_id="",
            status=BLOCK,
            reason=reason,
        )

    @staticmethod
    def _receipt_block(reason: str) -> EvidenceReceipt:
        """Fail-Closed：构造一个 BLOCK evidence receipt。"""
        return EvidenceReceipt(
            receipt_id="",
            contract_id="",
            authorized_reference="",
            evidence_ref=None,
            status=BLOCK,
            reason=reason,
        )

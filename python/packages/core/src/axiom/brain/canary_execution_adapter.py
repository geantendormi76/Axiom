# -*- coding: utf-8 -*-
"""
ExecutionRunnerAdapter — ExecutionRequest → ExecutionContractRef 调用边界（AT37-40）。

对齐 Phase 6 Execution Runner Boundary Contract：

    ExecutionRequest（已授权且已通过 gate 的 execution request）
          |
          v
    ExecutionRunnerAdapter（本模块：转换，不调用 runner）
          |
          v
    ExecutionContractRef（frozen；调用契约引用）

职责：
  - 接收已授权且已通过 gate 的 execution request（ExecutionRequest）。
  - 转换为 runner invocation contract（ExecutionContractRef）。
  - 不调用 runner、不触网、不 retry、不 auto-approve、不 scope 扩大。

禁止（结构性保证）：
  - 实际执行 runner（不 import run_targeted_audit；无 run/execute 方法）。
  - socket/http 调用（不 import socket/http/urllib/requests）。
  - scope 扩大（target_scope 精确透传，不做 endswith / 通配 / 父域扩展）。
  - 自动 retry（无循环 / 无重试逻辑）。
  - 自动 approve（CONTRACT_READY 表示「调用契约已装配」，非「批准执行」；不判定 verdict）。
  - 修改 verdict / finding（只读 pulling ExecutionRequest 字段）。
  - 重新计算 verifier / audit digest（透传 audit_context）。

依赖方向（单向）：
  Controller -> RuntimeBoundary -> ExecutionAdapter
  本模块不 import canary_controller / canary_runtime_boundary（避免循环依赖）。

状态：
  - CONTRACT_READY：调用契约已装配，可交由 runner 消费。
  - BLOCK：Fail-Closed（缺 request / scope / 方法 / 授权上下文 / audit 上下文）。
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any, Optional

# 契约状态。
CONTRACT_READY = "CONTRACT_READY"
BLOCK = "BLOCK"

# Fail-Closed 原因。
_MISSING_REQUEST_REASON = "missing execution request"
_MISSING_SCOPE_REASON = "missing target scope"
_MISSING_METHODS_REASON = "no approved methods"
_MISSING_AUTH_REASON = "missing authorized context"
_MISSING_AUDIT_REASON = "missing audit context"


@dataclass(frozen=True)
class ExecutionRequest:
    """Execution Runner 调用请求（已授权且已通过 gate）。

    - target_scope：已授权作用域（精确透传，不扩大）。
    - authorized_context：授权上下文（携带 authorized / verdict 等，只读）。
    - approved_methods：已批准方法（GET/HEAD 等，精确透传）。
    - audit_context：审计上下文（audit_events 等，透传，不重新计算）。
    """

    target_scope: str
    authorized_context: Any
    approved_methods: tuple[str, ...]
    audit_context: Any


@dataclass(frozen=True)
class ExecutionContractRef:
    """Execution Runner 调用契约引用（frozen；由 ExecutionRunnerAdapter 装配）。

    status ∈ {"BLOCK", "CONTRACT_READY"}：
      - CONTRACT_READY：调用契约已装配，可交由 runner 消费。
      - BLOCK：Fail-Closed，refuse prepare。
    """

    contract_id: str
    target_scope: str
    approved_methods: tuple[str, ...]
    evidence_ref: Optional[str] = None
    status: str = ""  # "BLOCK" | "CONTRACT_READY"
    reason: str = ""


class ExecutionRunnerAdapter:
    """ExecutionRequest → ExecutionContractRef 转换（不调用 runner / 不触网 / 不 retry / 不 auto-approve / 不 scope 扩大）。"""

    __slots__ = ()

    def prepare(self, request: Optional[ExecutionRequest]) -> ExecutionContractRef:
        """将 ExecutionRequest 转换为 ExecutionContractRef（Fail-Closed）。

        - 缺 request / scope / 方法 / 授权上下文 / audit 上下文 → BLOCK。
        - 全部齐备 → CONTRACT_READY（scope / 方法精确透传，不扩大）。
        """
        if request is None:
            return self._block(_MISSING_REQUEST_REASON)
        if not request.target_scope:
            return self._block(_MISSING_SCOPE_REASON)
        if not request.approved_methods:
            return self._block(_MISSING_METHODS_REASON)
        if request.authorized_context is None:
            return self._block(_MISSING_AUTH_REASON)
        if request.audit_context is None:
            return self._block(_MISSING_AUDIT_REASON)

        return ExecutionContractRef(
            contract_id=self._contract_id(request),
            # 精确透传：不扩大 scope，不修改方法。
            target_scope=request.target_scope,
            approved_methods=request.approved_methods,
            # evidence 由 EvidenceFinalizer 稍后绑定（本 adapter 不触证）。
            evidence_ref=None,
            status=CONTRACT_READY,
        )

    # ------------------------------------------------------------------
    # 内部辅助（只读 pulling，不修改 source）
    # ------------------------------------------------------------------
    @staticmethod
    def _contract_id(request: ExecutionRequest) -> str:
        """contract_id：由 target_scope + approved_methods 确定性派生（SHA-256）。"""
        payload = f"{request.target_scope}|{','.join(request.approved_methods)}".encode("utf-8")
        return hashlib.sha256(payload).hexdigest()

    @staticmethod
    def _block(reason: str) -> ExecutionContractRef:
        """Fail-Closed：构造一个 BLOCK 契约引用（refuse prepare）。"""
        return ExecutionContractRef(
            contract_id="",
            target_scope="",
            approved_methods=(),
            evidence_ref=None,
            status=BLOCK,
            reason=reason,
        )

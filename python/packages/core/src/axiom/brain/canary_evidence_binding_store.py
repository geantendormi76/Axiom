# -*- coding: utf-8 -*-
"""
Evidence Binding Store 最小持久化存储（AT32）。

对齐 PHASE6-FINAL-EVIDENCE-PACKAGE-BOUNDARY.md：

    EvidenceBindingRecord（AT31）
          |
          v   持久化（append-only）
EvidenceBindingStore（save / load 抽象）

职责：
  - save(binding) -> binding_id：追加新 binding；append-only，禁止覆盖已有。
  - load(binding_id) -> EvidenceBindingRecord：恢复原始字段。

append-only：以 binding_id 为键（由 record 内容确定性派生），禁止覆盖已有 binding。
保存内容只能来自 EvidenceBindingRecord。

Fail-Closed（EvidenceBindingStoreError）：
  - binding=None
  - invalid record（非 EvidenceBindingRecord / status != ALLOW / 缺必填字段）
  - duplicate id（相同内容 → 相同 binding_id）
  - missing id（load 未命中）

禁止（结构性保证）：
  - 修改 binding（EvidenceBindingRecord 为 frozen；仅引用存储）。
  - 重新计算 digest（透传 record.audit_digest）。
  - 重新验证 verifier（透传 record.verifier_signature）。
  - 触网（不 import socket/http/urllib/requests；纯内存，无 I/O）。
  - 写授权文件（不读写 configs/local/authorized_canary.json；无文件 I/O）。
  - 执行 runner（不 import run_targeted_audit）。
  - 修改 reporting/models.py / EvidenceBindingRecord（仅新增独立模块）。

存储抽象为最小实现：内存 append-only dict（key=binding_id）。这是「持久化边界」的
最小抽象，后续可替换为文件/数据库后端而不改变 save/load 语义。
"""
from __future__ import annotations

import hashlib
from typing import Any, Optional

from axiom.brain.canary_evidence_binding import EvidenceBindingRecord


class EvidenceBindingStoreError(Exception):
    """证据绑定存储层错误（Fail-Closed）。"""


class EvidenceBindingStore:
    """EvidenceBindingRecord 最小持久化存储（append-only）。

    - save(binding) -> binding_id：追加新 binding；禁止覆盖已有。
    - load(binding_id) -> EvidenceBindingRecord：恢复原始字段。

    内存 append-only dict（key=binding_id）：binding_id 由 record 内容确定性派生，
    相同内容 → 相同 id → 覆盖被拒绝（append-only 语义）。"""

    def __init__(self) -> None:
        self._index: dict[str, EvidenceBindingRecord] = {}

    # ------------------------------------------------------------------
    # 公开接口
    # ------------------------------------------------------------------
    def save(self, binding: Optional[Any]) -> str:
        """追加保存一个 EvidenceBindingRecord，返回其 binding_id。

        Fail-Closed：binding=None / invalid record / duplicate id →
        抛 EvidenceBindingStoreError。"""
        self._validate(binding)
        binding_id = self._binding_id(binding)
        if binding_id in self._index:
            # append-only：禁止覆盖已有 binding。
            raise EvidenceBindingStoreError(f"duplicate binding id: {binding_id}")
        # 仅引用存储（record 为 frozen，不可被修改）。
        self._index[binding_id] = binding
        return binding_id

    def load(self, binding_id: str) -> EvidenceBindingRecord:
        """恢复 binding_id 对应的 EvidenceBindingRecord。

        Fail-Closed：missing id → 抛 EvidenceBindingStoreError。"""
        if binding_id is None or binding_id not in self._index:
            raise EvidenceBindingStoreError(f"binding not found: {binding_id}")
        return self._index[binding_id]

    # ------------------------------------------------------------------
    # 内部辅助（只读 pulling，不修改 source；不重新计算 digest / 不重新验证 verifier）
    # ------------------------------------------------------------------
    def _validate(self, binding: Any) -> None:
        """验证 binding 合法性（Fail-Closed）。"""
        if binding is None:
            raise EvidenceBindingStoreError("binding is None")
        if not isinstance(binding, EvidenceBindingRecord):
            raise EvidenceBindingStoreError("invalid binding record type")
        if getattr(binding, "status", "") != "ALLOW":
            raise EvidenceBindingStoreError("binding not allowed")
        if not binding.evidence_anchor or not binding.audit_digest or not binding.verifier_signature:
            raise EvidenceBindingStoreError("binding missing required fields")

    @staticmethod
    def _binding_id(record: EvidenceBindingRecord) -> str:
        """binding_id：由 record 内容确定性派生（SHA-256）；相同内容 → 相同 id。

        仅透传 record 字段，不重新计算 digest / 不重新验证 verifier。"""
        payload = (
            f"{record.evidence_anchor}|{record.audit_digest}|"
            f"{record.verifier_signature}|{record.created_from_final_package}"
        ).encode("utf-8")
        return hashlib.sha256(payload).hexdigest()

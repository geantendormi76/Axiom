# -*- coding: utf-8 -*-
"""
Evidence Binding Store 最小持久化存储契约（AT32）。

对齐 PHASE6-FINAL-EVIDENCE-PACKAGE-BOUNDARY.md：

    EvidenceBindingRecord（AT31）
          |
          v   持久化（append-only）
EvidenceBindingStore（save / load 抽象）

事实 A（save/load roundtrip）：save(binding) 返回 binding_id；load(binding_id) 恢复相同
    evidence_anchor / audit_digest / verifier_signature / fingerprint(created_from_final_package)。
事实 B（duplicate binding reject）：保存相同内容（→ 相同 binding_id）→ 拒绝。
事实 C（invalid binding reject）：binding=None / status != ALLOW / 缺必填字段 → 拒绝。
事实 D（record 不可变）：EvidenceBindingRecord 为 frozen；save 不修改 binding。
事实 E（无网络）：模块命名空间不含 requests/httpx/socket/urllib。
事实 G（无 authorization write）：save 不创建 configs/local/authorized_canary.json。

不变量：
  - append-only：以 binding_id 为键，禁止覆盖已有 binding。
  - 保存内容只能来自 EvidenceBindingRecord。
  - 禁止修改 binding / 重新计算 digest / 重新验证 verifier（仅透传 record 字段）。

Fail-Closed：binding=None / invalid record / duplicate id → EvidenceBindingStoreError。

RED 证明（实现前运行）：
    ModuleNotFoundError: No module named 'axiom.brain.canary_evidence_binding_store'
"""

import os
import sys
import unittest
from pathlib import Path

# 确保 core/src 可导入（与 pytest pythonpath 一致；独立运行时兜底）。
_CORE_SRC = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "..", "packages", "core", "src",
)
if _CORE_SRC not in sys.path:
    sys.path.insert(0, _CORE_SRC)

from axiom.brain.canary_evidence_binding import EvidenceBindingRecord  # noqa: E402
from axiom.brain.canary_evidence_binding_store import (  # noqa: E402
    EvidenceBindingStore,
    EvidenceBindingStoreError,
)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------
def _record(**kw) -> EvidenceBindingRecord:
    """构造一个 ALLOW 状态的 EvidenceBindingRecord（可覆盖字段）。"""
    base = dict(
        evidence_anchor="evidence-1",
        audit_digest="deadbeef",
        verifier_signature="v1@2026-10-11T00:00:00+00:00",
        created_from_final_package="access_control:bypass",
        status="ALLOW",
        reason="",
    )
    base.update(kw)
    return EvidenceBindingRecord(**base)


class EvidenceBindingStoreContractTests(unittest.TestCase):
    """EvidenceBindingStore 存储层契约。"""

    def setUp(self) -> None:
        self.store = EvidenceBindingStore()

    # ---- 事实 A：save/load roundtrip ----
    def test_01_save_load_roundtrip(self) -> None:
        rec = _record()
        bid = self.store.save(rec)
        self.assertIsInstance(bid, str)
        self.assertTrue(bid)
        loaded = self.store.load(bid)
        self.assertEqual(loaded.evidence_anchor, rec.evidence_anchor)
        self.assertEqual(loaded.audit_digest, rec.audit_digest)
        self.assertEqual(loaded.verifier_signature, rec.verifier_signature)
        # fingerprint 即 created_from_final_package（AT31 由 ref.fingerprint 装配）。
        self.assertEqual(loaded.created_from_final_package, rec.created_from_final_package)

    def test_02_load_missing_id_reject(self) -> None:
        with self.assertRaises(EvidenceBindingStoreError):
            self.store.load("nonexistent-id")

    # ---- 事实 B：duplicate binding reject ----
    def test_03_duplicate_binding_reject(self) -> None:
        self.store.save(_record())
        with self.assertRaises(EvidenceBindingStoreError):
            self.store.save(_record())  # 相同内容 → 相同 binding_id → 覆盖被拒绝（append-only）

    def test_04_append_only_distinct_records(self) -> None:
        b1 = self.store.save(_record(audit_digest="aaa"))
        b2 = self.store.save(_record(audit_digest="bbb"))
        self.assertNotEqual(b1, b2)
        self.assertEqual(self.store.load(b1).audit_digest, "aaa")
        self.assertEqual(self.store.load(b2).audit_digest, "bbb")

    # ---- 事实 C：invalid binding reject ----
    def test_05_none_binding_reject(self) -> None:
        with self.assertRaises(EvidenceBindingStoreError):
            self.store.save(None)

    def test_06_not_allowed_binding_reject(self) -> None:
        with self.assertRaises(EvidenceBindingStoreError):
            self.store.save(_record(status="BLOCK", reason="fail-closed"))

    def test_07_missing_required_fields_reject(self) -> None:
        with self.assertRaises(EvidenceBindingStoreError):
            self.store.save(_record(evidence_anchor=""))
        with self.assertRaises(EvidenceBindingStoreError):
            self.store.save(_record(audit_digest=""))
        with self.assertRaises(EvidenceBindingStoreError):
            self.store.save(_record(verifier_signature=""))

    # ---- 事实 D：record 不可变 ----
    def test_08_record_immutable_after_save(self) -> None:
        rec = _record()
        bid = self.store.save(rec)
        with self.assertRaises(AttributeError):
            rec.evidence_anchor = "mutated"  # type: ignore[misc]
        # store 中保存的记录未被修改。
        self.assertEqual(self.store.load(bid).evidence_anchor, "evidence-1")

    # ---- 事实 E：无网络 ----
    def test_09_no_network_imports(self) -> None:
        import axiom.brain.canary_evidence_binding_store as mod
        forbidden = {"requests", "httpx", "socket", "urllib"}
        self.assertTrue(forbidden.isdisjoint(set(vars(mod).keys())),
                        f"network modules leaked: {forbidden & set(vars(mod).keys())}")

    # ---- 事实 G：无 authorization write ----
    def test_10_no_authorization_file_written(self) -> None:
        ow, ob = Path.write_text, Path.write_bytes

        def _w(self: Path, *a, **k) -> int:
            raise RuntimeError("store wrote a file")

        def _wb(self: Path, *a, **k) -> int:
            raise RuntimeError("store wrote bytes")

        Path.write_text, Path.write_bytes = _w, _wb
        try:
            bid = self.store.save(_record())
            self.store.load(bid)
            self.store.save(_record(audit_digest="ccc"))
        finally:
            Path.write_text, Path.write_bytes = ow, ob
        self.assertTrue(True)


if __name__ == "__main__":
    unittest.main()

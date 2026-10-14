# -*- coding: utf-8 -*-
"""
审计契约四字段（decision / reason / gate_factors / invariant_checksum）契约测试。

对齐 CANARY-AUDIT-RECORD-CONTRACT.md 与 PHASE6-AUDIT-RECORD-RUNTIME-ALIGNMENT.md，
并落实「四因子真实状态语义」不变量：

  - decision ∈ {ALLOW, BLOCK}，四布尔全真 ⇔ ALLOW，任一为假 ⇔ BLOCK。
  - reason 非空。
  - gate_factors = 四因子元组 (artifact_valid, scope_valid, roe_valid, verifier_ready)，
    元素类型 bool | None。
  - 局部决策（record）：自身因子为真实布尔、其余为 None；不得默认为 True。
  - promotion 为独立晋级边：四因子全 None，不得把 passed 复制到四个全局因子。
  - 整体决策（record_overall_decision）：四个因子均为真实布尔；缺失/未知不得 ALLOW。
  - invariant_checksum = SHA-256 over deterministic serialization of gate_factors
    （准确覆盖 None 与布尔值；可复现、防篡改）。
  - 审计记录经既有 Append-only 机制持久化（invariant_checksum 纳入 audit_digest，
    经 EvidenceBindingStore Append-only 落盘）。

本测试只覆盖审计数据契约，不重实现 CanaryController / 触发链 / EvidenceFinalizer。
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from axiom.brain.canary_audit_adapter import (  # noqa: E402
    ALLOW,
    BLOCK,
    GATE_FACTORS_ORDER,
    GateContractError,
    CanaryAuditAdapter,
    canonical_gate_factors,
    compute_invariant_checksum,
    evaluate_gate_decision,
    verify_invariant_checksum,
)
from axiom.brain.canary_evidence_binding_store import (  # noqa: E402
    EvidenceBindingRecord,
    EvidenceBindingStore,
    EvidenceBindingStoreError,
)
from axiom.brain.canary_evidence_finalizer import (  # noqa: E402
    EvidenceFinalizer,
)


def _pass(gate: str, reason: str = ""):
    """构造一个 passed=True 的 GateDecision（duck typing：adapter 只读 .gate/.passed/.reason）。"""
    return type("GateDecision", (), {"gate": gate, "passed": True, "reason": reason})()


def _fail(gate: str, reason: str = ""):
    """构造一个 passed=False 的 GateDecision。"""
    return type("GateDecision", (), {"gate": gate, "passed": False, "reason": reason})


class AuditContractTest(unittest.TestCase):
    """审计契约四字段契约。"""

    def setUp(self):
        self.adapter = CanaryAuditAdapter()

    # ------------------------------------------------------------------
    # 场景 1：四因子全真 -> ALLOW + 校验值可复现
    # ------------------------------------------------------------------
    def test_01_all_factors_true_allows_and_checksum_reproducible(self):
        decision, checksum = evaluate_gate_decision(
            {"artifact_valid": True, "scope_valid": True, "roe_valid": True, "verifier_ready": True}
        )
        self.assertEqual(decision, ALLOW)
        # 可复现：相同因子 -> 相同校验值（字典 / 元组两种输入等价）。
        self.assertEqual(
            checksum,
            compute_invariant_checksum(
                {"artifact_valid": True, "scope_valid": True, "roe_valid": True, "verifier_ready": True}
            ),
        )
        self.assertEqual(
            checksum,
            compute_invariant_checksum((True, True, True, True)),
        )

    # ------------------------------------------------------------------
    # 场景 2：任一因子为假 -> BLOCK
    # ------------------------------------------------------------------
    def test_02_any_factor_false_blocks(self):
        for i, key in enumerate(GATE_FACTORS_ORDER):
            factors = {name: (name == key) for name in GATE_FACTORS_ORDER}
            decision, checksum = evaluate_gate_decision(factors)
            self.assertEqual(decision, BLOCK, msg=f"factor {key} false -> BLOCK")
            # 校验值与因子一致。
            self.assertTrue(verify_invariant_checksum(factors, checksum))

    # ------------------------------------------------------------------
    # 场景 3：invariant_checksum 随因子改变（防篡改）
    # ------------------------------------------------------------------
    def test_03_checksum_changes_with_factor(self):
        base = (True, True, True, True)
        changed = (True, True, False, True)
        self.assertNotEqual(
            compute_invariant_checksum(base),
            compute_invariant_checksum(changed),
        )

    # ------------------------------------------------------------------
    # 场景 4：verify_invariant_checksum 匹配返回 True，篡改返回 False
    # ------------------------------------------------------------------
    def test_04_verify_checksum_match_and_tamper(self):
        factors = (True, False, True, True)
        good = compute_invariant_checksum(factors)
        self.assertTrue(verify_invariant_checksum(factors, good))
        # 篡改校验值 -> 不匹配。
        self.assertFalse(verify_invariant_checksum(factors, "deadbeef"))
        # 篡改因子 -> 不匹配。
        self.assertFalse(verify_invariant_checksum((True, True, True, True), good))

    # ------------------------------------------------------------------
    # 场景 5：缺失因子 / 非布尔 -> GateContractError（不产生 ALLOW）
    # ------------------------------------------------------------------
    def test_05_missing_or_nonbool_raises(self):
        # 缺失因子。
        with self.assertRaises(GateContractError):
            canonical_gate_factors({"artifact_valid": True})
        # 非布尔（int 伪布尔被拒绝）。
        with self.assertRaises(GateContractError):
            canonical_gate_factors({"artifact_valid": 1, "scope_valid": True, "roe_valid": True, "verifier_ready": True})
        # 数量不符。
        with self.assertRaises(GateContractError):
            canonical_gate_factors((True, True))
        # 缺失因子时 evaluate_gate_decision 不产生 ALLOW。
        with self.assertRaises(GateContractError):
            evaluate_gate_decision({"artifact_valid": True})

    # ------------------------------------------------------------------
    # 场景 6：record() 局部决策 —— 自身因子真实，其余为 None（不得默认为 True）
    # ------------------------------------------------------------------
    def test_06_record_local_decision_unknown_factors_are_none(self):
        # authorization passing -> 局部决策：artifact_valid=True（真实），其余 None。
        ev = self.adapter.record(_pass("authorization", reason="artifact ok"))
        self.assertEqual(ev.decision, ALLOW)
        self.assertEqual(ev.gate_name, "authorization")
        self.assertEqual(ev.reason, "artifact ok")
        self.assertEqual(len(ev.gate_factors), 4)
        # 元素类型为 bool | None（不得全为 bool）。
        self.assertTrue(all(isinstance(f, (bool, type(None))) for f in ev.gate_factors))
        self.assertEqual(ev.gate_factors, (True, None, None, None))
        self.assertEqual(ev.invariant_checksum, compute_invariant_checksum(ev.gate_factors))

        # roe failing -> roe_valid=False（真实），其余 None。
        ev2 = self.adapter.record(_fail("roe", reason="policy violated"))
        self.assertEqual(ev2.decision, BLOCK)
        self.assertEqual(ev2.gate_factors, (None, None, False, None))
        self.assertEqual(ev2.invariant_checksum, compute_invariant_checksum(ev2.gate_factors))
        self.assertTrue(verify_invariant_checksum(ev2.gate_factors, ev2.invariant_checksum))

    # ------------------------------------------------------------------
    # 场景 6b：scope / verification 分别只反映其对应门禁的真实结果
    # ------------------------------------------------------------------
    def test_06b_scope_and_verification_reflect_only_own_gate(self):
        scope_ev = self.adapter.record(_pass("scope", reason="in scope"))
        self.assertEqual(scope_ev.gate_factors, (None, True, None, None))
        self.assertEqual(scope_ev.decision, ALLOW)

        ver_ev = self.adapter.record(_fail("verification", reason="not verified"))
        self.assertEqual(ver_ev.gate_factors, (None, None, None, False))
        self.assertEqual(ver_ev.decision, BLOCK)

    # ------------------------------------------------------------------
    # 场景 6c：promotion 为独立晋级边 —— 四因子全 None，不得把 passed 复制过去
    # ------------------------------------------------------------------
    def test_06c_promotion_does_not_fill_global_factors(self):
        # promotion passing -> 局部决策 ALLOW，但四因子全 None（promotion 不属于四因子）。
        ev = self.adapter.record(_pass("promotion", reason="promoted"))
        self.assertEqual(ev.decision, ALLOW)
        self.assertEqual(ev.gate_name, "promotion")
        self.assertEqual(ev.gate_factors, (None, None, None, None))
        # 与 authorization passing 的校验值不同（后者 artifact_valid=True）。
        self.assertNotEqual(
            ev.invariant_checksum,
            self.adapter.record(_pass("authorization")).invariant_checksum,
        )

    # ------------------------------------------------------------------
    # 场景 7：整体决策（record_overall_decision）—— 完整四因子真实布尔
    # ------------------------------------------------------------------
    def test_07_overall_decision_requires_complete_real_factors(self):
        # 完整四因子全真 -> ALLOW。
        ok = self.adapter.record_overall_decision(
            {"artifact_valid": True, "scope_valid": True, "roe_valid": True, "verifier_ready": True}
        )
        self.assertEqual(ok.decision, ALLOW)
        self.assertEqual(ok.gate_name, "overall")
        self.assertEqual(ok.gate_factors, (True, True, True, True))
        self.assertTrue(all(isinstance(f, bool) for f in ok.gate_factors))
        self.assertEqual(ok.invariant_checksum, compute_invariant_checksum(ok.gate_factors))

        # 任一真实因子为假 -> BLOCK，且 reason 指明失败因子。
        bad = self.adapter.record_overall_decision(
            {"artifact_valid": True, "scope_valid": False, "roe_valid": True, "verifier_ready": True}
        )
        self.assertEqual(bad.decision, BLOCK)
        self.assertIn("scope_valid", bad.reason)

        # 缺失 / None 因子 -> GateContractError（Fail-Closed，不生成整体 ALLOW）。
        with self.assertRaises(GateContractError):
            self.adapter.record_overall_decision({"artifact_valid": True})
        with self.assertRaises(GateContractError):
            self.adapter.record_overall_decision(
                {"artifact_valid": None, "scope_valid": True, "roe_valid": True, "verifier_ready": True}
            )

    # ------------------------------------------------------------------
    # 场景 8：None 与布尔值的规范化序列化确定性；状态改变后原 checksum 校验失败
    # ------------------------------------------------------------------
    def test_08_none_serialization_deterministic_and_tamper_detectable(self):
        local = (True, None, None, None)
        # 确定性：相同状态 -> 相同校验值。
        self.assertEqual(compute_invariant_checksum(local), compute_invariant_checksum(list(local)))
        # None 参与序列化：与全真校验值不同。
        self.assertNotEqual(
            compute_invariant_checksum(local),
            compute_invariant_checksum((True, True, True, True)),
        )
        # 状态改变（None -> True）-> 原 checksum 校验失败。
        changed = (True, True, None, None)
        good = compute_invariant_checksum(local)
        self.assertFalse(verify_invariant_checksum(changed, good))

    # ------------------------------------------------------------------
    # 场景 9：审计记录经既有 Append-only 机制持久化（invariant_checksum 纳入 audit_digest）
    # ------------------------------------------------------------------
    def test_09_audit_record_persisted_via_append_only_store(self):
        # 构造审计事件（含 invariant_checksum，局部决策语义）。
        events = [
            self.adapter.record(_pass("authorization", reason="ok")),
            self.adapter.record(_pass("scope", reason="ok")),
            self.adapter.record(_pass("roe", reason="ok")),
            self.adapter.record(_pass("verification", reason="verified")),
        ]
        # audit_digest 并入 invariant_checksum。
        digest = EvidenceFinalizer._digest_audit_events(events)
        self.assertTrue(digest)
        self.assertTrue(all(e.invariant_checksum for e in events))

        # 经 EvidenceBindingStore Append-only 落盘。
        store = EvidenceBindingStore()
        record = EvidenceBindingRecord(
            evidence_anchor="anchor-1",
            audit_digest=digest,
            verifier_signature="sig-1",
            created_from_final_package="final-1",
            status="ALLOW",
            reason="all gates passed",
        )
        binding_id = store.save(record)
        self.assertTrue(binding_id)  # 确定性派生的非空 id
        # 恢复：invariant_checksum 经 audit_digest 落盘。
        recovered = store.load(binding_id)
        self.assertIsNotNone(recovered)
        self.assertEqual(recovered.audit_digest, digest)
        # Append-only：同内容二次保存 -> duplicate id 被拒绝（不覆盖）。
        with self.assertRaises(EvidenceBindingStoreError):
            store.save(record)
        # 恢复内容不变。
        self.assertEqual(store.load(binding_id).audit_digest, digest)


if __name__ == "__main__":
    unittest.main()

# -*- coding: utf-8 -*-
"""
Evidence Binding 最小持久化绑定层契约（AT31）。

对齐 PHASE6-FINAL-EVIDENCE-PACKAGE-BOUNDARY.md：

    FinalEvidencePackageRef（AT30）
          |
          v   绑定（只读装配）
EvidenceBindingRecord（不可变；Fail-Closed）

事实 A（完整 binding 成功）：evidence_anchor / audit_digest / verifier_signature /
    created_from_final_package 齐备时，返回 EvidenceBindingRecord(status="ALLOW")。
事实 B（缺 evidence anchor → fail closed）：BLOCK "missing evidence anchor"。
事实 C（缺 audit digest → fail closed）：BLOCK "missing audit digest"。
事实 D（缺 verifier signature → fail closed）：BLOCK "missing verifier signature"。
事实 E（record 不可变）：frozen dataclass，赋值抛 AttributeError。
事实 F（无网络）：模块命名空间不含 requests/httpx/socket/urllib。
事实 G（无 authorization write）：binding 不创建 configs/local/authorized_canary.json。

不变量：
  - audit_digest 必须来自已有 GateAuditEvent digest（透传 FinalEvidencePackageRef.audit_digest，
    不重新生成）。
  - verifier_signature 必须来自已有 verification 信息（透传 verifier_id + verified_at，
    不自己验证 finding / 不自己生成 verdict）。
  - 不修改 evidence source。

RED 证明（实现前运行）：
    ModuleNotFoundError: No module named 'axiom.brain.canary_evidence_binding'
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

from axiom.brain.canary_evidence_finalizer import FinalEvidencePackageRef  # noqa: E402
from axiom.brain.canary_evidence_binding import (  # noqa: E402
    EvidenceBinding,
    EvidenceBindingRecord,
)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------
def _ref(**kw) -> FinalEvidencePackageRef:
    """构造一个 ALLOW 状态的 FinalEvidencePackageRef（可覆盖字段）。"""
    base = dict(
        terminal_state="COMPLETED",
        status="ALLOW",
        finding_id="FINDING-001",
        fingerprint="access_control:bypass",
        audit_digest="d1",
        verification_verdict="VERIFIED",
        verifier_id="v1",
        verified_at="2026-10-11T00:00:00+00:00",
        evidence_refs=("evidence-1",),
        trace_anchor=("sink:app.js:42",),
        execution_trace_ref="output/execution.jsonl",
        execution_evidence_ref="",
        package_title="IDOR on /api/order",
    )
    base.update(kw)
    return FinalEvidencePackageRef(**base)


class EvidenceBindingContractTests(unittest.TestCase):
    """EvidenceBindingRecord 绑定层契约。"""

    def setUp(self) -> None:
        self.binding = EvidenceBinding()

    # ---- 事实 A：完整 binding 成功 ----
    def test_01_complete_binding_success(self) -> None:
        rec = self.binding.bind(_ref())
        self.assertEqual(rec.status, "ALLOW")
        self.assertEqual(rec.evidence_anchor, "evidence-1")
        self.assertEqual(rec.audit_digest, "d1")
        self.assertEqual(rec.verifier_signature, "v1@2026-10-11T00:00:00+00:00")
        self.assertEqual(rec.created_from_final_package, "access_control:bypass")

    def test_02_audit_digest_passes_through_not_regenerated(self) -> None:
        rec = self.binding.bind(_ref(audit_digest="deadbeef"))
        self.assertEqual(rec.audit_digest, "deadbeef",
                         "audit_digest must pass through from final package, not self-generated")

    def test_03_verifier_signature_from_existing_verification(self) -> None:
        rec = self.binding.bind(_ref(verifier_id="v2", verified_at="2026-10-12T00:00:00+00:00"))
        self.assertEqual(rec.verifier_signature, "v2@2026-10-12T00:00:00+00:00",
                         "verifier_signature must derive from existing verification, not self-generated")

    def test_04_anchor_combines_execution_evidence_ref(self) -> None:
        rec = self.binding.bind(_ref(evidence_refs=("e1",), execution_evidence_ref="exec-evidence"))
        self.assertEqual(rec.evidence_anchor, "e1,exec-evidence")

    # ---- 事实 B/C/D：缺字段 → fail closed ----
    def test_05_missing_evidence_anchor_fail_closed(self) -> None:
        rec = self.binding.bind(_ref(evidence_refs=(), execution_evidence_ref=""))
        self.assertEqual(rec.status, "BLOCK")
        self.assertIn("missing evidence anchor", rec.reason)

    def test_06_missing_audit_digest_fail_closed(self) -> None:
        rec = self.binding.bind(_ref(audit_digest=""))
        self.assertEqual(rec.status, "BLOCK")
        self.assertIn("missing audit digest", rec.reason)

    def test_07_missing_verifier_signature_fail_closed(self) -> None:
        rec = self.binding.bind(_ref(verifier_id="", verified_at=""))
        self.assertEqual(rec.status, "BLOCK")
        self.assertIn("missing verifier signature", rec.reason)

    def test_08_missing_final_package_ref_fail_closed(self) -> None:
        rec = self.binding.bind(None)
        self.assertEqual(rec.status, "BLOCK")
        self.assertIn("missing final evidence package ref", rec.reason)

    def test_09_blocked_final_package_ref_fails_closed(self) -> None:
        rec = self.binding.bind(_ref(status="BLOCK"))
        self.assertEqual(rec.status, "BLOCK")
        self.assertIn("final evidence package not allowed", rec.reason)

    # ---- 事实 E：record 不可变 ----
    def test_10_record_immutable(self) -> None:
        rec = self.binding.bind(_ref())
        with self.assertRaises(AttributeError):
            rec.evidence_anchor = "x"  # type: ignore[misc]

    # ---- 事实 F：无网络 ----
    def test_11_no_network_imports(self) -> None:
        import axiom.brain.canary_evidence_binding as mod
        forbidden = {"requests", "httpx", "socket", "urllib"}
        self.assertTrue(forbidden.isdisjoint(set(vars(mod).keys())),
                        f"network modules leaked: {forbidden & set(vars(mod).keys())}")

    # ---- 事实 G：无 authorization write ----
    def test_12_no_authorization_file_written(self) -> None:
        ow, ob = Path.write_text, Path.write_bytes

        def _w(self: Path, *a, **k) -> int:
            raise RuntimeError("binding wrote a file")

        def _wb(self: Path, *a, **k) -> int:
            raise RuntimeError("binding wrote bytes")

        Path.write_text, Path.write_bytes = _w, _wb
        try:
            self.binding.bind(_ref())
            self.binding.bind(_ref(status="BLOCK"))
            self.binding.bind(None)
        finally:
            Path.write_text, Path.write_bytes = ow, ob
        self.assertTrue(True)


if __name__ == "__main__":
    unittest.main()

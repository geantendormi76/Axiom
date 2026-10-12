# -*- coding: utf-8 -*-
"""
Canary Evidence Commit Integration 契约（Phase 10-A = Canary Evidence Commit Integration Contract）。

连接已有 EvidenceCommitBoundary：
CanaryRuntimeEvidenceRecord -> EvidenceCommitRequest -> EvidenceCommitRef。

原则：
  - 复用已有 EvidenceCommitBoundary（不新增 EvidenceStore / 不新增 Evidence Kernel）。
  - 只连接已有 EvidenceCommitBoundary（不创建新 commit 机制）。
  - 不调用真实 EvidenceStore.write()。

目标链：
  CanaryRuntimeEvidenceRecord -> EvidenceCommitRequest -> EvidenceCommitRef。

禁止：新增 EvidenceStore / 新增 Evidence Kernel / 创建 Finding / 提交 bounty / 真实目标执行。

禁止：requests/httpx/socket/urllib / filesystem / Finding() / FindingStore /
EvidenceStore.write() / bounty submit / PromotionGate / IndependentVerifier。

依赖方向（单向，禁止 Controller 直接 import canary_evidence_commit_integration）：
    Controller -> RuntimeBoundary -> CanaryEvidenceCommitAdapter -> EvidenceCommitBoundary

事实 1（valid runtime_evidence_record → EVIDENCE_COMMIT_READY）：adapter.commit(valid request) → EVIDENCE_COMMIT_READY。
事实 2（request is None → BLOCK）：adapter.commit(None) → BLOCK。
事实 3（runtime_evidence_record is None → BLOCK）：adapter.commit(runtime_evidence_record=None request) → BLOCK。
事实 4（capture_status != EVIDENCE_CAPTURE_READY → BLOCK）：adapter.commit(无效 capture status record) → BLOCK。
事实 5（evidence_reference missing → BLOCK）：adapter.commit(evidence_reference="" request) → BLOCK。
事实 6（frozen immutable）：CanaryEvidenceCommitResult 为 frozen dataclass，赋值抛 AttributeError。
事实 7（Controller 不直接 import canary_evidence_commit_integration）：Controller 不 import 本模块。
事实 8（RuntimeBoundary 单向依赖）：RuntimeBoundary import 本模块；Controller 不 import。
事实 9（RuntimeBoundary 委托）：RuntimeBoundary.prepare_canary_evidence_commit 委托 commit。
事实 10（adapter 未接线 → BLOCK）：RuntimeBoundary 未配 adapter → BLOCK。
事实 11（无 network）：本模块不 import requests/httpx/socket/urllib。
事实 12（无 filesystem）：本模块不 import os/json/Path；源码无 open(。
事实 13（不创建 Finding）：本模块不 import findings；源码无 Finding(。
事实 14（不提交 bounty）：本模块不引用 submit_bounty / bounty API。
事实 15（不调用 PromotionGate）：本模块不 import PromotionGate；源码无 .promote(。
事实 16（不调用 IndependentVerifier）：本模块不 import IndependentVerifier；源码无 .verify(。

RED 证明（实现前运行）：
    ModuleNotFoundError: No module named 'axiom.brain.canary_evidence_commit_integration'
"""

import os
import re
import sys
import unittest
import inspect
from typing import Any

_CORE_SRC = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "..", "packages", "core", "src",
)
if _CORE_SRC not in sys.path:
    sys.path.insert(0, _CORE_SRC)


def _strip_docstrings(source: str) -> str:
    """移除所有 triple-quote 字符串（docstring），仅保留代码文本避免 docstring 假阳性。"""
    return re.sub(r'""".*?"""', '', source, flags=re.S)


from axiom.brain.canary_evidence_commit_integration import (  # noqa: E402
    EVIDENCE_COMMIT_READY,
    EVIDENCE_COMMIT_BLOCKED,
    CanaryEvidenceCommitAdapter,
    CanaryEvidenceCommitResult,
)
from axiom.brain.canary_runtime_evidence import (  # noqa: E402
    EVIDENCE_CAPTURE_READY,
    CanaryRuntimeEvidenceRecord,
)
from axiom.brain.canary_evidence_commit import EvidenceCommitBoundary  # noqa: E402
from axiom.brain.canary_runtime_boundary import CanaryRuntimeBoundary  # noqa: E402
from axiom.brain.canary_controller import CanaryController  # noqa: E402


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------
def _evidence_record(**kw) -> CanaryRuntimeEvidenceRecord:
    base = dict(
        target_identity="ikuai8.com",
        scope="all",
        runtime_status="RUNTIME_EXECUTION_READY",
        evidence_reference="ev-123",
        capture_status=EVIDENCE_CAPTURE_READY,
        reason="",
    )
    base.update(kw)
    return CanaryRuntimeEvidenceRecord(**base)


def _request(runtime_evidence_record: Any) -> Any:
    from axiom.brain.canary_evidence_commit_integration import CanaryEvidenceCommitRequest
    return CanaryEvidenceCommitRequest(runtime_evidence_record=runtime_evidence_record)


class CanaryEvidenceCommitAdapterContractTests(unittest.TestCase):
    """Canary Evidence Commit Integration 契约。"""

    def setUp(self) -> None:
        # 复用已有 EvidenceCommitBoundary（不新增 EvidenceStore / 不新增 Evidence Kernel）。
        self.evidence_commit_boundary = EvidenceCommitBoundary()

    # ---- 事实 1：valid runtime_evidence_record → EVIDENCE_COMMIT_READY ----
    def test_01_valid_allows_ready(self) -> None:
        adapter = CanaryEvidenceCommitAdapter(evidence_commit_boundary=self.evidence_commit_boundary)
        result = adapter.commit(_request(_evidence_record()))
        self.assertEqual(result.commit_status, EVIDENCE_COMMIT_READY)
        self.assertIsNotNone(result.evidence_commit_ref)

    # ---- 事实 2：request is None → BLOCK ----
    def test_02_missing_request_blocks(self) -> None:
        adapter = CanaryEvidenceCommitAdapter(evidence_commit_boundary=self.evidence_commit_boundary)
        result = adapter.commit(None)
        self.assertEqual(result.commit_status, EVIDENCE_COMMIT_BLOCKED)

    # ---- 事实 3：runtime_evidence_record is None → BLOCK ----
    def test_03_missing_runtime_evidence_blocks(self) -> None:
        adapter = CanaryEvidenceCommitAdapter(evidence_commit_boundary=self.evidence_commit_boundary)
        result = adapter.commit(_request(runtime_evidence_record=None))
        self.assertEqual(result.commit_status, EVIDENCE_COMMIT_BLOCKED)

    # ---- 事实 4：capture_status != EVIDENCE_CAPTURE_READY → BLOCK ----
    def test_04_wrong_capture_status_blocks(self) -> None:
        adapter = CanaryEvidenceCommitAdapter(evidence_commit_boundary=self.evidence_commit_boundary)
        result = adapter.commit(_request(_evidence_record(capture_status="BLOCK")))
        self.assertEqual(result.commit_status, EVIDENCE_COMMIT_BLOCKED)

    # ---- 事实 5：evidence_reference missing → BLOCK ----
    def test_05_missing_evidence_reference_blocks(self) -> None:
        adapter = CanaryEvidenceCommitAdapter(evidence_commit_boundary=self.evidence_commit_boundary)
        result = adapter.commit(_request(_evidence_record(evidence_reference="")))
        self.assertEqual(result.commit_status, EVIDENCE_COMMIT_BLOCKED)

    # ---- 事实 6：frozen immutable ----
    def test_06_frozen_immutable(self) -> None:
        adapter = CanaryEvidenceCommitAdapter(evidence_commit_boundary=self.evidence_commit_boundary)
        result = adapter.commit(_request(_evidence_record()))
        with self.assertRaises(AttributeError):
            result.commit_status = "BLOCK"  # type: ignore[misc]

    # ---- 事实 7：Controller 不直接 import canary_evidence_commit_integration ----
    def test_07_controller_no_direct_import(self) -> None:
        import axiom.brain.canary_controller as c
        leaked = {"canary_evidence_commit_integration", "CanaryEvidenceCommitAdapter",
                  "CanaryEvidenceCommitResult", "CanaryEvidenceCommitRequest"}
        self.assertTrue(leaked.isdisjoint(set(vars(c).keys())),
                        f"controller has canary_evidence_commit_integration import: {leaked & set(vars(c).keys())}")

    # ---- 事实 8：RuntimeBoundary 单向依赖 ----
    def test_08_runtime_boundary_one_way_dependency(self) -> None:
        import axiom.brain.canary_runtime_boundary as rb
        import axiom.brain.canary_controller as c
        self.assertIn("CanaryEvidenceCommitAdapter", set(vars(rb).keys()),
                      "runtime boundary must import canary_evidence_commit_integration (one-way)")
        self.assertNotIn("canary_evidence_commit_integration", set(vars(c).keys()),
                      "controller must NOT import canary_evidence_commit_integration")

    # ---- 事实 9：RuntimeBoundary 委托 ----
    def test_09_runtime_boundary_delegates(self) -> None:
        boundary = CanaryRuntimeBoundary(
            canary_evidence_commit_adapter=CanaryEvidenceCommitAdapter(evidence_commit_boundary=self.evidence_commit_boundary))
        result = boundary.prepare_canary_evidence_commit(_request(_evidence_record()))
        self.assertEqual(result.commit_status, EVIDENCE_COMMIT_READY)

    # ---- 事实 10：adapter 未接线 → BLOCK ----
    def test_10_runtime_boundary_unwired_blocks(self) -> None:
        boundary = CanaryRuntimeBoundary()
        result = boundary.prepare_canary_evidence_commit(_request(_evidence_record()))
        self.assertEqual(result.commit_status, EVIDENCE_COMMIT_BLOCKED)

    # ---- 事实 11：无 network ----
    def test_11_no_network(self) -> None:
        import axiom.brain.canary_evidence_commit_integration as m
        forbidden = {"requests", "httpx", "socket", "urllib"}
        self.assertTrue(forbidden.isdisjoint(set(vars(m).keys())),
                        f"module network leaked: {forbidden & set(vars(m).keys())}")

    # ---- 事实 12：无 filesystem ----
    def test_12_no_filesystem(self) -> None:
        import axiom.brain.canary_evidence_commit_integration as m
        for mod in ("os", "json", "Path"):
            self.assertNotIn(mod, set(vars(m).keys()), f"module imports {mod} (filesystem)")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("open(", code_only, "module reads a file")
        self.assertNotIn("authorized_canary.json", code_only,
                         "module references configs/local/authorized_canary.json in code")

    # ---- 事实 13：不创建 Finding ----
    def test_13_no_finding(self) -> None:
        import axiom.brain.canary_evidence_commit_integration as m
        self.assertNotIn("findings", set(vars(m).keys()), "module imports findings")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("Finding(", code_only, "module creates Finding() directly")
        self.assertNotIn("FindingStore", code_only, "module references FindingStore")

    # ---- 事实 14：不提交 bounty ----
    def test_14_no_bounty(self) -> None:
        import axiom.brain.canary_evidence_commit_integration as m
        forbidden = {"requests", "httpx", "socket", "urllib", "submit_bounty", "os", "json", "Path"}
        self.assertTrue(forbidden.isdisjoint(set(vars(m).keys())),
                        f"module bounty/fs leaked: {forbidden & set(vars(m).keys())}")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("submit_bounty(", code_only, "module calls external bounty submission")

    # ---- 事实 15：不调用 PromotionGate ----
    def test_15_no_promotion_gate(self) -> None:
        import axiom.brain.canary_evidence_commit_integration as m
        self.assertNotIn("PromotionGate", set(vars(m).keys()), "module imports PromotionGate")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn(".promote(", code_only, "module calls PromotionGate.promote()")

    # ---- 事实 16：不调用 IndependentVerifier ----
    def test_16_no_independent_verifier(self) -> None:
        import axiom.brain.canary_evidence_commit_integration as m
        self.assertNotIn("IndependentVerifier", set(vars(m).keys()), "module imports IndependentVerifier")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn(".verify(", code_only, "module calls IndependentVerifier.verify()")


if __name__ == "__main__":
    unittest.main()

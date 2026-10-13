# -*- coding: utf-8 -*-
"""
Canary Verification Receipt Integration 契约（Phase 11-L = Canary Verification Receipt Integration Contract）。

复用已有 CanaryEvidenceVerificationResult（Phase 11-K）与 receipt boundary 模式：
CanaryEvidenceVerificationResult -> CanaryVerificationReceiptRequest -> CanaryVerificationReceipt。

本阶段定位：Verification Receipt Contract（把验证结果转换为验证回执契约，仅生成 CanaryVerificationReceipt）。
本阶段不是：调用 IndependentVerifier.verify() / 新增 Verifier / VerificationEngine / TruthEngine /
创建 Finding / 写入 FindingStore / 提交 bounty / 进入真实验证。

架构意图：把 CanaryEvidenceVerificationResult 连接到 VerificationReceipt（IntegrationAdapter ->
Existing Capability Boundary）。复用 Evidence/receipt boundary 模式（frozen dataclass / Fail-Closed /
duck typing）；不新建 Verifier / VerificationEngine / TruthEngine；不重新设计。

原则：
  - 复用 Evidence boundary 模式（frozen dataclass / Fail-Closed / duck typing）；
    不新建 Verifier / VerificationEngine / TruthEngine / 真实验证器。
  - 不复制 Phase 11-K CanaryEvidenceVerificationBoundary 的 Fail-Closed 判定；
    通过 duck typing 复用 CanaryVerificationReceiptBoundary.create_receipt（不新建 receipt 引擎）。
  - 不重新授权：验证已在上游完成（Phase 11-K）；本阶段不重新授权、不新增 authorization 字段、
    不复制 scope/identity 校验。

目标链：
  CanaryEvidenceVerificationResult -> CanaryVerificationReceiptRequest -> CanaryVerificationReceipt。

禁止：调用 IndependentVerifier.verify()；新增 Verifier / VerificationEngine / TruthEngine / 进入真实验证；
新建 Finding / 新建 FindingStore / 写入 EvidenceStore / 绕过 CanaryVerificationReceiptBoundary / 进入
Bounty Submission / PromotionGate.promote() / IndependentVerifier.verify() /
BountySubmissionPackage / live target / 真实运行时执行。

禁止：requests/httpx/socket/urllib / filesystem / Finding() / FindingStore / submit_bounty /
PromotionGate / IndependentVerifier / authorized_canary.json。

依赖方向（单向，禁止 Controller 直接 import canary_verification_receipt_integration）：
    Controller -> RuntimeBoundary -> CanaryVerificationReceiptIntegrationAdapter -> CanaryVerificationReceiptBoundary

事实 1（valid verification result -> receipt READY）：
    adapter.create_receipt(request with valid result) -> receipt READY。
事实 2（request missing -> BLOCK）：adapter.create_receipt(None) -> BLOCK。
事实 3（verification result missing -> BLOCK）：adapter.create_receipt(request with result=None) -> BLOCK。
事实 4（verification status invalid -> BLOCK）：adapter.create_receipt(request with BLOCK result) -> BLOCK。
事实 5（receipt capability unavailable -> BLOCK）：adapter 未配 CanaryVerificationReceiptBoundary -> BLOCK。
事实 6（frozen immutable）：CanaryVerificationReceipt 为 frozen dataclass，赋值抛 AttributeError。
事实 7（Controller 不直接 import canary_verification_receipt_integration）：Controller 不 import 本模块。
事实 8（RuntimeBoundary 单向依赖）：RuntimeBoundary import 本模块；Controller 不 import。
事实 9（RuntimeBoundary 委托）：RuntimeBoundary.prepare_canary_verification_receipt 委托 create_receipt。
事实 10（RuntimeBoundary 未接线 -> BLOCK）：RuntimeBoundary 未配 adapter -> BLOCK。
事实 11（Controller 委托）：Controller.prepare_canary_verification_receipt 委托 RuntimeBoundary。
事实 12（无 verification / receipt 引擎）：本模块唯一 .create_receipt( 调用是向边界的委托（duck typing）；不新建引擎。
事实 13（无 network）：本模块不 import requests/httpx/socket/urllib。
事实 14（无 filesystem）：本模块不 import os/json/Path；源码无 open(。
事实 15（不创建 Finding）：本模块不 import findings；源码无 Finding(。
事实 16（不访问 FindingStore）：本模块不引用 FindingStore。
事实 17（不提交 bounty）：本模块不引用 submit_bounty / BountySubmissionPackage。

RED 证明（实现前运行）：
    ModuleNotFoundError: No module named 'axiom.brain.canary_verification_receipt_integration'
"""

import os
import re
import sys
import inspect
import unittest
from typing import Any

_CORE_SRC = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "..", "packages", "core", "src",
)
if _CORE_SRC not in sys.path:
    sys.path.insert(0, _CORE_SRC)


def _strip_docstrings(source: str) -> str:
    """移除所有 triple-quote 字符串（docstring），仅保留代码文本避免 docstring 假阳性。"""
    return re.sub(r'""".*?"""', '', source, flags=re.S)


from axiom.brain.canary_verification_receipt_integration import (  # noqa: E402
    VERIFICATION_RECEIPT_READY_STATUS,
    VERIFICATION_RECEIPT_BLOCKED,
    CanaryVerificationReceiptIntegrationAdapter,
    CanaryVerificationReceiptRequest,
    CanaryVerificationReceipt,
)
from axiom.brain.canary_evidence_verification_integration import (  # noqa: E402
    CanaryEvidenceVerificationResult,
    EVIDENCE_VERIFICATION_READY,
)
from axiom.brain.canary_runtime_boundary import CanaryRuntimeBoundary  # noqa: E402
from axiom.brain.canary_controller import CanaryController  # noqa: E402


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------
def _result(verification_status: str = EVIDENCE_VERIFICATION_READY) -> Any:
    return CanaryEvidenceVerificationResult(
        evidence_id="canary-evidence-verification-evidence-0001",
        target_identity="https://example.com",
        scope="https://example.com/*",
        verification_status=verification_status,
        reason="canary evidence verification prepared",
    )


def _request(result: Any) -> Any:
    return CanaryVerificationReceiptRequest(
        verification_result=result,
    )


class CanaryVerificationReceiptIntegrationAdapterContractTests(unittest.TestCase):
    """Canary Verification Receipt Integration 契约。"""

    # ---- 事实 1：valid verification result -> receipt READY ----
    def test_01_valid_allows_ready(self) -> None:
        adapter = CanaryVerificationReceiptIntegrationAdapter()
        result = adapter.create_receipt(_request(_result()))
        self.assertEqual(result.receipt_status, VERIFICATION_RECEIPT_READY_STATUS)
        self.assertIsNotNone(result.evidence_id)

    # ---- 事实 2：request missing -> BLOCK ----
    def test_02_missing_request_blocks(self) -> None:
        adapter = CanaryVerificationReceiptIntegrationAdapter()
        result = adapter.create_receipt(None)
        self.assertEqual(result.receipt_status, VERIFICATION_RECEIPT_BLOCKED)

    # ---- 事实 3：verification result missing -> BLOCK ----
    def test_03_missing_result_blocks(self) -> None:
        adapter = CanaryVerificationReceiptIntegrationAdapter()
        result = adapter.create_receipt(_request(result=None))
        self.assertEqual(result.receipt_status, VERIFICATION_RECEIPT_BLOCKED)

    # ---- 事实 4：verification status invalid -> BLOCK ----
    def test_04_invalid_result_blocks(self) -> None:
        adapter = CanaryVerificationReceiptIntegrationAdapter()
        result = adapter.create_receipt(_request(_result(verification_status="BLOCK")))
        self.assertEqual(result.receipt_status, VERIFICATION_RECEIPT_BLOCKED)

    # ---- 事实 5：receipt capability unavailable -> BLOCK ----
    def test_05_capability_unavailable_blocks(self) -> None:
        adapter = CanaryVerificationReceiptIntegrationAdapter(
            canary_verification_receipt_capability_boundary=None
        )
        result = adapter.create_receipt(_request(_result()))
        self.assertEqual(result.receipt_status, VERIFICATION_RECEIPT_BLOCKED)

    # ---- 事实 6：frozen immutable ----
    def test_06_frozen_immutable(self) -> None:
        adapter = CanaryVerificationReceiptIntegrationAdapter()
        result = adapter.create_receipt(_request(_result()))
        with self.assertRaises(AttributeError):
            result.receipt_status = "BLOCK"  # type: ignore[misc]

    # ---- 事实 7：Controller 不直接 import canary_verification_receipt_integration ----
    def test_07_controller_no_direct_import(self) -> None:
        import axiom.brain.canary_controller as c
        leaked = {"canary_verification_receipt_integration",
                  "CanaryVerificationReceiptIntegrationAdapter",
                  "CanaryVerificationReceipt"}
        self.assertTrue(leaked.isdisjoint(set(vars(c).keys())),
                        f"controller has canary_verification_receipt_integration import: "
                        f"{leaked & set(vars(c).keys())}")

    # ---- 事实 8：RuntimeBoundary 单向依赖 ----
    def test_08_runtime_boundary_one_way_dependency(self) -> None:
        import axiom.brain.canary_runtime_boundary as rb
        import axiom.brain.canary_controller as c
        self.assertIn("CanaryVerificationReceiptIntegrationAdapter", set(vars(rb).keys()),
                      "runtime boundary must import canary_verification_receipt_integration (one-way)")
        self.assertNotIn("canary_verification_receipt_integration", set(vars(c).keys()),
                      "controller must NOT import canary_verification_receipt_integration")

    # ---- 事实 9：RuntimeBoundary 委托 ----
    def test_09_runtime_boundary_delegates(self) -> None:
        boundary = CanaryRuntimeBoundary(
            canary_verification_receipt_integration_adapter=CanaryVerificationReceiptIntegrationAdapter()
        )
        result = boundary.prepare_canary_verification_receipt(_request(_result()))
        self.assertEqual(result.receipt_status, VERIFICATION_RECEIPT_READY_STATUS)

    # ---- 事实 10：RuntimeBoundary 未接线 -> BLOCK ----
    def test_10_runtime_boundary_unwired_blocks(self) -> None:
        boundary = CanaryRuntimeBoundary()
        result = boundary.prepare_canary_verification_receipt(_request(_result()))
        self.assertEqual(result.receipt_status, VERIFICATION_RECEIPT_BLOCKED)

    # ---- 事实 11：Controller 委托 ----
    def test_11_controller_delegates(self) -> None:
        controller = CanaryController(
            runtime_boundary=CanaryRuntimeBoundary(
                canary_verification_receipt_integration_adapter=CanaryVerificationReceiptIntegrationAdapter()
            )
        )
        result = controller.prepare_canary_verification_receipt(_request(_result()))
        self.assertEqual(result.receipt_status, VERIFICATION_RECEIPT_READY_STATUS)

    # ---- 事实 12：无 verification / receipt 引擎 ----
    def test_12_no_engine(self) -> None:
        import axiom.brain.canary_verification_receipt_integration as m
        code_only = _strip_docstrings(inspect.getsource(m))
        # 唯一 .create_receipt( 调用必须是向边界 adapter 的委托（duck typing 复用）；
        # 不得调用任何外部引擎。
        receipt_calls = re.findall(r"\w+\.create_receipt\(", code_only)
        self.assertEqual(
            receipt_calls,
            ["_canary_verification_receipt_capability_boundary.create_receipt("],
            "module calls an external engine",
        )
        self.assertNotIn("verifier", set(vars(m).keys()), "module imports verifier")
        self.assertNotIn("engine", set(vars(m).keys()), "module imports verification/receipt engine")

    # ---- 事实 13：无 network ----
    def test_13_no_network(self) -> None:
        import axiom.brain.canary_verification_receipt_integration as m
        forbidden = {"requests", "httpx", "socket", "urllib"}
        self.assertTrue(forbidden.isdisjoint(set(vars(m).keys())),
                        f"module network leaked: {forbidden & set(vars(m).keys())}")

    # ---- 事实 14：无 filesystem ----
    def test_14_no_filesystem(self) -> None:
        import axiom.brain.canary_verification_receipt_integration as m
        for mod in ("os", "json", "Path"):
            self.assertNotIn(mod, set(vars(m).keys()), f"module imports {mod} (filesystem)")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("open(", code_only, "module reads a file")
        self.assertNotIn("authorized_canary.json", code_only,
                         "module references configs/local/authorized_canary.json in code")

    # ---- 事实 15：不创建 Finding ----
    def test_15_no_finding(self) -> None:
        import axiom.brain.canary_verification_receipt_integration as m
        self.assertNotIn("findings", set(vars(m).keys()), "module imports findings")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("Finding(", code_only, "module creates Finding() directly")
        self.assertNotIn("FindingStore", code_only, "module references FindingStore")

    # ---- 事实 16：不访问 FindingStore ----
    def test_16_no_finding_store(self) -> None:
        import axiom.brain.canary_verification_receipt_integration as m
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("FindingStore", code_only, "module accesses FindingStore")
        self.assertNotIn("Finding(", code_only, "module creates Finding() directly")

    # ---- 事实 17：不提交 bounty ----
    def test_17_no_bounty(self) -> None:
        import axiom.brain.canary_verification_receipt_integration as m
        forbidden = {"requests", "httpx", "socket", "urllib", "submit_bounty"}
        self.assertTrue(forbidden.isdisjoint(set(vars(m).keys())),
                        f"module bounty leaked: {forbidden & set(vars(m).keys())}"
                        )
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("submit_bounty(", code_only, "module calls external bounty submission")
        self.assertNotIn("BountySubmissionPackage", code_only,
                         "module references BountySubmissionPackage")


if __name__ == "__main__":
    unittest.main()

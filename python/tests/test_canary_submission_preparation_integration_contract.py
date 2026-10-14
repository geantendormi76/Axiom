# -*- coding: utf-8 -*-
"""
Canary Submission Preparation Integration 契约（Phase 11-M = Canary Submission Preparation Integration Contract）。

复用已有 CanaryVerificationReceipt（Phase 11-L）与 submission preparation boundary 模式：
CanaryVerificationReceipt -> CanarySubmissionPreparationRequest -> CanarySubmissionPreparationResult。

本阶段定位：Submission Preparation Contract（把验证回执转换为提交准备契约，仅生成
CanarySubmissionPreparationResult）。
本阶段不是：进入真实 bounty submission / 调用 submit_bounty() / 创建 BountySubmissionPackage /
新增 Submission Engine / 创建 Finding / 写入 FindingStore / 进入真实验证。

架构意图：把 CanaryVerificationReceipt 连接到 SubmissionPreparationResult（IntegrationAdapter ->
Existing Capability Boundary）。复用 submission boundary 模式（frozen dataclass / Fail-Closed /
duck typing）；不新建 Submission Engine；不重新设计。

原则：
  - 复用 submission boundary 模式（frozen dataclass / Fail-Closed / duck typing）；
    不新建 Submission Engine / 真实提交器。
  - 不复制 Phase 11-L CanaryVerificationReceiptBoundary 的 Fail-Closed 判定；
    通过 duck typing 复用 CanarySubmissionPreparationBoundary.prepare_submission（不新建 submission 引擎）。
  - 不重新授权：回执已在上游生成（Phase 11-L）；本阶段不重新授权、不新增 authorization 字段、
    不复制 scope/identity 校验。

目标链：
  CanaryVerificationReceipt -> CanarySubmissionPreparationRequest -> CanarySubmissionPreparationResult。

禁止：进入真实 bounty submission / 调用 submit_bounty() / 创建 BountySubmissionPackage /
新增 Submission Engine / 调用 IndependentVerifier.verify() / 新增 Verifier / VerificationEngine /
TruthEngine / 创建 Finding / 写入 FindingStore / 绕过 CanarySubmissionPreparationBoundary / 进入
Bounty Submission / PromotionGate.promote() / BountySubmissionPackage / live target / 真实运行时执行。

禁止：requests/httpx/socket/urllib / filesystem / Finding() / FindingStore / submit_bounty /
PromotionGate / IndependentVerifier / BountySubmissionPackage / authorized_canary.json。

依赖方向（单向，禁止 Controller 直接 import canary_submission_preparation_integration）：
    Controller -> RuntimeBoundary -> CanarySubmissionPreparationIntegrationAdapter -> CanarySubmissionPreparationBoundary

事实 1（valid receipt → SUBMISSION_PREPARATION_READY）：
    adapter.prepare_submission(request with valid receipt) → SUBMISSION_PREPARATION_READY。
事实 2（request missing → BLOCK）：adapter.prepare_submission(None) → BLOCK。
事实 3（verification receipt missing → BLOCK）：adapter.prepare_submission(request with receipt=None) → BLOCK。
事实 4（receipt status invalid → BLOCK）：adapter.prepare_submission(request with BLOCK receipt) → BLOCK。
事实 5（preparation capability unavailable → BLOCK）：adapter 未配 CanarySubmissionPreparationBoundary → BLOCK。
事实 6（frozen immutable）：CanarySubmissionPreparationResult 为 frozen dataclass，赋值抛 AttributeError。
事实 7（Controller 不直接 import canary_submission_preparation_integration）：Controller 不 import 本模块。
事实 8（RuntimeBoundary 单向依赖）：RuntimeBoundary import 本模块；Controller 不 import。
事实 9（RuntimeBoundary 委托）：RuntimeBoundary.prepare_canary_submission_preparation 委托 prepare_submission。
事实 10（RuntimeBoundary 未接线 → BLOCK）：RuntimeBoundary 未配 adapter → BLOCK。
事实 11（Controller 委托）：Controller.prepare_canary_submission_preparation 委托 RuntimeBoundary。
事实 12（无 submission 引擎）：本模块唯一 .prepare_submission( 调用是向边界的委托（duck typing）；不新建引擎。
事实 13（无 network）：本模块不 import requests/httpx/socket/urllib。
事实 14（无 filesystem）：本模块不 import os/json/Path；源码无 open(。
事实 15（不创建 Finding）：本模块不 import findings；源码无 Finding(。
事实 16（不访问 FindingStore）：本模块不引用 FindingStore。
事实 17（不提交 bounty）：本模块不引用 submit_bounty / BountySubmissionPackage。

RED 证明（实现前运行）：
    ModuleNotFoundError: No module named 'axiom.brain.canary_submission_preparation_integration'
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


from axiom.brain.canary_submission_preparation_integration import (  # noqa: E402
    SUBMISSION_PREPARATION_READY_STATUS,
    SUBMISSION_PREPARATION_BLOCKED,
    CanarySubmissionPreparationIntegrationAdapter,
    CanarySubmissionPreparationRequest,
    CanarySubmissionPreparationResult,
)
from axiom.brain.canary_verification_receipt_integration import (  # noqa: E402
    CanaryVerificationReceipt,
    VERIFICATION_RECEIPT_READY,
)
from axiom.brain.canary_runtime_boundary import CanaryRuntimeBoundary  # noqa: E402
from axiom.brain.canary_controller import CanaryController  # noqa: E402


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------
def _fresh_confirmation(confirmation_status: str = "FRESH_CONFIRMATION_READY") -> Any:
    """Task 28：构造一个有效（或指定状态）的 FreshEvidenceConfirmation。"""
    from axiom.brain.canary_fresh_confirmation_integration import FreshEvidenceConfirmation

    return FreshEvidenceConfirmation(
        evidence_id="canary-verification-receipt-evidence-0001",
        target_identity="https://example.com",
        scope="https://example.com/*",
        confirmation_status=confirmation_status,
        agreement="confirmed",
        reason="fresh independent double-blind reproduction corroborates canary evidence",
    )


def _receipt(receipt_status: str = VERIFICATION_RECEIPT_READY, fresh_confirmation: Any = None) -> Any:
    # 默认携带有效独立双盲复验凭证（Task 28 硬门控要求）。
    if fresh_confirmation is None:
        fresh_confirmation = _fresh_confirmation()
    return CanaryVerificationReceipt(
        evidence_id="canary-verification-receipt-evidence-0001",
        target_identity="https://example.com",
        scope="https://example.com/*",
        receipt_status=receipt_status,
        reason="canary verification receipt prepared",
        fresh_confirmation=fresh_confirmation,
    )


def _request(receipt: Any) -> Any:
    return CanarySubmissionPreparationRequest(
        verification_receipt=receipt,
    )


class CanarySubmissionPreparationIntegrationAdapterContractTests(unittest.TestCase):
    """Canary Submission Preparation Integration 契约。"""

    # ---- 事实 1：valid receipt → SUBMISSION_PREPARATION_READY ----
    def test_01_valid_allows_ready(self) -> None:
        adapter = CanarySubmissionPreparationIntegrationAdapter()
        result = adapter.prepare_submission(_request(_receipt()))
        self.assertEqual(result.preparation_status, SUBMISSION_PREPARATION_READY_STATUS)
        self.assertIsNotNone(result.evidence_id)

    # ---- 事实 2：request missing → BLOCK ----
    def test_02_missing_request_blocks(self) -> None:
        adapter = CanarySubmissionPreparationIntegrationAdapter()
        result = adapter.prepare_submission(None)
        self.assertEqual(result.preparation_status, SUBMISSION_PREPARATION_BLOCKED)

    # ---- 事实 3：verification receipt missing → BLOCK ----
    def test_03_missing_receipt_blocks(self) -> None:
        adapter = CanarySubmissionPreparationIntegrationAdapter()
        result = adapter.prepare_submission(_request(receipt=None))
        self.assertEqual(result.preparation_status, SUBMISSION_PREPARATION_BLOCKED)

    # ---- 事实 4：receipt status invalid → BLOCK ----
    def test_04_invalid_receipt_blocks(self) -> None:
        adapter = CanarySubmissionPreparationIntegrationAdapter()
        result = adapter.prepare_submission(_request(_receipt(receipt_status="BLOCK")))
        self.assertEqual(result.preparation_status, SUBMISSION_PREPARATION_BLOCKED)

    # ---- 事实 5：preparation capability unavailable → BLOCK ----
    def test_05_capability_unavailable_blocks(self) -> None:
        adapter = CanarySubmissionPreparationIntegrationAdapter(
            canary_submission_preparation_capability_boundary=None
        )
        result = adapter.prepare_submission(_request(_receipt()))
        self.assertEqual(result.preparation_status, SUBMISSION_PREPARATION_BLOCKED)

    # ---- 事实 6：frozen immutable ----
    def test_06_frozen_immutable(self) -> None:
        adapter = CanarySubmissionPreparationIntegrationAdapter()
        result = adapter.prepare_submission(_request(_receipt()))
        with self.assertRaises(AttributeError):
            result.preparation_status = "BLOCK"  # type: ignore[misc]

    # ---- 事实 7：Controller 不直接 import canary_submission_preparation_integration ----
    def test_07_controller_no_direct_import(self) -> None:
        import axiom.brain.canary_controller as c
        leaked = {"canary_submission_preparation_integration",
                  "CanarySubmissionPreparationIntegrationAdapter",
                  "CanarySubmissionPreparationResult"}
        self.assertTrue(leaked.isdisjoint(set(vars(c).keys())),
                        f"controller has canary_submission_preparation_integration import: "
                        f"{leaked & set(vars(c).keys())}")

    # ---- 事实 8：RuntimeBoundary 单向依赖 ----
    def test_08_runtime_boundary_one_way_dependency(self) -> None:
        import axiom.brain.canary_runtime_boundary as rb
        import axiom.brain.canary_controller as c
        self.assertIn("CanarySubmissionPreparationIntegrationAdapter", set(vars(rb).keys()),
                      "runtime boundary must import canary_submission_preparation_integration (one-way)")
        self.assertNotIn("canary_submission_preparation_integration", set(vars(c).keys()),
                      "controller must NOT import canary_submission_preparation_integration")

    # ---- 事实 9：RuntimeBoundary 委托 ----
    def test_09_runtime_boundary_delegates(self) -> None:
        boundary = CanaryRuntimeBoundary(
            canary_submission_preparation_integration_adapter=CanarySubmissionPreparationIntegrationAdapter()
        )
        result = boundary.prepare_canary_submission_preparation(_request(_receipt()))
        self.assertEqual(result.preparation_status, SUBMISSION_PREPARATION_READY_STATUS)

    # ---- 事实 10：RuntimeBoundary 未接线 → BLOCK ----
    def test_10_runtime_boundary_unwired_blocks(self) -> None:
        boundary = CanaryRuntimeBoundary()
        result = boundary.prepare_canary_submission_preparation(_request(_receipt()))
        self.assertEqual(result.preparation_status, SUBMISSION_PREPARATION_BLOCKED)

    # ---- 事实 11：Controller 委托 ----
    def test_11_controller_delegates(self) -> None:
        controller = CanaryController(
            runtime_boundary=CanaryRuntimeBoundary(
                canary_submission_preparation_integration_adapter=CanarySubmissionPreparationIntegrationAdapter()
            )
        )
        result = controller.prepare_canary_submission_preparation(_request(_receipt()))
        self.assertEqual(result.preparation_status, SUBMISSION_PREPARATION_READY_STATUS)

    # ---- 事实 12：无 submission 引擎 ----
    def test_12_no_engine(self) -> None:
        import axiom.brain.canary_submission_preparation_integration as m
        code_only = _strip_docstrings(inspect.getsource(m))
        # 唯一 .prepare_submission( 调用必须是向边界 adapter 的委托（duck typing 复用）；
        # 不得调用任何外部引擎。
        prep_calls = re.findall(r"\w+\.prepare_submission\(", code_only)
        self.assertEqual(
            prep_calls,
            ["_canary_submission_preparation_capability_boundary.prepare_submission("],
            "module calls an external engine",
        )
        self.assertNotIn("submission_engine", set(vars(m).keys()), "module imports submission engine")
        self.assertNotIn("verifier", set(vars(m).keys()), "module imports verifier")

    # ---- 事实 13：无 network ----
    def test_13_no_network(self) -> None:
        import axiom.brain.canary_submission_preparation_integration as m
        forbidden = {"requests", "httpx", "socket", "urllib"}
        self.assertTrue(forbidden.isdisjoint(set(vars(m).keys())),
                        f"module network leaked: {forbidden & set(vars(m).keys())}")

    # ---- 事实 14：无 filesystem ----
    def test_14_no_filesystem(self) -> None:
        import axiom.brain.canary_submission_preparation_integration as m
        for mod in ("os", "json", "Path"):
            self.assertNotIn(mod, set(vars(m).keys()), f"module imports {mod} (filesystem)")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("open(", code_only, "module reads a file")
        self.assertNotIn("authorized_canary.json", code_only,
                         "module references configs/local/authorized_canary.json in code")

    # ---- 事实 15：不创建 Finding ----
    def test_15_no_finding(self) -> None:
        import axiom.brain.canary_submission_preparation_integration as m
        self.assertNotIn("findings", set(vars(m).keys()), "module imports findings")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("Finding(", code_only, "module creates Finding() directly")
        self.assertNotIn("FindingStore", code_only, "module references FindingStore")

    # ---- 事实 16：不访问 FindingStore ----
    def test_16_no_finding_store(self) -> None:
        import axiom.brain.canary_submission_preparation_integration as m
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("FindingStore", code_only, "module accesses FindingStore")
        self.assertNotIn("Finding(", code_only, "module creates Finding() directly")

    # ---- 事实 17：不提交 bounty ----
    def test_17_no_bounty(self) -> None:
        import axiom.brain.canary_submission_preparation_integration as m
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

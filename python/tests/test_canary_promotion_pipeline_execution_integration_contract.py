# -*- coding: utf-8 -*-
"""
Canary Promotion Pipeline Execution Integration 契约（Phase 10-G = Canary Promotion Pipeline Execution Integration Contract）。

复用已有 PromotionPipelineExecutionAdapter：
PromotionPipelineResult → PromotionPipelineExecutionRequest → PromotionPipelineExecutionResult。

原则：
  - 复用已有 PromotionPipelineExecutionAdapter（不新建 execution 引擎 / 不新建 result 生成器 / 不新建 approval 机制）。
  - execution 只是受控执行调用边界（PromotionPipelineExecutionResult），不执行真实晋级。

目标链：
  PromotionPipelineResult → PromotionPipelineExecutionRequest → PromotionPipelineExecutionResult。

禁止：新建 execution 引擎 / 新建 result 生成器 / 新建 approval 机制 / 绕过 PromotionPipelineExecutionAdapter /
进入 Bounty Submission / PromotionGate.promote() / IndependentVerifier.verify() / BountySubmissionPackage / live target。

禁止：requests/httpx/socket/urllib / filesystem / Finding() / FindingStore / submit_bounty /
PromotionGate / IndependentVerifier。

依赖方向（单向，禁止 Controller 直接 import canary_promotion_pipeline_execution_integration）：
    Controller → RuntimeBoundary → CanaryPromotionPipelineExecutionAdapter → PromotionPipelineExecutionAdapter

事实 1（valid pipeline result → EXECUTION_ALLOWED）：adapter.execute(valid request) → EXECUTION_ALLOWED。
事实 2（request missing → BLOCK）：adapter.execute(None) → BLOCK。
事实 3（promotion_pipeline_result missing → BLOCK）：adapter.execute(result=None request) → BLOCK。
事实 4（pipeline_status != READY → BLOCK）：adapter.execute(invalid pipeline_status) → BLOCK。
事实 5（frozen immutable）：CanaryPromotionPipelineExecutionResult 为 frozen dataclass，赋值抛 AttributeError。
事实 6（Controller 不直接 import canary_promotion_pipeline_execution_integration）：Controller 不 import 本模块。
事实 7（RuntimeBoundary 单向依赖）：RuntimeBoundary import 本模块；Controller 不 import。
事实 8（RuntimeBoundary 委托）：RuntimeBoundary.prepare_canary_promotion_pipeline_execution 委托 execute。
事实 9（adapter 未接线 → BLOCK）：RuntimeBoundary 未配 adapter → BLOCK。
事实 10（无 network）：本模块不 import requests/httpx/socket/urllib。
事实 11（无 filesystem）：本模块不 import os/json/Path；源码无 open(。
事实 12（不创建 Finding）：本模块不 import findings；源码无 Finding(。
事实 13（不提交 bounty）：本模块不引用 submit_bounty / BountySubmissionPackage / bounty API。
事实 14（不调用 PromotionGate）：本模块不 import PromotionGate；源码无 .promote(。
事实 15（不调用 IndependentVerifier）：本模块不 import IndependentVerifier；源码无 .verify(。
事实 16（forbidden scan）：namespace + code-only 全清。

RED 证明（实现前运行）：
    ModuleNotFoundError: No module named 'axiom.brain.canary_promotion_pipeline_execution_integration'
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


from axiom.brain.canary_promotion_pipeline_execution_integration import (  # noqa: E402
    EXECUTION_ALLOWED,
    EXECUTION_BLOCKED,
    CanaryPromotionPipelineExecutionAdapter,
    CanaryPromotionPipelineExecutionResult,
)
from axiom.brain.canary_promotion_pipeline_adapter import PromotionPipelineResult  # noqa: E402
from axiom.brain.canary_promotion_pipeline_execution import PromotionPipelineExecutionAdapter  # noqa: E402
from axiom.brain.canary_runtime_boundary import CanaryRuntimeBoundary  # noqa: E402
from axiom.brain.canary_controller import CanaryController  # noqa: E402


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------
def _pipeline_result(pipeline_status: str = "PIPELINE_READY") -> Any:
    return PromotionPipelineResult(
        candidate_id="cand-123",
        pipeline_status=pipeline_status,
        reason="",
    )


def _request(promotion_pipeline_result: Any) -> Any:
    from axiom.brain.canary_promotion_pipeline_execution_integration import CanaryPromotionPipelineExecutionRequest
    return CanaryPromotionPipelineExecutionRequest(promotion_pipeline_result=promotion_pipeline_result)


class CanaryPromotionPipelineExecutionAdapterContractTests(unittest.TestCase):
    """Canary Promotion Pipeline Execution Integration 契约。"""

    def setUp(self) -> None:
        # 复用已有 PromotionPipelineExecutionAdapter（只判断执行是否允许，不执行真实晋级）。
        self.promotion_pipeline_execution_adapter = PromotionPipelineExecutionAdapter()

    # ---- 事实 1：valid pipeline result → EXECUTION_ALLOWED ----
    def test_01_valid_allows_ready(self) -> None:
        adapter = CanaryPromotionPipelineExecutionAdapter(promotion_pipeline_execution_adapter=self.promotion_pipeline_execution_adapter)
        result = adapter.execute(_request(_pipeline_result()))
        self.assertEqual(result.execution_status, EXECUTION_ALLOWED)
        self.assertIsNotNone(result.promotion_pipeline_execution_result)

    # ---- 事实 2：request missing → BLOCK ----
    def test_02_missing_request_blocks(self) -> None:
        adapter = CanaryPromotionPipelineExecutionAdapter(promotion_pipeline_execution_adapter=self.promotion_pipeline_execution_adapter)
        result = adapter.execute(None)
        self.assertEqual(result.execution_status, EXECUTION_BLOCKED)

    # ---- 事实 3：promotion_pipeline_result missing → BLOCK ----
    def test_03_missing_result_blocks(self) -> None:
        adapter = CanaryPromotionPipelineExecutionAdapter(promotion_pipeline_execution_adapter=self.promotion_pipeline_execution_adapter)
        result = adapter.execute(_request(promotion_pipeline_result=None))
        self.assertEqual(result.execution_status, EXECUTION_BLOCKED)

    # ---- 事实 4：pipeline_status != READY → BLOCK ----
    def test_04_invalid_pipeline_status_blocks(self) -> None:
        adapter = CanaryPromotionPipelineExecutionAdapter(promotion_pipeline_execution_adapter=self.promotion_pipeline_execution_adapter)
        result = adapter.execute(_request(_pipeline_result(pipeline_status="PIPELINE_UNAVAILABLE")))
        self.assertEqual(result.execution_status, EXECUTION_BLOCKED)

    # ---- 事实 5：frozen immutable ----
    def test_05_frozen_immutable(self) -> None:
        adapter = CanaryPromotionPipelineExecutionAdapter(promotion_pipeline_execution_adapter=self.promotion_pipeline_execution_adapter)
        result = adapter.execute(_request(_pipeline_result()))
        with self.assertRaises(AttributeError):
            result.execution_status = "BLOCK"  # type: ignore[misc]

    # ---- 事实 6：Controller 不直接 import canary_promotion_pipeline_execution_integration ----
    def test_06_controller_no_direct_import(self) -> None:
        import axiom.brain.canary_controller as c
        leaked = {"canary_promotion_pipeline_execution_integration", "CanaryPromotionPipelineExecutionAdapter",
                  "CanaryPromotionPipelineExecutionResult", "CanaryPromotionPipelineExecutionRequest"}
        self.assertTrue(leaked.isdisjoint(set(vars(c).keys())),
                        f"controller has canary_promotion_pipeline_execution_integration import: {leaked & set(vars(c).keys())}")

    # ---- 事实 7：RuntimeBoundary 单向依赖 ----
    def test_07_runtime_boundary_one_way_dependency(self) -> None:
        import axiom.brain.canary_runtime_boundary as rb
        import axiom.brain.canary_controller as c
        self.assertIn("CanaryPromotionPipelineExecutionAdapter", set(vars(rb).keys()),
                      "runtime boundary must import canary_promotion_pipeline_execution_integration (one-way)")
        self.assertNotIn("canary_promotion_pipeline_execution_integration", set(vars(c).keys()),
                      "controller must NOT import canary_promotion_pipeline_execution_integration")

    # ---- 事实 8：RuntimeBoundary 委托 ----
    def test_08_runtime_boundary_delegates(self) -> None:
        boundary = CanaryRuntimeBoundary(
            canary_promotion_pipeline_execution_adapter=CanaryPromotionPipelineExecutionAdapter(promotion_pipeline_execution_adapter=self.promotion_pipeline_execution_adapter))
        result = boundary.prepare_canary_promotion_pipeline_execution(_request(_pipeline_result()))
        self.assertEqual(result.execution_status, EXECUTION_ALLOWED)

    # ---- 事实 9：adapter 未接线 → BLOCK ----
    def test_09_runtime_boundary_unwired_blocks(self) -> None:
        boundary = CanaryRuntimeBoundary()
        result = boundary.prepare_canary_promotion_pipeline_execution(_request(_pipeline_result()))
        self.assertEqual(result.execution_status, EXECUTION_BLOCKED)

    # ---- 事实 10：无 network ----
    def test_10_no_network(self) -> None:
        import axiom.brain.canary_promotion_pipeline_execution_integration as m
        forbidden = {"requests", "httpx", "socket", "urllib"}
        self.assertTrue(forbidden.isdisjoint(set(vars(m).keys())),
                        f"module network leaked: {forbidden & set(vars(m).keys())}")

    # ---- 事实 11：无 filesystem ----
    def test_11_no_filesystem(self) -> None:
        import axiom.brain.canary_promotion_pipeline_execution_integration as m
        for mod in ("os", "json", "Path"):
            self.assertNotIn(mod, set(vars(m).keys()), f"module imports {mod} (filesystem)")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("open(", code_only, "module reads a file")
        self.assertNotIn("authorized_canary.json", code_only,
                         "module references configs/local/authorized_canary.json in code")

    # ---- 事实 12：不创建 Finding ----
    def test_12_no_finding(self) -> None:
        import axiom.brain.canary_promotion_pipeline_execution_integration as m
        self.assertNotIn("findings", set(vars(m).keys()), "module imports findings")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("Finding(", code_only, "module creates Finding() directly")
        self.assertNotIn("FindingStore", code_only, "module references FindingStore")

    # ---- 事实 13：不提交 bounty ----
    def test_13_no_bounty(self) -> None:
        import axiom.brain.canary_promotion_pipeline_execution_integration as m
        forbidden = {"requests", "httpx", "socket", "urllib", "submit_bounty", "os", "json", "Path"}
        self.assertTrue(forbidden.isdisjoint(set(vars(m).keys())),
                        f"module bounty/fs leaked: {forbidden & set(vars(m).keys())}")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("submit_bounty(", code_only, "module calls external bounty submission")
        self.assertNotIn("BountySubmissionPackage", code_only, "module references BountySubmissionPackage")

    # ---- 事实 14：不调用 PromotionGate ----
    def test_14_no_promotion_gate(self) -> None:
        import axiom.brain.canary_promotion_pipeline_execution_integration as m
        self.assertNotIn("PromotionGate", set(vars(m).keys()), "module imports PromotionGate")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn(".promote(", code_only, "module calls PromotionGate.promote()")

    # ---- 事实 15：不调用 IndependentVerifier ----
    def test_15_no_independent_verifier(self) -> None:
        import axiom.brain.canary_promotion_pipeline_execution_integration as m
        self.assertNotIn("IndependentVerifier", set(vars(m).keys()), "module imports IndependentVerifier")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn(".verify(", code_only, "module calls IndependentVerifier.verify()")

    # ---- 事实 16：forbidden scan ----
    def test_16_forbidden_scan(self) -> None:
        import axiom.brain.canary_promotion_pipeline_execution_integration as m
        forbidden_ns = {"requests", "httpx", "socket", "urllib", "os", "json", "Path",
                        "submit_bounty", "findings", "FindingStore", "PromotionGate", "IndependentVerifier"}
        self.assertTrue(forbidden_ns.isdisjoint(set(vars(m).keys())),
                        f"module namespace leaked: {forbidden_ns & set(vars(m).keys())}")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn(".promote(", code_only, "module calls PromotionGate.promote()")
        self.assertNotIn(".verify(", code_only, "module calls IndependentVerifier.verify()")
        self.assertNotIn("Finding(", code_only, "module creates Finding() directly")
        self.assertNotIn("open(", code_only, "module reads a file")


if __name__ == "__main__":
    unittest.main()

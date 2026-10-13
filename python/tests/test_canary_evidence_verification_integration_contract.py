# -*- coding: utf-8 -*-
"""
Canary Evidence Verification Integration 契约（Phase 11-K = Canary Evidence Verification Integration Contract）。

复用已有 CanaryRuntimeEvidence（Phase 11-J）与 Evidence verification boundary 模式：
CanaryRuntimeEvidence -> CanaryEvidenceVerificationRequest -> CanaryEvidenceVerificationResult。

本阶段定位：Evidence Verification Contract（把运行时证据连接到证据验证结果契约，仅生成
CanaryEvidenceVerificationResult，不进入真实验证）。
本阶段不是：新增 Verifier / VerificationEngine / TruthEngine / 进入真实验证。

架构意图：把 CanaryRuntimeEvidence 连接到 EvidenceVerificationResult（IntegrationAdapter ->
Existing Capability Boundary）。复用 Evidence boundary 模式（frozen dataclass / Fail-Closed /
duck typing）；不新建 Verifier / VerificationEngine / TruthEngine；不重新设计。

原则：
  - 复用 Evidence boundary 模式（frozen dataclass / Fail-Closed / duck typing）；
    不新建 Verifier / VerificationEngine / TruthEngine / 真实验证器。
  - 不复制 Phase 11-J CanaryRuntimeEvidenceBoundary 的 Fail-Closed 判定；
    通过 duck typing 复用 CanaryEvidenceVerificationBoundary.verify（不新建 verification 引擎）。
  - 不重新授权：证据已在上游生成（Phase 11-J）；本阶段不重新授权、不新增 authorization 字段、
    不复制 scope/identity 校验。

目标链：
  CanaryRuntimeEvidence -> CanaryEvidenceVerificationRequest -> CanaryEvidenceVerificationResult。

禁止：新增 Verifier / VerificationEngine / TruthEngine / 进入真实验证；新建 Finding /
新建 FindingStore / 写入 EvidenceStore / 绕过 CanaryEvidenceVerificationBoundary / 进入
Bounty Submission / PromotionGate.promote() / IndependentVerifier.verify() /
BountySubmissionPackage / live target / 真实运行时执行。

禁止：requests/httpx/socket/urllib / filesystem / Finding() / FindingStore / submit_bounty /
PromotionGate / IndependentVerifier / authorized_canary.json。

依赖方向（单向，禁止 Controller 直接 import canary_evidence_verification_integration）：
    Controller -> RuntimeBoundary -> CanaryEvidenceVerificationIntegrationAdapter -> CanaryEvidenceVerificationBoundary

事实 1（valid evidence -> EVIDENCE_VERIFICATION_READY）：
    adapter.verify(request with valid evidence) -> EVIDENCE_VERIFICATION_READY。
事实 2（request missing -> BLOCK）：adapter.verify(None) -> BLOCK。
事实 3（runtime evidence missing -> BLOCK）：adapter.verify(request with evidence=None) -> BLOCK。
事实 4（evidence status invalid -> BLOCK）：adapter.verify(request with BLOCK evidence) -> BLOCK。
事实 5（verification capability unavailable -> BLOCK）：adapter 未配 CanaryEvidenceVerificationBoundary -> BLOCK。
事实 6（frozen immutable）：CanaryEvidenceVerificationResult 为 frozen dataclass，赋值抛 AttributeError。
事实 7（Controller 不直接 import canary_evidence_verification_integration）：Controller 不 import 本模块。
事实 8（RuntimeBoundary 单向依赖）：RuntimeBoundary import 本模块；Controller 不 import。
事实 9（RuntimeBoundary 委托）：RuntimeBoundary.prepare_canary_evidence_verification 委托 verify。
事实 10（RuntimeBoundary 未接线 -> BLOCK）：RuntimeBoundary 未配 adapter -> BLOCK。
事实 11（Controller 委托）：Controller.prepare_canary_evidence_verification 委托 RuntimeBoundary。
事实 12（无 verification 引擎）：本模块唯一 .verify( 调用是向边界的委托（duck typing）；不新建 verification 引擎。
事实 13（无 network）：本模块不 import requests/httpx/socket/urllib。
事实 14（无 filesystem）：本模块不 import os/json/Path；源码无 open(。
事实 15（不创建 Finding）：本模块不 import findings；源码无 Finding(。
事实 16（不访问 FindingStore）：本模块不引用 FindingStore。
事实 17（不提交 bounty）：本模块不引用 submit_bounty / BountySubmissionPackage。

RED 证明（实现前运行）：
    ModuleNotFoundError: No module named 'axiom.brain.canary_evidence_verification_integration'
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


from axiom.brain.canary_evidence_verification_integration import (  # noqa: E402
    EVIDENCE_VERIFICATION_READY_STATUS,
    EVIDENCE_VERIFICATION_BLOCKED,
    CanaryEvidenceVerificationIntegrationAdapter,
    CanaryEvidenceVerificationRequest,
    CanaryEvidenceVerificationResult,
)
from axiom.brain.canary_runtime_evidence_integration import (  # noqa: E402
    CanaryRuntimeEvidence,
    RUNTIME_EVIDENCE_READY,
)
from axiom.brain.canary_runtime_boundary import CanaryRuntimeBoundary  # noqa: E402
from axiom.brain.canary_controller import CanaryController  # noqa: E402


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------
def _evidence(evidence_status: str = RUNTIME_EVIDENCE_READY) -> Any:
    return CanaryRuntimeEvidence(
        receipt_id="canary-runtime-execution-receipt-runtime-ref-0001",
        runtime_reference="runtime-ref-0001",
        target_identity="https://example.com",
        scope="https://example.com/*",
        evidence_status=evidence_status,
        reason="canary runtime evidence prepared",
    )


def _request(evidence: Any) -> Any:
    return CanaryEvidenceVerificationRequest(
        runtime_evidence=evidence,
    )


class CanaryEvidenceVerificationIntegrationAdapterContractTests(unittest.TestCase):
    """Canary Evidence Verification Integration 契约。"""

    # ---- 事实 1：valid evidence -> EVIDENCE_VERIFICATION_READY ----
    def test_01_valid_allows_ready(self) -> None:
        adapter = CanaryEvidenceVerificationIntegrationAdapter()
        result = adapter.verify(_request(_evidence()))
        self.assertEqual(result.verification_status, EVIDENCE_VERIFICATION_READY_STATUS)
        self.assertIsNotNone(result.evidence_id)

    # ---- 事实 2：request missing -> BLOCK ----
    def test_02_missing_request_blocks(self) -> None:
        adapter = CanaryEvidenceVerificationIntegrationAdapter()
        result = adapter.verify(None)
        self.assertEqual(result.verification_status, EVIDENCE_VERIFICATION_BLOCKED)

    # ---- 事实 3：runtime evidence missing -> BLOCK ----
    def test_03_missing_evidence_blocks(self) -> None:
        adapter = CanaryEvidenceVerificationIntegrationAdapter()
        result = adapter.verify(_request(evidence=None))
        self.assertEqual(result.verification_status, EVIDENCE_VERIFICATION_BLOCKED)

    # ---- 事实 4：evidence status invalid -> BLOCK ----
    def test_04_invalid_evidence_blocks(self) -> None:
        adapter = CanaryEvidenceVerificationIntegrationAdapter()
        result = adapter.verify(_request(_evidence(evidence_status="BLOCK")))
        self.assertEqual(result.verification_status, EVIDENCE_VERIFICATION_BLOCKED)

    # ---- 事实 5：verification capability unavailable -> BLOCK ----
    def test_05_capability_unavailable_blocks(self) -> None:
        adapter = CanaryEvidenceVerificationIntegrationAdapter(
            canary_evidence_verification_capability_boundary=None
        )
        result = adapter.verify(_request(_evidence()))
        self.assertEqual(result.verification_status, EVIDENCE_VERIFICATION_BLOCKED)

    # ---- 事实 6：frozen immutable ----
    def test_06_frozen_immutable(self) -> None:
        adapter = CanaryEvidenceVerificationIntegrationAdapter()
        result = adapter.verify(_request(_evidence()))
        with self.assertRaises(AttributeError):
            result.verification_status = "BLOCK"  # type: ignore[misc]

    # ---- 事实 7：Controller 不直接 import canary_evidence_verification_integration ----
    def test_07_controller_no_direct_import(self) -> None:
        import axiom.brain.canary_controller as c
        leaked = {"canary_evidence_verification_integration",
                  "CanaryEvidenceVerificationIntegrationAdapter",
                  "CanaryEvidenceVerificationResult"}
        self.assertTrue(leaked.isdisjoint(set(vars(c).keys())),
                        f"controller has canary_evidence_verification_integration import: "
                        f"{leaked & set(vars(c).keys())}")

    # ---- 事实 8：RuntimeBoundary 单向依赖 ----
    def test_08_runtime_boundary_one_way_dependency(self) -> None:
        import axiom.brain.canary_runtime_boundary as rb
        import axiom.brain.canary_controller as c
        self.assertIn("CanaryEvidenceVerificationIntegrationAdapter", set(vars(rb).keys()),
                      "runtime boundary must import canary_evidence_verification_integration (one-way)")
        self.assertNotIn("canary_evidence_verification_integration", set(vars(c).keys()),
                      "controller must NOT import canary_evidence_verification_integration")

    # ---- 事实 9：RuntimeBoundary 委托 ----
    def test_09_runtime_boundary_delegates(self) -> None:
        boundary = CanaryRuntimeBoundary(
            canary_evidence_verification_integration_adapter=CanaryEvidenceVerificationIntegrationAdapter()
        )
        result = boundary.prepare_canary_evidence_verification(_request(_evidence()))
        self.assertEqual(result.verification_status, EVIDENCE_VERIFICATION_READY_STATUS)

    # ---- 事实 10：RuntimeBoundary 未接线 -> BLOCK ----
    def test_10_runtime_boundary_unwired_blocks(self) -> None:
        boundary = CanaryRuntimeBoundary()
        result = boundary.prepare_canary_evidence_verification(_request(_evidence()))
        self.assertEqual(result.verification_status, EVIDENCE_VERIFICATION_BLOCKED)

    # ---- 事实 11：Controller 委托 ----
    def test_11_controller_delegates(self) -> None:
        controller = CanaryController(
            runtime_boundary=CanaryRuntimeBoundary(
                canary_evidence_verification_integration_adapter=CanaryEvidenceVerificationIntegrationAdapter()
            )
        )
        result = controller.prepare_canary_evidence_verification(_request(_evidence()))
        self.assertEqual(result.verification_status, EVIDENCE_VERIFICATION_READY_STATUS)

    # ---- 事实 12：无 verification 引擎 ----
    def test_12_no_verification_engine(self) -> None:
        import axiom.brain.canary_evidence_verification_integration as m
        code_only = _strip_docstrings(inspect.getsource(m))
        # 唯一 .verify( 调用必须是向边界 adapter 的委托（duck typing 复用）；
        # 不得调用任何外部 verification 引擎。
        verify_calls = re.findall(r"\w+\.verify\(", code_only)
        self.assertEqual(
            verify_calls,
            ["_canary_evidence_verification_capability_boundary.verify("],
            "module calls an external verification engine",
        )
        self.assertNotIn("verifier", set(vars(m).keys()), "module imports verifier")
        self.assertNotIn("engine", set(vars(m).keys()), "module imports verification engine")

    # ---- 事实 13：无 network ----
    def test_13_no_network(self) -> None:
        import axiom.brain.canary_evidence_verification_integration as m
        forbidden = {"requests", "httpx", "socket", "urllib"}
        self.assertTrue(forbidden.isdisjoint(set(vars(m).keys())),
                        f"module network leaked: {forbidden & set(vars(m).keys())}")

    # ---- 事实 14：无 filesystem ----
    def test_14_no_filesystem(self) -> None:
        import axiom.brain.canary_evidence_verification_integration as m
        for mod in ("os", "json", "Path"):
            self.assertNotIn(mod, set(vars(m).keys()), f"module imports {mod} (filesystem)")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("open(", code_only, "module reads a file")
        self.assertNotIn("authorized_canary.json", code_only,
                         "module references configs/local/authorized_canary.json in code")

    # ---- 事实 15：不创建 Finding ----
    def test_15_no_finding(self) -> None:
        import axiom.brain.canary_evidence_verification_integration as m
        self.assertNotIn("findings", set(vars(m).keys()), "module imports findings")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("Finding(", code_only, "module creates Finding() directly")
        self.assertNotIn("FindingStore", code_only, "module references FindingStore")

    # ---- 事实 16：不访问 FindingStore ----
    def test_16_no_finding_store(self) -> None:
        import axiom.brain.canary_evidence_verification_integration as m
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("FindingStore", code_only, "module accesses FindingStore")
        self.assertNotIn("Finding(", code_only, "module creates Finding() directly")

    # ---- 事实 17：不提交 bounty ----
    def test_17_no_bounty(self) -> None:
        import axiom.brain.canary_evidence_verification_integration as m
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

# -*- coding: utf-8 -*-
"""
Finding Projection Boundary 契约（AT126-135）。

建立 Finding Projection Boundary Contract：EvidenceCommitRef → FindingProjectionBoundary →
FindingCandidateRef。Candidate != Finding，这里只产生投影引用，不生成正式 Finding。

严格限制：
  - 不修改 findings/models.py。
  - 不调用 FindingStore。
  - 不生成正式 Finding。
  - 不进入 Bounty Submission。
  - 不读取 filesystem。
  - 不触发 Live Canary。
  - 不修改 EvidenceBinding。

依赖方向（单向，禁止 Controller 直接 import projection 模块）：
    Controller -> RuntimeBoundary -> FindingProjectionBoundary

事实 1（COMMIT_READY → CANDIDATE_READY）：project(commit ref) → FindingCandidateRef(status=CANDIDATE_READY)。
事实 2（缺 commit → BLOCK）：project(None) → BLOCK。
事实 3（状态错误 → BLOCK）：project(非 COMMIT_READY ref) → BLOCK。
事实 4（execution_id 缺失 → BLOCK）：project(无 execution_id ref) → BLOCK。
事实 5（frozen immutable）：FindingCandidateRef 为 frozen dataclass，赋值抛 AttributeError。
事实 6（Controller 不 import projection）：Controller 不 import canary_finding_projection 模块。
事实 7（RuntimeBoundary 单向依赖）：RuntimeBoundary import projection；Controller 不 import。
事实 8（无 network）：projection 模块命名空间干净（无 requests/httpx/socket/urllib）。
事实 9（无 filesystem）：projection 模块不 import os/json/Path；不读文件。
事实 10（不 import findings.models）：projection 模块不 import findings.models / findings 原语。
事实 11（不生成 Finding）：projection 模块不 create Finding() / persist()。
事实 12（不提交 bounty）：projection 模块不引用外部 bounty 平台。

禁止：实现真实 FindingStore / 创建 Finding() / persist() / 修改 findings/models.py /
自动提交 bounty / 触发 Live Canary / 修改 EvidenceBinding / 读取 filesystem。

RED 证明（实现前运行）：
    ModuleNotFoundError: No module named 'axiom.brain.canary_finding_projection'
"""

import os
import re
import sys
import unittest


def _strip_docstrings(source: str) -> str:
    """移除所有 triple-quote 字符串（docstring），仅保留代码文本避免 docstring 假阳性。"""
    return re.sub(r'""".*?"""', '', source, flags=re.S)

_CORE_SRC = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "..", "packages", "core", "src",
)
if _CORE_SRC not in sys.path:
    sys.path.insert(0, _CORE_SRC)

from axiom.brain.canary_finding_projection import (  # noqa: E402
    CANDIDATE_READY,
    FindingCandidateRef,
    FindingProjectionBoundary,
)
from axiom.brain.canary_evidence_commit import (  # noqa: E402
    COMMIT_READY,
    EvidenceCommitRef,
)
from axiom.brain.canary_runtime_boundary import CanaryRuntimeBoundary  # noqa: E402
from axiom.brain.canary_controller import CanaryController  # noqa: E402


# ---------------------------------------------------------------------------
# Fixtures（占位引用，非真实对象）
# ---------------------------------------------------------------------------
def _commit_ref(**kw) -> EvidenceCommitRef:
    base = dict(
        commit_id="runtime-123",
        evidence_ref="runtime-123",
        status=COMMIT_READY,
        reason="",
    )
    base.update(kw)
    return EvidenceCommitRef(**base)


class FindingProjectionContractTests(unittest.TestCase):
    """Finding Projection Boundary 契约。"""

    def setUp(self) -> None:
        self.boundary = FindingProjectionBoundary()

    # ---- 事实 1：COMMIT_READY → CANDIDATE_READY ----
    def test_01_ready_allows(self) -> None:
        ref = self.boundary.project(_commit_ref())
        self.assertEqual(ref.status, CANDIDATE_READY)
        self.assertEqual(ref.execution_id, "runtime-123")
        self.assertEqual(ref.candidate_id, "runtime-123")

    # ---- 事实 2：缺 commit → BLOCK ----
    def test_02_missing_commit_blocks(self) -> None:
        ref = self.boundary.project(None)
        self.assertEqual(ref.status, "BLOCK")

    # ---- 事实 3：状态错误 → BLOCK ----
    def test_03_wrong_status_blocks(self) -> None:
        ref = self.boundary.project(_commit_ref(status="FAILED"))
        self.assertEqual(ref.status, "BLOCK")

    # ---- 事实 4：execution_id 缺失 → BLOCK ----
    def test_04_missing_execution_id_blocks(self) -> None:
        ref = self.boundary.project(_commit_ref(evidence_ref=""))
        self.assertEqual(ref.status, "BLOCK")

    # ---- 事实 5：frozen immutable ----
    def test_05_ref_immutable(self) -> None:
        ref = self.boundary.project(_commit_ref())
        with self.assertRaises(AttributeError):
            ref.status = "BLOCK"  # type: ignore[misc]

    # ---- 事实 6：Controller 不 import projection ----
    def test_06_controller_no_projection_import(self) -> None:
        import axiom.brain.canary_controller as c
        leaked = {"canary_finding_projection", "FindingProjectionBoundary",
                  "FindingCandidateRef", "FindingProjectionRequest"}
        self.assertTrue(leaked.isdisjoint(set(vars(c).keys())),
                        f"controller has projection import: {leaked & set(vars(c).keys())}")

    def test_07_controller_delegates(self) -> None:
        controller = CanaryController()
        controller._runtime_boundary = CanaryRuntimeBoundary(
            finding_projection_boundary=FindingProjectionBoundary(),
        )
        ref = controller.prepare_finding_projection(_commit_ref())
        self.assertEqual(ref.status, CANDIDATE_READY)

    # ---- 事实 7：RuntimeBoundary 单向依赖 ----
    def test_08_runtime_boundary_one_way_dependency(self) -> None:
        import axiom.brain.canary_runtime_boundary as rb
        import axiom.brain.canary_controller as c
        self.assertIn("FindingProjectionBoundary", set(vars(rb).keys()),
                      "runtime boundary must import the projection boundary (one-way)")
        self.assertNotIn("canary_finding_projection", set(vars(c).keys()),
                      "controller must NOT import the projection module")

    def test_09_runtime_boundary_delegates(self) -> None:
        boundary = CanaryRuntimeBoundary(finding_projection_boundary=FindingProjectionBoundary())
        ref = boundary.prepare_finding_projection(_commit_ref())
        self.assertEqual(ref.status, CANDIDATE_READY)

    def test_10_runtime_boundary_no_boundary_blocks(self) -> None:
        boundary = CanaryRuntimeBoundary()
        ref = boundary.prepare_finding_projection(_commit_ref())
        self.assertEqual(ref.status, "BLOCK")

    # ---- 事实 8：无 network ----
    def test_11_no_network_imports(self) -> None:
        import axiom.brain.canary_finding_projection as m
        forbidden = {"requests", "httpx", "socket", "urllib"}
        self.assertTrue(forbidden.isdisjoint(set(vars(m).keys())),
                        f"projection network leaked: {forbidden & set(vars(m).keys())}")

    # ---- 事实 9：无 filesystem ----
    def test_12_no_filesystem_access(self) -> None:
        import axiom.brain.canary_finding_projection as m
        for mod in ("os", "json", "Path"):
            self.assertNotIn(mod, set(vars(m).keys()),
                             f"projection imports {mod} (filesystem access)")
        import inspect
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("open(", code_only, "projection reads a file")
        self.assertNotIn("authorized_canary.json", code_only,
                         "projection references configs/local/authorized_canary.json in code")

    # ---- 事实 10：不 import findings.models ----
    def test_13_no_findings_models_import(self) -> None:
        import axiom.brain.canary_finding_projection as m
        leaked = {"findings", "canary_finding", "Finding", "FindingStore"}
        self.assertTrue(leaked.isdisjoint(set(vars(m).keys())),
                        f"projection imports findings: {leaked & set(vars(m).keys())}")

    # ---- 事实 11：不生成 Finding ----
    def test_14_no_finding_creation(self) -> None:
        import axiom.brain.canary_finding_projection as m
        import inspect
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("Finding(", code_only, "projection creates Finding()")
        self.assertNotIn("persist(", code_only, "projection calls persist()")

    # ---- 事实 12：不提交 bounty ----
    def test_15_no_bounty_submission(self) -> None:
        import axiom.brain.canary_finding_projection as m
        forbidden = {"requests", "httpx", "socket", "submit_bounty"}
        leaked = forbidden & set(vars(m).keys())
        self.assertTrue(not leaked, f"projection has bounty submission: {leaked}")
        import inspect
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("submit_bounty(", code_only, "projection calls external bounty submission")


if __name__ == "__main__":
    unittest.main()

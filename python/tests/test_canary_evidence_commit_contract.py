# -*- coding: utf-8 -*-
"""
Evidence Commit Boundary 契约（AT116-125）。

建立 Evidence Commit Boundary Contract：EvidenceFinalizationRecord → EvidenceCommitBoundary →
EvidenceCommitRef。commit 只是 contract 状态，不是实际 evidence 写入。

严格限制：
  - 只建立 commit contract/ref。
  - 不调用真实 EvidenceStore。
  - 不写 filesystem。
  - 不修改 canary_evidence_binding.py。
  - 不生成 Finding。
  - 不提交 bounty。
  - 不触发真实 Canary。

依赖方向（单向，禁止 Controller 直接 import commit 模块）：
    Controller -> RuntimeBoundary -> EvidenceCommitBoundary

事实 1（正常 EVIDENCE_READY → COMMIT_READY）：commit(finalize record) → EvidenceCommitRef(status=COMMIT_READY)。
事实 2（缺 finalization → BLOCK）：commit(None) → BLOCK。
事实 3（状态错误 → BLOCK）：commit(非 EVIDENCE_READY record) → BLOCK。
事实 4（execution_id 缺失 → BLOCK）：commit(无 execution_id record) → BLOCK。
事实 5（frozen immutable）：EvidenceCommitRef 为 frozen dataclass，赋值抛 AttributeError。
事实 6（Controller 不 import commit module）：Controller 不 import canary_evidence_commit 模块。
事实 7（RuntimeBoundary 单向依赖）：RuntimeBoundary import commit；Controller 不 import。
事实 8（无 network）：commit 模块命名空间干净（无 requests/httpx/socket/urllib）。
事实 9（无 filesystem）：commit 模块不 import os/json/Path；不写文件。
事实 10（不修改 evidence binding）：commit 模块不 import evidence binding。
事实 11（不生成 finding）：commit 模块不 import findings models。
事实 12（不提交 bounty）：commit 模块不引用外部 bounty 平台。

禁止：实现真实 EvidenceStore / 写 filesystem / 修改 canary_evidence_binding / 创建 Finding /
修改 findings/models.py / 自动提交 bounty / 触发真实 Canary / 读取 configs/local。

RED 证明（实现前运行）：
    ModuleNotFoundError: No module named 'axiom.brain.canary_evidence_commit'
"""

import os
import sys
import unittest

_CORE_SRC = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "..", "packages", "core", "src",
)
if _CORE_SRC not in sys.path:
    sys.path.insert(0, _CORE_SRC)

from axiom.brain.canary_evidence_commit import (  # noqa: E402
    COMMIT_READY,
    EvidenceCommitBoundary,
    EvidenceCommitRef,
)
from axiom.brain.canary_evidence_finalization import (  # noqa: E402
    EVIDENCE_READY,
    EvidenceFinalizationRecord,
)
from axiom.brain.canary_runtime_boundary import CanaryRuntimeBoundary  # noqa: E402
from axiom.brain.canary_controller import CanaryController  # noqa: E402


# ---------------------------------------------------------------------------
# Fixtures（占位引用，非真实对象）
# ---------------------------------------------------------------------------
def _finalize_record(**kw) -> EvidenceFinalizationRecord:
    base = dict(
        execution_id="runtime-123",
        evidence_anchor="runtime-123",
        status=EVIDENCE_READY,
        reason="",
        created_at="2026-01-01T00:00:00Z",
        outcome_id="runtime-123",
    )
    base.update(kw)
    return EvidenceFinalizationRecord(**base)


class EvidenceCommitContractTests(unittest.TestCase):
    """Evidence Commit Boundary 契约。"""

    def setUp(self) -> None:
        self.boundary = EvidenceCommitBoundary()

    # ---- 事实 1：正常 EVIDENCE_READY → COMMIT_READY ----
    def test_01_ready_allows(self) -> None:
        ref = self.boundary.commit(_finalize_record())
        self.assertEqual(ref.status, COMMIT_READY)
        self.assertEqual(ref.evidence_ref, "runtime-123")

    # ---- 事实 2：缺 finalization → BLOCK ----
    def test_02_missing_finalization_blocks(self) -> None:
        ref = self.boundary.commit(None)
        self.assertEqual(ref.status, "BLOCK")

    # ---- 事实 3：状态错误 → BLOCK ----
    def test_03_wrong_status_blocks(self) -> None:
        ref = self.boundary.commit(_finalize_record(status="FAILED"))
        self.assertEqual(ref.status, "BLOCK")

    # ---- 事实 4：execution_id 缺失 → BLOCK ----
    def test_04_missing_execution_id_blocks(self) -> None:
        ref = self.boundary.commit(_finalize_record(execution_id=""))
        self.assertEqual(ref.status, "BLOCK")

    # ---- 事实 5：frozen immutable ----
    def test_05_ref_immutable(self) -> None:
        ref = self.boundary.commit(_finalize_record())
        with self.assertRaises(AttributeError):
            ref.status = "BLOCK"  # type: ignore[misc]

    # ---- 事实 6：Controller 不 import commit module ----
    def test_06_controller_no_commit_import(self) -> None:
        import axiom.brain.canary_controller as c
        leaked = {"canary_evidence_commit", "EvidenceCommitBoundary",
                  "EvidenceCommitRef", "EvidenceCommitRequest"}
        self.assertTrue(leaked.isdisjoint(set(vars(c).keys())),
                        f"controller has commit import: {leaked & set(vars(c).keys())}")

    def test_07_controller_delegates(self) -> None:
        controller = CanaryController()
        controller._runtime_boundary = CanaryRuntimeBoundary(
            evidence_commit_boundary=EvidenceCommitBoundary(),
        )
        ref = controller.prepare_evidence_commit(_finalize_record())
        self.assertEqual(ref.status, COMMIT_READY)

    # ---- 事实 7：RuntimeBoundary 单向依赖 ----
    def test_08_runtime_boundary_one_way_dependency(self) -> None:
        import axiom.brain.canary_runtime_boundary as rb
        import axiom.brain.canary_controller as c
        self.assertIn("EvidenceCommitBoundary", set(vars(rb).keys()),
                      "runtime boundary must import the commit boundary (one-way)")
        self.assertNotIn("canary_evidence_commit", set(vars(c).keys()),
                      "controller must NOT import the commit module")

    def test_09_runtime_boundary_delegates(self) -> None:
        boundary = CanaryRuntimeBoundary(evidence_commit_boundary=EvidenceCommitBoundary())
        ref = boundary.prepare_evidence_commit(_finalize_record())
        self.assertEqual(ref.status, COMMIT_READY)

    def test_10_runtime_boundary_no_boundary_blocks(self) -> None:
        boundary = CanaryRuntimeBoundary()
        ref = boundary.prepare_evidence_commit(_finalize_record())
        self.assertEqual(ref.status, "BLOCK")

    # ---- 事实 8：无 network ----
    def test_11_no_network_imports(self) -> None:
        import axiom.brain.canary_evidence_commit as m
        forbidden = {"requests", "httpx", "socket", "urllib"}
        self.assertTrue(forbidden.isdisjoint(set(vars(m).keys())),
                        f"commit network leaked: {forbidden & set(vars(m).keys())}")

    # ---- 事实 9：无 filesystem ----
    def test_12_no_filesystem_access(self) -> None:
        import axiom.brain.canary_evidence_commit as m
        for mod in ("os", "json", "Path"):
            self.assertNotIn(mod, set(vars(m).keys()),
                             f"commit imports {mod} (filesystem access)")
        import inspect
        source = inspect.getsource(m)
        code_only = "\n".join(source.split('"""')[2:])
        self.assertNotIn("open(", code_only, "commit opens a file")
        self.assertNotIn("write(", code_only, "commit writes to filesystem")
        self.assertNotIn("authorized_canary.json", code_only,
                         "commit references configs/local/authorized_canary.json in code")

    # ---- 事实 10：不修改 evidence binding ----
    def test_13_no_evidence_binding_modification(self) -> None:
        import axiom.brain.canary_evidence_commit as m
        leaked = {"canary_evidence_binding", "canary_evidence_binding_store",
                  "EvidenceBinding", "EvidenceBindingStore"}
        self.assertTrue(leaked.isdisjoint(set(vars(m).keys())),
                        f"commit touches evidence binding: {leaked & set(vars(m).keys())}")

    # ---- 事实 11：不生成 finding ----
    def test_14_no_finding_generation(self) -> None:
        import axiom.brain.canary_evidence_commit as m
        leaked = {"canary_finding", "Finding", "findings"}
        self.assertTrue(leaked.isdisjoint(set(vars(m).keys())),
                        f"commit generates findings: {leaked & set(vars(m).keys())}")

    # ---- 事实 12：不提交 bounty ----
    def test_15_no_bounty_submission(self) -> None:
        import axiom.brain.canary_evidence_commit as m
        forbidden = {"requests", "httpx", "socket", "submit_bounty"}
        leaked = forbidden & set(vars(m).keys())
        self.assertTrue(not leaked, f"commit has bounty submission: {leaked}")
        import inspect
        source = inspect.getsource(m)
        code_only = "\n".join(source.split('"""')[2:])
        self.assertNotIn("submit_bounty(", code_only, "commit calls external bounty submission")


if __name__ == "__main__":
    unittest.main()

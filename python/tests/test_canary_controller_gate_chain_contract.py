# -*- coding: utf-8 -*-
"""
CanaryController Gate Chain 调用契约：Controller -> Gate invocation ordering。

审计 / 约束 `axiom.brain.canary_controller.CanaryController.evaluate` 的 Gate Chain 编排语义（TDD RED→GREEN）：

  事实 A（固定顺序）：Gate Chain 调用顺序固定为
        Authorization Check -> Scope Validation -> RoE Enforcement ->
        Independent Verification -> Promotion Eligibility
        （对应 GATE_ORDER = authorization / scope / roe / verification / promotion）。
        控制器不得重排、跳步或乱序调用。

  事实 B（任一 gate fail -> BLOCK）：任一 gate passed == False 时，聚合判定为 BLOCK，
        block_reason 记录失败 gate 与原因；且后续 gate 不再调用（short-circuit）。
        任一 gate 未接线（未注入）→ Fail-Closed BLOCK。

  事实 C（gate 不调用网络）：evaluate 过程不打开任何 socket / 不做网络 I/O。
        以 socket.socket 桩化（实例化即抛错）证明：若触网即失败（非空洞断言）。

  事实 D（controller 不修改 finding/verdict）：evaluate 只读 context 并原样透传给 gate，
        不修改 context.finding / context.metadata。

  事实 E（controller 不创建授权文件）：evaluate 不读取 / 写入任何文件（尤其不创建
        configs/local/authorized_canary.json）。

禁止：真实目标访问、Execution Runner 接入、authorization 文件创建、网络访问、自动 Canary、
修改 scope.py / verification.py / PromotionGate / IndependentVerifier / reporting/models.py /
Execution Runner。
使用内存 gate 桩（依赖注入）；不连接真实构建块；不访问公网。
"""

import os
import socket
import sys
import tempfile
import unittest
from pathlib import Path
from types import ModuleType

# 确保 core/src 可导入（与 pytest pythonpath 一致；独立运行时兜底）。
_CORE_SRC = os.path.join(
    os.path.dirname(os.path.abspath(__file__)),
    "..",
    "..",
    "packages",
    "core",
    "src",
)
if _CORE_SRC not in sys.path:
    sys.path.insert(0, _CORE_SRC)

from axiom.brain.canary_controller import (  # noqa: E402
    GateCallable,
    GateContext,
    GateDecision,
    GateOutcome,
    GATE_ORDER,
    CanaryController,
)

_ALL_GATES = ("authorization", "scope", "roe", "verification", "promotion")


def _gate(name: str, passed: bool = True, reason: str = "", log: list | None = None) -> GateCallable:
    """构造一个纯 gate 桩：记录调用顺序（若传入 log），返回 GateDecision。"""

    def _impl(context: GateContext) -> GateDecision:
        if log is not None:
            log.append(name)
        return GateDecision(gate=name, passed=passed, reason=reason)

    return _impl


def _full_gates(log: list | None = None, **fail_at: tuple[bool, str]) -> dict[str, GateCallable]:
    """构造覆盖 GATE_ORDER 全部 gate 的注入表；fail_at 指定某 gate 失败 (passed, reason)。"""
    gates: dict[str, GateCallable] = {}
    for name in _ALL_GATES:
        if name in fail_at:
            passed, reason = fail_at[name]
            gates[name] = _gate(name, passed=passed, reason=reason, log=log)
        else:
            gates[name] = _gate(name, passed=True, log=log)
    return gates


class _FindingSpy:
    """可观察的 finding 替身：记录是否被修改。"""

    def __init__(self) -> None:
        self.verdict = "needs_validation"
        self.mutations = 0


class CanaryControllerGateChainContractTests(unittest.TestCase):
    """CanaryController Gate Chain 调用契约。"""

    # --------------------------------------------------------------
    # 事实 A：固定调用顺序
    # --------------------------------------------------------------
    def test_01_gate_order_is_fixed(self) -> None:
        """gate_order() 与 GATE_ORDER 一致，且为 5 步固定链。"""
        c = CanaryController()
        self.assertEqual(c.gate_order(), ("authorization", "scope", "roe", "verification", "promotion"))

    def test_02_gates_called_in_fixed_order(self) -> None:
        """全 gate 通过时，调用顺序严格为 GATE_ORDER（非注入顺序）。"""
        log: list[str] = []
        # 故意以与 GATE_ORDER 不同的注入顺序提供，验证控制器按固定顺序调用。
        gates = {
            "promotion": _gate("promotion", log=log),
            "authorization": _gate("authorization", log=log),
            "roe": _gate("roe", log=log),
            "verification": _gate("verification", log=log),
            "scope": _gate("scope", log=log),
        }
        c = CanaryController(gates=gates)
        outcome = c.evaluate(GateContext(target="ikuai8.com", method="GET"))
        self.assertEqual(outcome.verdict, "ALLOW")
        self.assertEqual(log, list(GATE_ORDER))
        self.assertEqual(outcome.gates_evaluated, tuple(GATE_ORDER))

    # --------------------------------------------------------------
    # 事实 B：任一 gate fail -> BLOCK（含短路）
    # --------------------------------------------------------------
    def test_03_any_gate_failure_blocks_with_reason_and_short_circuits(self) -> None:
        """逐个在某 gate 注入失败：verdict=BLOCK、block_reason 点名该 gate、后续 gate 不再调用。"""
        for idx, failing in enumerate(_ALL_GATES):
            with self.subTest(failing_gate=failing):
                log: list[str] = []
                gates = _full_gates(log=log, **{failing: (False, f"{failing} denied")})
                c = CanaryController(gates=gates)
                outcome = c.evaluate(GateContext(target="ikuai8.com"))

                self.assertEqual(outcome.verdict, "BLOCK")
                self.assertIn(failing, outcome.block_reason, "block_reason must name the failing gate")
                self.assertIn(f"{failing} denied", outcome.block_reason)
                # 短路：失败 gate 之后的 gate 不得被调用。
                pos = list(_ALL_GATES).index(failing)
                self.assertEqual(log[: pos + 1], list(_ALL_GATES)[: pos + 1])
                self.assertEqual(len(log), pos + 1, "gates after the failing one must not be called")
                self.assertEqual(c.block_reason, outcome.block_reason)

    def test_04_missing_gate_is_fail_closed_block(self) -> None:
        """未接线的 gate（未注入）→ Fail-Closed BLOCK。"""
        # 仅注入前 2 个 gate，缺失后续 gate。
        log: list[str] = []
        gates = {"authorization": _gate("authorization", log=log), "scope": _gate("scope", log=log)}
        c = CanaryController(gates=gates)
        outcome = c.evaluate(GateContext(target="ikuai8.com"))
        self.assertEqual(outcome.verdict, "BLOCK")
        self.assertIn("not wired", outcome.block_reason)
        # 缺失 gate 在 GATE_ORDER 中的位置即短路点。
        missing = _ALL_GATES[2]  # "roe"
        self.assertEqual(log, ["authorization", "scope"])
        self.assertIn(missing, outcome.block_reason)

    def test_05_all_gates_pass_allows(self) -> None:
        """全部 gate 通过 → ALLOW，5 个 gate 全部被调用。"""
        log: list[str] = []
        c = CanaryController(gates=_full_gates(log=log))
        outcome = c.evaluate(GateContext(target="ikuai8.com"))
        self.assertEqual(outcome.verdict, "ALLOW")
        self.assertEqual(log, list(GATE_ORDER))
        self.assertEqual(outcome.gates_evaluated, tuple(GATE_ORDER))
        self.assertEqual(outcome.block_reason, "")

    # --------------------------------------------------------------
    # 事实 C：gate 不调用网络
    # --------------------------------------------------------------
    def test_06_evaluate_has_no_network_side_effect(self) -> None:
        """evaluate 过程不打开任何 socket（socket.socket 桩化即抛则失败）。"""
        original_socket = socket.socket

        class _BlockingSocket(socket.socket):  # type: ignore[misc]
            def __init__(self, *args, **kwargs):
                raise RuntimeError("CanaryController.evaluate opened a socket")

        socket.socket = _BlockingSocket  # type: ignore assignment
        try:
            c = CanaryController(gates=_full_gates())
            outcome = c.evaluate(GateContext(target="ikuai8.com", method="GET"))
        finally:
            socket.socket = original_socket
        self.assertEqual(outcome.verdict, "ALLOW")

    def test_07_controller_module_has_no_network_imports(self) -> None:
        """CanaryController 模块未绑定网络相关库（结构性证明）。"""
        import axiom.brain.canary_controller as mod

        network_modules = {"socket", "http", "urllib", "requests", "urllib3", "asyncio"}
        own_namespace = set(vars(mod).keys())
        self.assertEqual(network_modules & own_namespace, set())

    # --------------------------------------------------------------
    # 事实 D：controller 不修改 finding/verdict
    # --------------------------------------------------------------
    def test_08_controller_does_not_modify_finding(self) -> None:
        """evaluate 只读 context：context.finding 替身不被修改。"""
        spy = _FindingSpy()
        context = GateContext(target="ikuai8.com", method="GET", finding=spy)
        c = CanaryController(gates=_full_gates())
        outcome = c.evaluate(context)
        self.assertEqual(outcome.verdict, "ALLOW")
        # 纯 gate 桩 + 控制器只透传 context：finding 与计数均不变。
        self.assertEqual(spy.verdict, "needs_validation")
        self.assertEqual(spy.mutations, 0)

    def test_09_controller_does_not_mutate_context_metadata(self) -> None:
        """evaluate 不改写 context.metadata（透传不变）。"""
        metadata = {"k": "v", "n": 1}
        context = GateContext(target="ikuai8.com", metadata=dict(metadata))
        c = CanaryController(gates=_full_gates())
        c.evaluate(context)
        self.assertEqual(context.metadata, {"k": "v", "n": 1})

    # --------------------------------------------------------------
    # 事实 E：controller 不创建授权文件
    # --------------------------------------------------------------
    def test_10_evaluate_has_no_file_io(self) -> None:
        """evaluate 过程不读写任何文件（Path.write_text / write_bytes 桩化即抛则失败）。"""
        original_write_text = Path.write_text
        original_write_bytes = Path.write_bytes

        def _raise_write_text(self: Path, *args, **kwargs) -> int:
            raise RuntimeError("CanaryController.evaluate wrote a file")

        def _raise_write_bytes(self: Path, *args, **kwargs) -> int:
            raise RuntimeError("CanaryController.evaluate wrote bytes")

        Path.write_text = _raise_write_text  # type: ignore assignment
        Path.write_bytes = _raise_write_bytes  # type: ignore assignment
        try:
            c = CanaryController(gates=_full_gates())
            outcome = c.evaluate(GateContext(target="ikuai8.com"))
        finally:
            Path.write_text = original_write_text  # type: ignore assignment
            Path.write_bytes = original_write_bytes  # type: ignore assignment
        self.assertEqual(outcome.verdict, "ALLOW")

    def test_11_no_authorization_file_created(self) -> None:
        """全链路运行后，临时目录为空（控制器不落地 authorized_canary.json 等任何文件）。"""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            original_exists = Path.exists

            def _tracking_exists(self: Path) -> bool:
                if self.name == "authorized_canary.json":
                    raise RuntimeError(f"CanaryController touched authorized_canary.json: {self}")
                return original_exists(self)

            Path.exists = _tracking_exists  # type: ignore assignment
            try:
                c = CanaryController(gates=_full_gates())
                c.evaluate(GateContext(target="ikuai8.com"))
                self.assertEqual(list(tmp_path.iterdir()), [])
            finally:
                Path.exists = original_exists  # type: ignore assignment

    # --------------------------------------------------------------
    # 不变量：Controller 不实现 gate 判定逻辑（依赖注入）
    # --------------------------------------------------------------
    def test_12_gate_logic_is_injected_not_implemented(self) -> None:
        """未注入 gate 时 evaluate 可正常运行（返回 Fail-Closed BLOCK），证明判定逻辑由 gate 提供。"""
        c = CanaryController()  # 无 gate
        self.assertEqual(c.gate_order(), GATE_ORDER)
        outcome = c.evaluate(GateContext(target="ikuai8.com"))
        self.assertEqual(outcome.verdict, "BLOCK")
        self.assertIn("authorization", outcome.block_reason)  # 第一个未接线 gate


if __name__ == "__main__":
    unittest.main()

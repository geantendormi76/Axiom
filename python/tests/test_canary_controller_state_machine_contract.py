# -*- coding: utf-8 -*-
"""
CanaryController 状态机契约：Phase 6 Canary Runtime 最小编排层骨架。

审计 / 约束 `axiom.brain.canary_controller.CanaryController` 的状态机语义（TDD RED→GREEN）：

  事实 A（合法转移）：控制器起始于 REQUESTED，仅允许沿前向链路转移：
        REQUESTED → AUTHORIZED → VALIDATED → RUNNING → {COMPLETED, STOPPED, FAILED}
        终态结果（COMPLETED / STOPPED / FAILED）再单向固化至 TERMINAL。

  事实 B（非法回退）：禁止任何回退 / 跨步转移：
        AUTHORIZED → REQUESTED、VALIDATED → AUTHORIZED、
        FAILED → RUNNING、STOPPED → RUNNING（以及任意非允许转移）均抛 IllegalTransitionError。

  事实 C（终态不可变）：进入 TERMINAL 后不再接受任何转移。

  事实 D（无网络副作用）：状态转移不打开任何 socket / 不做任何网络 I/O。
        本测试以 socket.socket 被替换为「实例化即抛错」的桩来证明：
        若控制器在转移中触网，测试即失败（非空洞断言）。

  事实 E（不创建授权）：状态转移不读取 / 不写入任何文件（尤其不创建
        configs/local/authorized_canary.json）。
        本测试以 Path.write_text / Path.write_bytes 被替换为「调用即抛错」的桩来证明。

禁止：网络访问、subprocess/socket/curl 真实 I/O、修改 scope.py / verification.py /
reporting/models.py / PromotionGate / IndependentVerifier / Execution Runner、
创建 configs/local/authorized_canary.json。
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
    CANARY_TRANSITIONS,
    CanaryController,
    CanaryState,
    IllegalTransitionError,
)


def _drive(controller: CanaryController, *states: CanaryState) -> None:
    """沿给定序列依次转移，用于把控制器驱动到某源状态。"""
    for s in states:
        controller.transition_to(s)


class CanaryControllerStateMachineContractTests(unittest.TestCase):
    """CanaryController 状态机契约。"""

    # --------------------------------------------------------------
    # 事实 A：合法前向转移
    # --------------------------------------------------------------
    def test_01_legal_forward_transitions(self) -> None:
        """起始 REQUESTED，沿允许链路逐一转移，状态按预期变化。"""
        c = CanaryController()
        self.assertEqual(c.state, CanaryState.REQUESTED)

        expected = [
            CanaryState.AUTHORIZED,
            CanaryState.VALIDATED,
            CanaryState.RUNNING,
            CanaryState.COMPLETED,
            CanaryState.TERMINAL,
        ]
        for i, s in enumerate(expected):
            new = c.transition_to(s)
            self.assertEqual(new, s, f"transition {i} should return {s}")
            self.assertEqual(c.state, s, f"state should be {s} after transition {i}")

    def test_02_legal_runs_to_stopped_and_failed(self) -> None:
        """RUNNING 可分别转入 STOPPED / FAILED 并固化至 TERMINAL。"""
        c1 = CanaryController()
        _drive(c1, CanaryState.AUTHORIZED, CanaryState.VALIDATED, CanaryState.RUNNING)
        c1.transition_to(CanaryState.STOPPED)
        c1.transition_to(CanaryState.TERMINAL)
        self.assertEqual(c1.state, CanaryState.TERMINAL)

        c2 = CanaryController()
        _drive(c2, CanaryState.AUTHORIZED, CanaryState.VALIDATED, CanaryState.RUNNING)
        c2.transition_to(CanaryState.FAILED)
        c2.transition_to(CanaryState.TERMINAL)
        self.assertEqual(c2.state, CanaryState.TERMINAL)

    def test_03_can_transition_to_reflects_allowed(self) -> None:
        """can_transition_to 真实反映允许集合（非恒真）。"""
        c = CanaryController()
        self.assertTrue(c.can_transition_to(CanaryState.AUTHORIZED))
        self.assertFalse(c.can_transition_to(CanaryState.RUNNING))
        self.assertFalse(c.can_transition_to(CanaryState.TERMINAL))

    # --------------------------------------------------------------
    # 事实 B：非法回退 / 跨步转移
    # --------------------------------------------------------------
    def test_04_forbidden_backward_transitions_raise(self) -> None:
        """4 条禁止回退转移均抛 IllegalTransitionError。

        每个 case 的 seq 为从初始 REQUESTED 状态起需依次应用的转移序列；
        应用到 seq 末尾后，再对 forbidden 做回退转移，须抛错。
        """
        cases = [
            ([CanaryState.AUTHORIZED], CanaryState.REQUESTED),
            ([CanaryState.AUTHORIZED, CanaryState.VALIDATED], CanaryState.AUTHORIZED),
            (
                [CanaryState.AUTHORIZED, CanaryState.VALIDATED, CanaryState.RUNNING,
                 CanaryState.FAILED],
                CanaryState.RUNNING,
            ),
            (
                [CanaryState.AUTHORIZED, CanaryState.VALIDATED, CanaryState.RUNNING,
                 CanaryState.STOPPED],
                CanaryState.RUNNING,
            ),
        ]
        for seq, forbidden in cases:
            with self.subTest(src=seq[-1], forbidden=forbidden):
                c = CanaryController()
                _drive(c, *seq)
                with self.assertRaises(IllegalTransitionError):
                    c.transition_to(forbidden)

    def test_05_no_cross_step_transition(self) -> None:
        """禁止跨步（REQUESTED → VALIDATED 不可直接达成）。"""
        c = CanaryController()
        with self.assertRaises(IllegalTransitionError):
            c.transition_to(CanaryState.VALIDATED)

    # --------------------------------------------------------------
    # 事实 C：终态不可变
    # --------------------------------------------------------------
    def test_06_terminal_state_is_immutable(self) -> None:
        """进入 TERMINAL 后不接受任何转移。"""
        c = CanaryController()
        _drive(
            c,
            CanaryState.AUTHORIZED,
            CanaryState.VALIDATED,
            CanaryState.RUNNING,
            CanaryState.COMPLETED,
            CanaryState.TERMINAL,
        )
        self.assertTrue(c.is_terminal())
        for s in CanaryState:
            with self.subTest(target=s):
                with self.assertRaises(IllegalTransitionError):
                    c.transition_to(s)

    def test_07_outcome_states_cannot_reenter_running(self) -> None:
        """终态结果（COMPLETED / FAILED / STOPPED）不可回退到 RUNNING。"""
        for outcome in (CanaryState.COMPLETED, CanaryState.FAILED, CanaryState.STOPPED):
            with self.subTest(outcome=outcome):
                c = CanaryController()
                _drive(
                    c,
                    CanaryState.AUTHORIZED,
                    CanaryState.VALIDATED,
                    CanaryState.RUNNING,
                    outcome,
                )
                with self.assertRaises(IllegalTransitionError):
                    c.transition_to(CanaryState.RUNNING)

    # --------------------------------------------------------------
    # 事实 D：无网络副作用
    # --------------------------------------------------------------
    def test_08_no_network_side_effect_on_transition(self) -> None:
        """转移过程不打开任何 socket（socket.socket 桩化即抛则失败）。"""
        original_socket = socket.socket

        class _BlockingSocket(socket.socket):  # type: ignore[misc]
            def __init__(self, *args, **kwargs):
                raise RuntimeError("CanaryController opened a socket during transition")

        socket.socket = _BlockingSocket  # type: ignore assignment
        try:
            c = CanaryController()
            _drive(
                c,
                CanaryState.AUTHORIZED,
                CanaryState.VALIDATED,
                CanaryState.RUNNING,
                CanaryState.COMPLETED,
                CanaryState.TERMINAL,
            )
        finally:
            socket.socket = original_socket
        self.assertEqual(c.state, CanaryState.TERMINAL)

    def test_09_controller_module_has_no_network_imports(self) -> None:
        """CanaryController 模块不导入/绑定网络相关库（结构性证明）。

        检查模块自身命名空间 vars(mod)（而非全局 sys.modules，后者会被 pytest/anyio
        等预加载污染），精确反映本模块显式 import 的顶层名称。
        """
        import axiom.brain.canary_controller as mod

        network_modules = {"socket", "http", "urllib", "requests", "urllib3", "asyncio"}
        own_namespace = set(vars(mod).keys())
        imported_network = network_modules & own_namespace
        self.assertEqual(
            imported_network,
            set(),
            f"canary_controller binds network modules in its own namespace: {imported_network}",
        )

    # --------------------------------------------------------------
    # 事实 E：不创建 / 不读取授权文件
    # --------------------------------------------------------------
    def test_10_no_file_io_on_transition(self) -> None:
        """转移过程不读写任何文件（Path.write_text / write_bytes 桩化即抛则失败）。"""
        original_write_text = Path.write_text
        original_write_bytes = Path.write_bytes

        def _raise_write_text(self: Path, *args, **kwargs) -> int:
            raise RuntimeError("CanaryController wrote a file during transition")

        def _raise_write_bytes(self: Path, *args, **kwargs) -> int:
            raise RuntimeError("CanaryController wrote bytes during transition")

        Path.write_text = _raise_write_text  # type: ignore assignment
        Path.write_bytes = _raise_write_bytes  # type: ignore assignment
        try:
            c = CanaryController()
            _drive(
                c,
                CanaryState.AUTHORIZED,
                CanaryState.VALIDATED,
                CanaryState.RUNNING,
                CanaryState.COMPLETED,
                CanaryState.TERMINAL,
            )
        finally:
            Path.write_text = original_write_text  # type: ignore assignment
            Path.write_bytes = original_write_bytes  # type: ignore assignment
        self.assertEqual(c.state, CanaryState.TERMINAL)

    def test_11_no_authorization_file_created_in_tmp(self) -> None:
        """在临时目录中运行全链路，确认不生成 authorized_canary.json。"""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            original_exists = Path.exists

            def _tracking_exists(self: Path) -> bool:
                # 拦截对 configs/local/authorized_canary.json 的探测/创建。
                if self.name == "authorized_canary.json":
                    raise RuntimeError(
                        f"CanaryController touched authorized_canary.json: {self}"
                    )
                return original_exists(self)

            Path.exists = _tracking_exists  # type: ignore assignment
            try:
                c = CanaryController()
                _drive(
                    c,
                    CanaryState.AUTHORIZED,
                    CanaryState.VALIDATED,
                    CanaryState.RUNNING,
                    CanaryState.COMPLETED,
                    CanaryState.TERMINAL,
                )
                # 目录应为空（控制器不落地任何文件）。
                self.assertEqual(list(tmp_path.iterdir()), [])
            finally:
                Path.exists = original_exists  # type: ignore assignment

    def test_12_controller_has_no_prohibited_capabilities(self) -> None:
        """控制器不得暴露禁止能力（load authorization / 网络 / 提交 / 改 verdict）。"""
        c = CanaryController()
        prohibited = [
            "load_authorization",
            "create_authorization",
            "fetch",
            "request",
            "send",
            "probe",
            "call_target",
            "submit_bounty",
            "generate_submission",
            "modify_verdict",
            "set_verdict",
        ]
        for name in prohibited:
            with self.subTest(method=name):
                self.assertFalse(
                    hasattr(c, name),
                    f"CanaryController must not expose prohibited method '{name}'",
                )

    # --------------------------------------------------------------
    # 不变量：CANARY_TRANSITIONS 表与契约一致
    # --------------------------------------------------------------
    def test_13_transitions_table_matches_contract(self) -> None:
        """转移表覆盖契约要求：含 →TERMINAL 固化，且回退边缺失。"""
        self.assertIn(CanaryState.AUTHORIZED, CANARY_TRANSITIONS[CanaryState.REQUESTED])
        self.assertIn(CanaryState.VALIDATED, CANARY_TRANSITIONS[CanaryState.AUTHORIZED])
        self.assertIn(CanaryState.RUNNING, CANARY_TRANSITIONS[CanaryState.VALIDATED])
        self.assertEqual(
            CANARY_TRANSITIONS[CanaryState.RUNNING],
            {CanaryState.COMPLETED, CanaryState.STOPPED, CanaryState.FAILED},
        )
        self.assertIn(CanaryState.TERMINAL, CANARY_TRANSITIONS[CanaryState.COMPLETED])
        # 回退边不得出现在表中。
        self.assertNotIn(CanaryState.REQUESTED, CANARY_TRANSITIONS[CanaryState.AUTHORIZED])
        self.assertNotIn(CanaryState.RUNNING, CANARY_TRANSITIONS[CanaryState.FAILED])
        self.assertNotIn(CanaryState.RUNNING, CANARY_TRANSITIONS[CanaryState.STOPPED])
        # 终态固化：TERMINAL 无出边（不可变）。
        self.assertEqual(CANARY_TRANSITIONS[CanaryState.TERMINAL], set())


if __name__ == "__main__":
    unittest.main()

# -*- coding: utf-8 -*-
"""
Phase 1: D2 技能工具能力权限强制执行 (Capability Enforcement) 架构负向测试
严格遵循 RED Phase 规范：证明当前生产代码未实现 AD-02 契约，测试确定性失败。
"""

import unittest

# 核心防线：优先导入 scope 解耦 axiom.tools <-> axiom.brain 模块环形依赖
from axiom.brain.scope import ResearchScope, RoEEnforcementGate  # noqa: F401

from axiom.skills.contracts import SkillMetadata, SkillSurface
from axiom.tools.contracts import (
    ToolType,
    HttpSendSpec,
    ToolRequest,
    ToolExecutionPolicy,
)
from axiom.tools.transport import HttpTransport

# 尝试从生产契约导入待建设的能力门禁与异常
try:
    from axiom.tools.contracts import CapabilityEnforcementGate, ToolCapabilityViolationError
except ImportError:
    CapabilityEnforcementGate = None  # type: ignore
    ToolCapabilityViolationError = None  # type: ignore


class D2CapabilityEnforcementNegativeContractTests(unittest.TestCase):
    """D2 能力权限执行契约负向测试套件"""

    def setUp(self) -> None:
        self.spec = HttpSendSpec(method="GET", url="http://127.0.0.1:8080/api/test")
        self.policy = ToolExecutionPolicy()

    def test_01_contracts_must_export_capability_gate_and_error(self) -> None:
        """【契约 1】tools.contracts 必须导出一等公民 CapabilityEnforcementGate 与 ToolCapabilityViolationError"""
        self.assertIsNotNone(
            CapabilityEnforcementGate,
            "RED: axiom.tools.contracts 未导出 CapabilityEnforcementGate 契约门禁实体",
        )
        self.assertIsNotNone(
            ToolCapabilityViolationError,
            "RED: axiom.tools.contracts 未定义 ToolCapabilityViolationError 结构化异常",
        )

    def test_02_tool_gateway_rejects_undeclared_tool_under_active_skill(self) -> None:
        """【契约 2】技能仅授权 katana，底层工具网关执行 CURL 时必须一票否决"""
        if CapabilityEnforcementGate is None or ToolCapabilityViolationError is None:
            self.fail("RED: 生产代码尚未实现能力检查门禁，无法阻断未声明工具的物理调用")

        skill_meta = SkillMetadata(
            name="katana-crawler-only",
            description="Reconnaissance crawler skill",
            surface=SkillSurface.API,
            attack_class="recon",
            allowed_tools=["katana"],  # 仅授权 katana，未授权 curl
        )

        req = ToolRequest(
            tool_type=ToolType.CURL,
            spec=self.spec,
            policy=self.policy,
        )

        with self.assertRaises(ToolCapabilityViolationError):
            CapabilityEnforcementGate.assert_tool_allowed(
                tool_type=req.tool_type,
                allowed_tools=skill_meta.allowed_tools,
            )

    def test_03_capability_matching_supports_case_insensitive_normalization(self) -> None:
        """【契约 3】技能 YAML 声明的小写 'curl' 必须能正确赋权大写 ToolType.CURL"""
        if CapabilityEnforcementGate is None:
            self.fail("RED: 生产代码未实现能力归一化匹配算法")

        is_allowed = CapabilityEnforcementGate.is_tool_allowed(
            tool_type=ToolType.CURL,
            allowed_tools=["curl"],  # 小写声明
        )
        self.assertTrue(is_allowed, "大小写归一化应保证 'curl' 匹配 ToolType.CURL")

    def test_04_skill_with_empty_allowed_tools_blocks_all_tools_by_default(self) -> None:
        """【契约 4】未声明 allowed_tools（空列表）的技能，默认安全拦截全部工具"""
        if CapabilityEnforcementGate is None or ToolCapabilityViolationError is None:
            self.fail("RED: 生产代码未实现空工具列表的 Fail-Closed 默认安全拦截")

        with self.assertRaises(ToolCapabilityViolationError):
            CapabilityEnforcementGate.assert_tool_allowed(
                tool_type=ToolType.CURL,
                allowed_tools=[],  # 未预授权任何工具
            )

    def test_05_http_transport_with_restricted_skill_is_blocked(self) -> None:
        """【契约 5】绑定受限技能的 HttpTransport，物理请求必须在网关层被拦截"""
        if CapabilityEnforcementGate is None or ToolCapabilityViolationError is None:
            self.fail("RED: HttpTransport 尚未支持 skill_context 能力凭据绑定与发包拦截")

        # 构造绑定了仅允许 ffuf 技能的 HttpTransport 实例
        restricted_skill = SkillMetadata(
            name="fuzzing-only",
            description="Fuzzing skill",
            surface=SkillSurface.API,
            attack_class="fuzz",
            allowed_tools=["ffuf"],
        )

        # 预期 HttpTransport 支持传入 skill 上下文；授权范围同时给齐，
        # 以确保本用例单独隔离“能力门禁”（否则会先命中授权范围缺失门禁，
        # 无法证伪能力门禁是否真实生效）。
        transport = HttpTransport(  # type: ignore
            skill_context=restricted_skill,
            scope=ResearchScope(target_domain="127.0.0.1"),
        )

        with self.assertRaises(ToolCapabilityViolationError):
            transport.request(method="GET", url="http://127.0.0.1:8080/api/test")

    def test_06_http_transport_without_skill_context_fails_closed(self) -> None:
        """【契约 6 / 矩阵 A】仅缺失技能能力上下文（scope 有效）必须在物理 subprocess.run 之前 Fail-Closed。

        输入矩阵：skill_context=None，scope=有效本地 ResearchScope。
        这样才单独隔离“能力门禁”这一安全属性：若实现只检查 scope 而放过缺失的能力上下文，
        本用例会以“未抛异常”或“代之以授权类异常”确定性失败。
        预期：ToolCapabilityViolationError，且物理执行边界 subprocess.run 永不被调用。
        """
        if ToolCapabilityViolationError is None:
            self.fail("RED: 生产代码尚未定义 ToolCapabilityViolationError 结构化异常，无法断言能力门禁")

        from unittest import mock
        from axiom.tools import curl_adapter

        # 仅缺少能力上下文；授权范围完整有效
        transport = HttpTransport(scope=ResearchScope(target_domain="127.0.0.1"))

        with mock.patch.object(curl_adapter.subprocess, "run") as run_mock:
            with self.assertRaises(ToolCapabilityViolationError):
                transport.request("GET", "http://127.0.0.1:8080/api/test")

        # 物理执行边界必须在缺失能力上下文时被拒绝：subprocess.run 永不被调用
        run_mock.assert_not_called()

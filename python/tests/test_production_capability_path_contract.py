# -*- coding: utf-8 -*-
"""
Task 36-B — 生产调用链能力上下文接线契约验证（只读本地 fixture，零出网）

验证目标（对应任务 4 个验收问题）：
  Q1  正常的、可信的授权调用能否进入真实物理执行入口？
  Q2  缺失或伪造的 capability context 是否仍被拒绝？
  Q3  超出 scope / 过期授权 / 不允许的 HTTP 方法是否仍被拒绝？
  Q4  本次修改是否保留 Task 35 已确立的 DEC-3 门禁顺序？

纪律：
  - 仅用本地 LocalFixtureServer（127.0.0.1），不访问公网、不扫描、不执行 PoC。
  - 只验证与本次改动（run_targeted_audit.py 接线 skill_context）直接相关的路径。
  - 不扩大为全量回归/突变；不能回答的问题显式说明原因，不自动补测。
"""

import sys
from pathlib import Path

import pytest

_THIS_DIR = Path(__file__).resolve().parent
_SRC = Path("/home/zhz/Axiom/python/packages/core/src")
_SCRIPTS = Path("/home/zhz/Axiom/python/scripts")
for p in (_SRC, _SCRIPTS):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from fixtures.local_server_fixture import LocalFixtureServer  # noqa: E402

import run_targeted_audit as _rtl  # noqa: E402
from axiom.brain.scope import (  # noqa: E402
    ResearchScope,
    RoEEnforcementGate,
    AuthorizationPrerequisiteError,
    OutOfScopeError,
)
from axiom.tools.transport import HttpTransport  # noqa: E402
from axiom.tools import curl_adapter  # noqa: E402
from axiom.tools.contracts import (  # noqa: E402
    ToolCapabilityViolationError,
    CapabilityEnforcementGate,
    ToolType,
)
from axiom.skills.contracts import SkillMetadata, SkillSurface  # noqa: E402


def _write_record(d: Path, name: str, **fields) -> Path:
    import json
    p = d / name
    p.write_text(json.dumps(fields), encoding="utf-8")
    return p


_VALID_RECORD = {
    "authorization_id": "AUTH-36B-001",
    "target_domain": "127.0.0.1",
    "authorized_by": "sec-eng",
    "approved_by": "operator-001",
    "approved_at": "2026-01-01T00:00:00Z",
    "authorized_at": "2026-01-01T00:00:00Z",
    "valid_until": "2099-01-01T00:00:00Z",
    "approval_reference": "REF-36B-001",
    "scope_statement": "read-only canary on 127.0.0.1",
    "operator_identity": {"human_operator_id": "operator-001", "role": "canary_operator", "tenant_id": "anon"},
    "engagement_type": "READ_ONLY_CANARY",
    "allow_destructive": False,
    "allowed_methods": ["GET", "HEAD"],
}


# ---------------------------------------------------------------------------
# Q1 — 可信授权调用能否进入真实物理执行入口
# ---------------------------------------------------------------------------
def test_q1a_capability_context_is_credible_and_authorizes_curl():
    """【Q1-a】生产入口的能力上下文源自 canonical 技能注册表，且显式授权 curl。

    可信性证据：来源是 `.agents/skills/*/SKILL.md` 声明的 allowed-tools（非
    SimpleNamespace 伪造、非默认填充、无 issuer/签名发明）。
    """
    ctx = _rtl._build_capability_context()
    assert ctx is not None, "可信能力上下文应从注册表创建，不得为 None"
    assert isinstance(ctx, SkillMetadata), f"应为 SkillMetadata，实际 {type(ctx).__name__}"
    assert CapabilityEnforcementGate.is_tool_allowed(ToolType.CURL, ctx.allowed_tools), (
        f"能力上下文必须授权 curl，实际 allowed_tools={ctx.allowed_tools}"
    )


def test_q1b_production_entry_wires_credible_context():
    """【Q1-b】run_pipeline 构造的 HttpTransport 携带注册表来源的可信 skill_context。

    通过替换 HttpTransport 捕获生产入口实际传入的能力上下文（非测试手动构造）。
    """
    captured = {}
    real_init = HttpTransport.__init__

    def spy_init(self, *a, **k):
        captured["skill_context"] = k.get("skill_context")
        return real_init(self, *a, **k)

    HttpTransport.__init__ = spy_init
    try:
        import tempfile
        from axiom.brain.scope import DEFAULT_AUTHORIZATION_PATH  # noqa: F401

        with tempfile.TemporaryDirectory() as wd:
            from pathlib import Path as _P
            wd = _P(wd)
            rec = _write_record(wd, "auth.json", **_VALID_RECORD)
            tasks = wd / "tasks.json"
            tasks.write_text('{"tasks": [{"method": "GET", "path": "/"}]}', encoding="utf-8")
            ns = _rtl.parse_args([
                "--tasks", str(tasks),
                "--base-url", "http://127.0.0.1:9999/",
                "--output-dir", str(wd / "out"),
                "--authorization-record", str(rec),
                "--max-tasks", "1",
            ])
            _rtl.run_pipeline(ns)
    finally:
        HttpTransport.__init__ = real_init

    ctx = captured.get("skill_context")
    assert ctx is not None, "生产入口未传入 skill_context（断点未修复）"
    assert CapabilityEnforcementGate.is_tool_allowed(ToolType.CURL, ctx.allowed_tools), (
        f"生产入口传入的能力上下文未授权 curl：{getattr(ctx,'allowed_tools',None)}"
    )


def test_q1c_credible_context_reaches_physical_execution():
    """【Q1-c】用生产入口同源构造的能力上下文，真实 GET 可到达物理 curl 出口并返回 200。

    与生产接线完全一致：HttpTransport(scope, skill_context=_build_capability_context())。
    本地 fixture 即物理执行入口（真实 subprocess curl），非 mock。
    """
    with LocalFixtureServer() as fixture:
        scope = ResearchScope(target_domain="127.0.0.1", allowed_methods=["GET"])
        transport = HttpTransport(
            scope=scope,
            default_timeout=5,
            skill_context=_rtl._build_capability_context(),
        )
        result = transport.request("GET", f"{fixture.base_url}/ok")
    assert result.status_code == 200, f"可信授权调用应进入物理执行，实际状态码 {result.status_code}"


# ---------------------------------------------------------------------------
# Q2 — 缺失 / 伪造的 capability context 仍被拒绝
# ---------------------------------------------------------------------------
def test_q2a_missing_context_fails_closed_before_subprocess():
    """【Q2-a】生产入口能力上下文缺失（注册表无 curl 技能 ⇒ None）时 Fail-Closed。

    模拟可信来源缺失：把 _build_capability_context 置空，生产接线传入 None，
    物理 subprocess.run 永不被调用。
    """
    from unittest import mock

    orig = _rtl._build_capability_context
    _rtl._build_capability_context = lambda: None  # type: ignore
    try:
        with LocalFixtureServer() as fixture:
            scope = ResearchScope(target_domain="127.0.0.1", allowed_methods=["GET"])
            transport = HttpTransport(scope=scope, default_timeout=5, skill_context=None)
            with mock.patch.object(curl_adapter.subprocess, "run") as run_mock:
                try:
                    transport.request("GET", f"{fixture.base_url}/ok")
                    self_fail = False
                except ToolCapabilityViolationError:
                    self_fail = True
            assert self_fail, "缺失能力上下文必须被能力门禁拒绝"
            run_mock.assert_not_called()
    finally:
        _rtl._build_capability_context = orig


def test_q2b_forged_context_without_curl_is_rejected():
    """【Q2-b】伪造的（不含 curl 的）能力上下文仍被 allowed_tools 门禁一票否决。"""
    from unittest import mock
    from axiom.tools import curl_adapter

    forged = SkillMetadata(
        name="ffuf-only",
        description="forged context that only allows ffuf",
        surface=SkillSurface.API,
        attack_class="fuzz",
        allowed_tools=["ffuf"],  # 不含 curl
    )
    with LocalFixtureServer() as fixture:
        scope = ResearchScope(target_domain="127.0.0.1", allowed_methods=["GET"])
        transport = HttpTransport(scope=scope, default_timeout=5, skill_context=forged)
        with mock.patch.object(curl_adapter.subprocess, "run") as run_mock:
            with pytest.raises(ToolCapabilityViolationError):
                transport.request("GET", f"{fixture.base_url}/ok")
            run_mock.assert_not_called()


# ---------------------------------------------------------------------------
# Q3 — 超出 scope / 过期授权 / 不允许的方法仍被拒绝
# ---------------------------------------------------------------------------
def test_q3a_out_of_scope_host_rejected_before_subprocess():
    """【Q3-a】目标主机越界：RoE 在物理出口前 OutOfScopeError，subprocess.run 不调用。"""
    from unittest import mock

    scope = ResearchScope(target_domain="authorized.test", allowed_methods=["GET"])
    transport = HttpTransport(
        scope=scope,
        default_timeout=5,
        skill_context=_rtl._build_capability_context(),
    )
    with LocalFixtureServer() as fixture:
        with mock.patch.object(curl_adapter.subprocess, "run") as run_mock:
            with pytest.raises(OutOfScopeError):
                transport.request("GET", f"{fixture.base_url}/ok")
            run_mock.assert_not_called()


def test_q3b_expired_authorization_fails_closed():
    """【Q3-b】过期授权记录：RoE 生效窗口校验 Fail-Closed（AuthorizationPrerequisiteError）。"""
    from unittest import mock
    import tempfile

    scope_capture = {}
    real_init = HttpTransport.__init__

    def spy_init(self, *a, **k):
        scope_capture["scope"] = k.get("scope")
        return real_init(self, *a, **k)

    HttpTransport.__init__ = spy_init
    try:
        with tempfile.TemporaryDirectory() as wd:
            from pathlib import Path as _P
            wd = _P(wd)
            expired = dict(_VALID_RECORD)
            expired.update({
                "target_domain": "expired.canary.test",
                "authorized_at": "2020-01-01T00:00:00Z",
                "valid_until": "2020-02-01T00:00:00Z",
            })
            rec = _write_record(wd, "auth.json", **expired)
            tasks = wd / "tasks.json"
            tasks.write_text('{"tasks": [{"method": "GET", "path": "/"}]}', encoding="utf-8")
            ns = _rtl.parse_args([
                "--tasks", str(tasks),
                "--base-url", "http://expired.canary.test:9999/",
                "--output-dir", str(wd / "out"),
                "--authorization-record", str(rec),
            ])
            _rtl.run_pipeline(ns)
        scope = scope_capture.get("scope")
        assert scope is not None
        # 过期记录透传至 scope.authorization_record；外部目标 RoE 有效期窗口应 Fail-Closed
        with pytest.raises(AuthorizationPrerequisiteError):
            RoEEnforcementGate.assert_allowed(
                url="http://expired.canary.test/ok", method="GET", scope=scope
            )
    finally:
        HttpTransport.__init__ = real_init


def test_q3c_disallowed_method_read_only_cap():
    """【Q3-c】READ_ONLY_CANARY 下非 GET/HEAD（如 POST）被只读硬上限拒绝。"""
    from unittest import mock
    import tempfile

    scope_capture = {}
    real_init = HttpTransport.__init__

    def spy_init(self, *a, **k):
        scope_capture["scope"] = k.get("scope")
        return real_init(self, *a, **k)

    HttpTransport.__init__ = spy_init
    try:
        with tempfile.TemporaryDirectory() as wd:
            from pathlib import Path as _P
            wd = _P(wd)
            rec = _write_record(wd, "auth.json", **_VALID_RECORD)
            tasks = wd / "tasks.json"
            tasks.write_text('{"tasks": [{"method": "GET", "path": "/"}]}', encoding="utf-8")
            ns = _rtl.parse_args([
                "--tasks", str(tasks),
                "--base-url", "http://127.0.0.1:9999/",
                "--output-dir", str(wd / "out"),
                "--authorization-record", str(rec),
            ])
            _rtl.run_pipeline(ns)
        scope = scope_capture.get("scope")
        assert scope is not None
        assert scope.authorization_record.engagement_type == "READ_ONLY_CANARY"
        with pytest.raises(Exception):
            RoEEnforcementGate.assert_allowed(url="http://127.0.0.1/ok", method="POST", scope=scope)
    finally:
        HttpTransport.__init__ = real_init


# ---------------------------------------------------------------------------
# Q4 — 保留 Task 35 确立的 DEC-3 门禁顺序
# ---------------------------------------------------------------------------
def test_q4_dec3_ordering_scope_before_capability():
    """【Q4】scope 缺失优先报 AuthorizationPrerequisiteError（能力之前），DEC-3 未变。

    复用 test_http_transport 既有的 test_10/test_11 冻结语义：门面不抢占优先级、
    能力拒绝源自物理出口。本用例在生产入口同构验证「Scope 存在性 → RoE → 能力」。
    """
    from unittest import mock
    from axiom.tools import curl_adapter

    # scope=None + 可信能力上下文：应首先报授权前置条件错误（非能力错误）
    transport = HttpTransport(skill_context=_rtl._build_capability_context())
    with mock.patch.object(curl_adapter.subprocess, "run") as run_mock:
        with pytest.raises(AuthorizationPrerequisiteError):
            transport.request("GET", "http://127.0.0.1:9999/ok")
        run_mock.assert_not_called()

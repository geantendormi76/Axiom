"""【正式授权契约对齐】新增针对性契约测试。

对齐 CANARY-AUTHORIZATION-CONTRACT.md 正式契约与 ADR 0008/0009/0010/0011：

- AUTH-FORMAL-1: 缺失批准身份（operator_identity.approved_by / approval_reference）
  时，load_authorization_record 必须 Fail-Closed 拒绝。
- AUTH-FORMAL-2: scope_statement 为空、allowed_methods 非 GET/HEAD 子集
  （READ_ONLY_CANARY）、excluded_paths 类型错误时，加载器明确拒绝。
- AUTH-FORMAL-3: 经加载器校验的合成授权记录构造的只读 Scope，其 allowed_methods
  由授权记录决定（GET/HEAD），且 READ_ONLY POST 被真实 RoE 门禁阻断。
- AUTH-FORMAL-4: 排除路径经 Scope 透传至真实 RoE 门禁；命中被排除路径被阻断，
  未命中的合法路径通过主机校验。
- AUTH-FORMAL-5: 合成授权记录「加载成功」不等于「获得任意真实目标执行授权」——
  对越界外部主机仍 Fail-Closed（ADR 0011 精确主机匹配）。

全部使用测试临时目录构造合成授权记录；不创建 configs/local/authorized_canary.json；
不产生任何网络 / curl 行为。
"""
import json as _json
import sys as _sys
import tempfile as _tempfile
from pathlib import Path as _Path

import pytest

_scripts_dir = _Path(__file__).resolve().parents[1] / "scripts"
if str(_scripts_dir) not in _sys.path:
    _sys.path.insert(0, str(_scripts_dir))

from axiom.brain.scope import (  # noqa: E402
    AuthorizationPrerequisiteError,
    OutOfScopeError,
    RoEBoundaryViolationError,
    RoEEnforcementGate,
    ResearchScope,
    load_authorization_record,
)

_TARGET = "example.test"


def _write_record(tmp: _Path, name: str, payload: dict) -> _Path:
    p = tmp / name
    p.write_text(_json.dumps(payload), encoding="utf-8")
    return p


# 一份「完整」的合成只读金丝雀授权记录（正式契约全部必填字段齐备）。
def _complete_record(**overrides: object) -> dict:
    rec = {
        "authorization_id": "SYNTH-CANARY-001",
        "target_domain": _TARGET,
        "authorized_by": "synth-auditor",
        "approved_by": "synth-approver",
        "approved_at": "2026-09-30T00:00:00Z",
        "authorization_at": None,  # placeholder, replaced below
        "authorized_at": "2026-10-01T00:00:00Z",
        "valid_until": "2027-10-01T00:00:00Z",
        "approval_reference": "AUDIT-REF-SYNTH-001",
        "scope_statement": "GET/HEAD on example.test; no destructive actions.",
        "operator_identity": {
            "human_operator_id": "operator-synth-001",
            "role": "canary_operator",
            "tenant_id": "tenant-anon",
        },
        "engagement_type": "READ_ONLY_CANARY",
        "allow_destructive": False,
        "allowed_methods": ["GET", "HEAD"],
        "excluded_paths": ["/admin"],
    }
    rec.pop("authorization_at")
    rec.update(overrides)
    return rec


def _valid_record(**overrides: object) -> dict:
    """完整记录，但 allowed_methods 与 excluded_paths 按覆盖值调整。"""
    return _complete_record(**overrides)


# ---------------------------------------------------------------------------
# AUTH-FORMAL-1 / -2：加载器 Fail-Closed 校验正式契约必填字段。
# ---------------------------------------------------------------------------


def _assert_missing_or_invalid(tmp: _Path, payload: dict, needle: str) -> None:
    p = tmp / "auth.json"
    p.write_text(_json.dumps(payload), encoding="utf-8")
    with pytest.raises(ValueError) as excinfo:
        load_authorization_record(p)
    assert needle in str(excinfo.value), str(excinfo.value)


def test_missing_approval_reference_fails_closed() -> None:
    """【AUTH-FORMAL-1】缺失 approval_reference 必须 Fail-Closed 拒绝。"""
    with _tempfile.TemporaryDirectory() as wd:
        tmp = _Path(wd)
        rec = _complete_record()
        del rec["approval_reference"]
        _assert_missing_or_invalid(tmp, rec, "approval_reference")


def test_empty_scope_statement_fails_closed() -> None:
    """【AUTH-FORMAL-1】空 scope_statement 必须 Fail-Closed 拒绝。"""
    with _tempfile.TemporaryDirectory() as wd:
        tmp = _Path(wd)
        rec = _complete_record(scope_statement="   ")
        _assert_missing_or_invalid(tmp, rec, "scope_statement")


def test_missing_human_approval_identity_fails_closed() -> None:
    """【AUTH-FORMAL-1】operator_identity 缺 human_operator_id / role / tenant_id 之一必须拒绝。"""
    with _tempfile.TemporaryDirectory() as wd:
        tmp = _Path(wd)
        rec = _complete_record()
        rec["operator_identity"] = {
            "human_operator_id": "op-1",
            "role": "canary_operator",
            # 缺 tenant_id
        }
        _assert_missing_or_invalid(tmp, rec, "tenant_id")


def test_read_only_allowed_methods_must_be_get_head_subset() -> None:
    """【AUTH-FORMAL-2】READ_ONLY_CANARY 的 allowed_methods 必须为 GET/HEAD 子集 (ADR 0009)。"""
    with _tempfile.TemporaryDirectory() as wd:
        tmp = _Path(wd)
        rec = _complete_record(allowed_methods=["GET", "POST"])
        _assert_missing_or_invalid(tmp, rec, "GET/HEAD")


def test_excluded_paths_wrong_type_fails_closed() -> None:
    """【AUTH-FORMAL-2】excluded_paths 非字符串清单必须 Fail-Closed 拒绝。"""
    with _tempfile.TemporaryDirectory() as wd:
        tmp = _Path(wd)
        rec = _complete_record(excluded_paths="/admin")
        _assert_missing_or_invalid(tmp, rec, "excluded_paths")


# ---------------------------------------------------------------------------
# AUTH-FORMAL-3：授权记录决定运行时 allowed_methods，真实门禁阻断 READ_ONLY POST。
# ---------------------------------------------------------------------------


def test_read_only_scope_allowed_methods_from_record_and_post_blocked() -> None:
    """【AUTH-FORMAL-3】经加载器校验的合成记录构造的只读 Scope：
    - allowed_methods 由授权记录决定（GET/HEAD）；
    - READ_ONLY POST 被真实 RoE 门禁阻断 (RoEBoundaryViolationError)。"""
    with _tempfile.TemporaryDirectory() as wd:
        tmp = _Path(wd)
        rec = load_authorization_record(_write_record(tmp, "auth.json", _complete_record()))

        assert rec is not None
        scope = ResearchScope(
            target_domain=rec.target_domain,
            included_subdomains=list(rec.authorized_subdomains),
            excluded_paths=list(rec.excluded_paths),
            allowed_methods=list(rec.allowed_methods),
            authorization_record=rec,
        )
        # allowed_methods 由授权记录决定（GET/HEAD，不含 POST）。
        assert scope.allowed_methods == ["GET", "HEAD"]
        assert "POST" not in scope.allowed_methods

        # GET 合法路径：真实门禁通过（主机覆盖 + 方法在白名单 + 未排除）。
        RoEEnforcementGate.assert_allowed("https://example.test/api/v1/version", "GET", scope)

        # POST：READ_ONLY_CANARY 硬上限，真实门禁阻断。
        with pytest.raises(RoEBoundaryViolationError):
            RoEEnforcementGate.assert_allowed(
                "https://example.test/api/v1/version", "POST", scope
            )


# ---------------------------------------------------------------------------
# AUTH-FORMAL-4：排除路径透传至真实门禁，命中被阻断。
# ---------------------------------------------------------------------------


def test_excluded_paths_flow_to_real_gate_and_block_hit() -> None:
    """【AUTH-FORMAL-4】excluded_paths 经 Scope 透传至真实 RoE 门禁：
    命中 /admin 被 RoEBoundaryViolationError 阻断；未命中的合法路径通过。"""
    with _tempfile.TemporaryDirectory() as wd:
        tmp = _Path(wd)
        rec = load_authorization_record(_write_record(tmp, "auth.json", _complete_record()))
        assert rec is not None

        scope = ResearchScope(
            target_domain=rec.target_domain,
            included_subdomains=list(rec.authorized_subdomains),
            excluded_paths=list(rec.excluded_paths),
            allowed_methods=list(rec.allowed_methods),
            authorization_record=rec,
        )
        # 排除路径已透传。
        assert "/admin" in scope.excluded_paths

        # 未排除的合法路径：真实门禁通过。
        RoEEnforcementGate.assert_allowed("https://example.test/api/v1/version", "GET", scope)

        # 命中被排除路径：真实门禁阻断。
        with pytest.raises(RoEBoundaryViolationError):
            RoEEnforcementGate.assert_allowed("https://example.test/admin", "GET", scope)


# ---------------------------------------------------------------------------
# AUTH-FORMAL-5：加载成功 ≠ 获得任意真实目标执行授权（越界外部主机 Fail-Closed）。
# ---------------------------------------------------------------------------


def test_loaded_record_does_not_auto_grant_out_of_scope_host() -> None:
    """【AUTH-FORMAL-5】一份对 example.test 完全有效的合成记录，加载成功，
    但对越界外部主机 other.evil.test 仍 Fail-Closed (ADR 0011 精确主机匹配)。"""
    with _tempfile.TemporaryDirectory() as wd:
        tmp = _Path(wd)
        rec = load_authorization_record(_write_record(tmp, "auth.json", _complete_record()))
        assert rec is not None

        scope = ResearchScope(
            target_domain=rec.target_domain,
            included_subdomains=list(rec.authorized_subdomains),
            excluded_paths=list(rec.excluded_paths),
            allowed_methods=list(rec.allowed_methods),
            authorization_record=rec,
        )
        # 授权主机内部：通过。
        RoEEnforcementGate.assert_allowed("https://example.test/api/v1/version", "GET", scope)

        # 越界外部主机：Fail-Closed（精确主机匹配，不隐式授予）。
        with pytest.raises((OutOfScopeError, AuthorizationPrerequisiteError)):
            RoEEnforcementGate.assert_allowed(
                "https://other.evil.test/api/v1/version", "GET", scope
            )


# ---------------------------------------------------------------------------
# 生产入口（run_pipeline）运行时范围由授权记录推导：allowed_methods/excluded_paths/
# included_subdomains 透传至 ResearchScope；无记录时保留原有安全默认。
# ---------------------------------------------------------------------------


def test_pipeline_derives_scope_from_record_via_spy() -> None:
    """【AUTH-FORMAL-6】run_pipeline 构造 Scope 时，运行时范围参数由已校验的
    授权记录推导（allowed_methods=GET/HEAD、excluded_paths、included_subdomains）。"""
    import run_targeted_audit as _rtl

    captured: dict = {}

    class _ScopeSpy(ResearchScope):
        def __init__(self, **kwargs):
            captured.update(kwargs)
            super().__init__(**kwargs)

    with _tempfile.TemporaryDirectory() as wd:
        tmp = _Path(wd)
        rec_path = _write_record(tmp, "auth.json", _complete_record())
        tasks_path = tmp / "tasks.json"
        tasks_path.write_text(_json.dumps({"tasks": []}), encoding="utf-8")
        out_dir = tmp / "out"

        orig = _rtl.ResearchScope
        _rtl.ResearchScope = _ScopeSpy
        try:
            ns = _rtl.parse_args(
                [
                    "--tasks", str(tasks_path),
                    "--base-url", "https://example.test/",
                    "--output-dir", str(out_dir),
                    "--authorization-record", str(rec_path),
                ]
            )
            # 无任务 → 不产生任何 HTTP，仅观察 Scope 构造参数。
            _rtl.run_pipeline(ns)
        finally:
            _rtl.ResearchScope = orig

        bound_methods = captured.get("allowed_methods")
        assert bound_methods == ["GET", "HEAD"], bound_methods
        assert captured.get("excluded_paths") == ["/admin"]
        # 授权记录为真实 CanaryAuthorizationRecord（非 str/dict/Path）。
        from axiom.brain.scope import CanaryAuthorizationRecord

        assert isinstance(captured.get("authorization_record"), CanaryAuthorizationRecord)


def test_pipeline_without_record_keeps_legacy_defaults(monkeypatch) -> None:
    """【AUTH-FORMAL-7】无授权记录时，run_pipeline 保留原有安全默认
    （allowed_methods=GET/POST/PUT），不发明新字段、不放宽边界。

    【R2 隔离】本用例验证的是“默认授权路径不存在”时的行为，因此用 monkeypatch 把
    axiom.brain.scope.DEFAULT_AUTHORIZATION_PATH 指向临时目录下不存在的路径，
    不依赖 configs/local/authorized_canary.json 是否存在于工作区，也不修改授权配置。
    """
    import run_targeted_audit as _rtl
    import axiom.brain.scope as _scope_mod

    captured: dict = {}

    class _ScopeSpy(ResearchScope):
        def __init__(self, **kwargs):
            captured.update(kwargs)
            super().__init__(**kwargs)

    with _tempfile.TemporaryDirectory() as wd:
        tmp = _Path(wd)
        # 隔离后：默认真实路径确定不存在 → load_authorization_record(None) 返回 None
        monkeypatch.setattr(
            _scope_mod,
            "DEFAULT_AUTHORIZATION_PATH",
            tmp / "configs" / "local" / "authorized_canary.json",
        )
        tasks_path = tmp / "tasks.json"
        tasks_path.write_text(_json.dumps({"tasks": []}), encoding="utf-8")
        out_dir = tmp / "out"

        orig = _rtl.ResearchScope
        _rtl.ResearchScope = _ScopeSpy
        try:
            ns = _rtl.parse_args(
                [
                    "--tasks", str(tasks_path),
                    "--base-url", "https://127.0.0.1:8080/",
                    "--output-dir", str(out_dir),
                ]
            )
            _rtl.run_pipeline(ns)
        finally:
            _rtl.ResearchScope = orig

        assert captured.get("allowed_methods") == ["GET", "POST", "PUT"]
        assert captured.get("authorization_record") is None

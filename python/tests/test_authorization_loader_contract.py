# -*- coding: utf-8 -*-
"""
Axiom 授权记录加载链路契约测试 (Authorization Load-Chain Contract)
--------------------------------------------------------------
覆盖新增生产级 load_authorization_record()（axiom.brain.scope）：
  A. valid JSON -> 正确构造 CanaryAuthorizationRecord
  B. missing file -> fail closed (OSError)
  C. invalid JSON -> fail closed (ValueError)
  D. missing required field -> fail closed (ValueError)
  E. wrong field type -> fail closed (ValueError)
  F. example 文件不能被当成 REAL authorization (默认路径非 examples)
  G. loaded authorization 能被现有 ResearchScope / RoEEnforcementGate 正确消费
  H. 无 authorization 时原有 AuthorizationPrerequisiteError 行为保持不变

仅本地，无网络、无 DNS、无 curl/httpx/katana。不修改既有测试语义。
"""

import json
import sys
import tempfile
import unittest
from pathlib import Path

# 复用现有生产代码（canonical loader）
from axiom.brain.scope import (
    DEFAULT_AUTHORIZATION_PATH,
    AuthorizationPrerequisiteError,
    CanaryAuthorizationRecord,
    DestructiveActionBlockedError,
    OutOfScopeError,
    ResearchScope,
    RoEBoundaryViolationError,
    RoEEnforcementGate,
    load_authorization_record,
)

# 复用现有 CLI 入口（run_targeted_audit 对 loader 的 re-export）
_SCRIPTS_DIR = Path(__file__).resolve().parents[1] / "scripts"
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))
import run_targeted_audit as _rtl  # noqa: E402

_TARGET = "ikuai8.com"

_VALID = {
    "authorization_id": "AUTH-TEST-001",
    "target_domain": _TARGET,
    "authorized_by": "test-authority",
    # 正式契约新增批准身份字段。
    "approved_by": "test-approver",
    "approved_at": "2026-09-30T00:00:00Z",
    "approval_reference": "AUDIT-REF-TEST-001",
    "scope_statement": "GET/HEAD on ikuai8.com, no destructive actions",
    # 窗口已更新为当前 UTC 时间下有效、宽裕且确定的区间；断言未改动。
    "authorized_at": "2026-10-01T00:00:00Z",
    "valid_until": "2027-10-01T00:00:00Z",
    "engagement_type": "READ_ONLY_CANARY",
    "allow_destructive": False,
    # 正式契约新增运行时范围参数。
    "operator_identity": {
        "human_operator_id": "operator-001",
        "role": "canary_operator",
        "tenant_id": "tenant-anon",
    },
    "allowed_methods": ["GET", "HEAD"],
    "excluded_paths": [],
    "notes": "fixture only",
}


def _write(tmp: Path, name: str, payload) -> Path:
    p = tmp / name
    if isinstance(payload, str):
        p.write_text(payload, encoding="utf-8")
    else:
        p.write_text(json.dumps(payload), encoding="utf-8")
    return p


class AuthorizationLoadChainContractTests(unittest.TestCase):
    # ---- A. valid JSON -> 正确构造 ----
    def test_A_valid_json_constructs_record(self) -> None:
        with tempfile.TemporaryDirectory() as wd:
            p = _write(Path(wd), "auth.json", _VALID)
            rec = load_authorization_record(p)
            self.assertIsInstance(rec, CanaryAuthorizationRecord)
            self.assertNotIsInstance(rec, (str, dict, Path))
            for f in ("authorization_id", "target_domain", "authorized_by", "authorized_at", "valid_until"):
                self.assertTrue(getattr(rec, f), f"required field {f} must have value")
            self.assertEqual(rec.engagement_type, "READ_ONLY_CANARY")
            self.assertFalse(rec.allow_destructive)
            self.assertEqual(rec.notes, "fixture only")
            # re-export 一致性
            self.assertEqual(_rtl.load_authorization_record(p).authorization_id, rec.authorization_id)

    # ---- B. missing file -> fail closed ----
    def test_B_missing_file_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as wd:
            with self.assertRaises(OSError):
                load_authorization_record(Path(wd) / "nope.json")

    # ---- C. invalid JSON -> fail closed ----
    def test_C_invalid_json_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as wd:
            p = _write(Path(wd), "bad.json", "{ not json")
            with self.assertRaises(ValueError):
                load_authorization_record(p)

    # ---- D. missing required field -> fail closed ----
    def test_D_missing_required_field_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as wd:
            p = _write(Path(wd), "partial.json", {"authorization_id": "X", "target_domain": _TARGET})
            with self.assertRaises(ValueError):
                load_authorization_record(p)

    # ---- E. wrong field type -> fail closed ----
    def test_E_wrong_field_type_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as wd:
            bad = dict(_VALID)
            bad["authorization_id"] = 12345  # 非 str
            p = _write(Path(wd), "wrongtype.json", bad)
            with self.assertRaises(ValueError):
                load_authorization_record(p)
            # 空字符串亦视为类型错误
            empty = dict(_VALID)
            empty["target_domain"] = "   "
            p2 = _write(Path(wd), "empty.json", empty)
            with self.assertRaises(ValueError):
                load_authorization_record(p2)

    # ---- F. example 不能被当成 REAL ----
    def test_F_example_not_treated_as_real(self) -> None:
        # 默认路径指向 configs/local（真实位置），而非 configs/examples（模板）
        self.assertTrue(
            str(DEFAULT_AUTHORIZATION_PATH).endswith("configs/local/authorized_canary.json"),
            "loader 默认路径必须指向 configs/local/authorized_canary.json",
        )
        self.assertNotIn(
            "examples",
            str(DEFAULT_AUTHORIZATION_PATH),
            "loader 默认路径不得指向 examples 模板目录",
        )
        # 显式读取 example 文件能返回 record（契约允许），但 loader 不会在 None 时自动加载 example
        example_file = Path(__file__).resolve().parents[2] / "configs" / "examples" / "authorized_canary.example.json"
        rec = load_authorization_record(example_file)
        self.assertIsInstance(rec, CanaryAuthorizationRecord)
        # None -> 默认真实路径(configs/local)；该路径 absent 时返回 None（不伪造、不自动拿 example 充数）
        # 【R2 隔离】默认真实路径可能因合法本地授权记录而存在，本断言只验证“absent 时返回 None”，
        # 因此把 DEFAULT_AUTHORIZATION_PATH 指向临时目录下不存在的路径，不依赖真实本地配置。
        # 对默认路径常量字符串的断言（上方）保持不变。
        from unittest import mock
        import axiom.brain.scope as _scope_mod

        with tempfile.TemporaryDirectory() as wd:
            absent = Path(wd) / "configs" / "local" / "authorized_canary.json"
            with mock.patch.object(_scope_mod, "DEFAULT_AUTHORIZATION_PATH", absent):
                self.assertIsNone(load_authorization_record(None))

    # ---- L. 合法本地记录存在时，默认路径加载仍正常工作（R2 新增独立场景） ----
    def test_L_local_record_present_loads_from_default_path(self) -> None:
        """【R2】默认真实路径存在合法授权记录时：loader 正常加载且字段完整；
        同一路径存在无效记录时必须 fail-closed（ValueError），绝不静默降级为 None。

        隔离方式：把 DEFAULT_AUTHORIZATION_PATH 指向临时目录，不触碰
        configs/local/authorized_canary.json，也不依赖其存在与否。
        """
        from unittest import mock
        import axiom.brain.scope as _scope_mod

        with tempfile.TemporaryDirectory() as wd:
            local_dir = Path(wd) / "configs" / "local"
            local_dir.mkdir(parents=True)
            default_path = local_dir / "authorized_canary.json"
            _write(local_dir, "authorized_canary.json", _VALID)

            with mock.patch.object(_scope_mod, "DEFAULT_AUTHORIZATION_PATH", default_path):
                # 1. 合法记录：默认路径加载成功且必备字段齐备
                rec = load_authorization_record(None)
                self.assertIsInstance(rec, CanaryAuthorizationRecord)
                self.assertEqual(rec.authorization_id, "AUTH-TEST-001")
                self.assertEqual(rec.target_domain, _TARGET)
                self.assertEqual(rec.engagement_type, "READ_ONLY_CANARY")
                self.assertEqual([m.upper() for m in rec.allowed_methods], ["GET", "HEAD"])
                self.assertEqual(rec.operator_identity.get("human_operator_id"), "operator-001")
                self.assertEqual(rec.approval_reference, "AUDIT-REF-TEST-001")

                # 2. 无效记录（缺必填字段）：默认路径也必须 fail-closed，不得变成放行
                broken = {k: v for k, v in _VALID.items() if k != "approval_reference"}
                default_path.write_text(json.dumps(broken), encoding="utf-8")
                with self.assertRaises(ValueError):
                    load_authorization_record(None)

                # 3. 无效记录（非法 JSON）：同样 fail-closed
                default_path.write_text("{not-json", encoding="utf-8")
                with self.assertRaises(ValueError):
                    load_authorization_record(None)


    # ---- G. loaded authorization 被现有执行链正确消费 ----
    def test_G_loaded_authorship_consumed_by_roe(self) -> None:
        with tempfile.TemporaryDirectory() as wd:
            p = _write(Path(wd), "auth.json", _VALID)
            rec = load_authorization_record(p)
            scope = ResearchScope(target_domain=_TARGET, authorization_record=rec)
            # in-domain 只读请求通过 RoE
            RoEEnforcementGate.assert_allowed(f"https://{_TARGET}/api/v1/version", "GET", scope)
            # 越界主机被拒
            with self.assertRaises(OutOfScopeError):
                RoEEnforcementGate.assert_allowed("https://evil.example/api", "GET", scope)
            # 授权错配被拒
            mismatch = ResearchScope(
                target_domain=_TARGET,
                authorization_record=CanaryAuthorizationRecord(
                    authorization_id="X", target_domain="other-partner.com",
                    authorized_by="a", authorized_at="2026-10-06T00:00:00Z", valid_until="2026-10-07T00:00:00Z",
                ),
            )
            with self.assertRaises(AuthorizationPrerequisiteError):
                RoEEnforcementGate.assert_allowed(f"https://{_TARGET}/api/v1/version", "GET", mismatch)

    # ---- H. 无 authorization 时原有 fail-closed 行为不变 ----
    def test_H_no_authorization_keeps_fail_closed(self) -> None:
        scope = ResearchScope(target_domain="example.test", allowed_methods=["GET"], authorization_record=None)
        with self.assertRaises(AuthorizationPrerequisiteError):
            RoEEnforcementGate.assert_allowed("https://example.test/", "GET", scope)

    # ---- 额外：allow_destructive=true 不放宽 READ_ONLY 安全边界 ----
    def test_I_destructive_flag_does_not_breach_read_only_boundary(self) -> None:
        with tempfile.TemporaryDirectory() as wd:
            bad = dict(_VALID)
            bad["allow_destructive"] = True
            p = _write(Path(wd), "destructive.json", bad)
            rec = load_authorization_record(p)
            self.assertTrue(rec.allow_destructive)
            # 只读 Scope（生产 allowed_methods 不含 DELETE）仍阻断 DELETE
            scope = ResearchScope(
                target_domain=_TARGET, allowed_methods=["GET", "POST", "PUT"], authorization_record=rec
            )
            with self.assertRaises(DestructiveActionBlockedError):
                RoEEnforcementGate.assert_allowed(f"https://{_TARGET}/api/v1/user/delete", "DELETE", scope)


# ---- J. engagement_type 缺省仍为 READ_ONLY_CANARY（只读硬上限不放宽） ----
    def test_J_missing_engagement_type_defaults_to_read_only_canary(self) -> None:
        with tempfile.TemporaryDirectory() as wd:
            partial = dict(_VALID)
            partial.pop("engagement_type")
            p = _write(Path(wd), "missing_et.json", partial)
            rec = load_authorization_record(p)
            # 缺省契约：缺失时仍为 READ_ONLY_CANARY
            self.assertEqual(rec.engagement_type, "READ_ONLY_CANARY")
            # 且该默认不得放宽只读硬上限：POST/DELETE 仍被门禁拒绝
            scope = ResearchScope(
                target_domain=_TARGET,
                allowed_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"],
                authorization_record=rec,
            )
            for m in ("POST", "PUT", "PATCH", "DELETE"):
                with self.subTest(method=m):
                    with self.assertRaises((RoEBoundaryViolationError, DestructiveActionBlockedError)):
                        RoEEnforcementGate.assert_allowed(f"https://{_TARGET}/x", m, scope)
            # GET 在硬上限内且白名单内 -> 通过
            RoEEnforcementGate.assert_allowed(f"https://{_TARGET}/x", "GET", scope)

    # ---- K. 显式提供不支持/非法 engagement_type 时必须 Fail-Closed 拒绝 ----
    # 当前生产外部授权仅支持 READ_ONLY_CANARY；其余任何显式值（含拼写错误、空串、
    # 未正式契约的 FULL_ACCESS）均不得被加载器接受为有效授权。
    _UNSUPPORTED_ENGAGEMENT_TYPES = [
        "",                       # 空串
        "read_only_canary",       # 小写拼写错误
        "READ_ONLY_CANARYY",      # 多余字符
        "FOO",                    # 任意未知值
        "FULL_ACCESS",            # 仅测试用途，无正式生产授权契约
    ]

    def test_K_unsupported_engagement_types_fails_closed(self) -> None:
        for et in self._UNSUPPORTED_ENGAGEMENT_TYPES:
            with self.subTest(engagement_type=et):
                with tempfile.TemporaryDirectory() as wd:
                    bad = dict(_VALID)
                    bad["engagement_type"] = et
                    p = _write(Path(wd), "bad_et.json", bad)
                    # 非法/不支持的显式值必须抛 ValueError Fail-Closed，不得透传
                    with self.assertRaises(ValueError):
                        load_authorization_record(p)


if __name__ == "__main__":
    unittest.main()

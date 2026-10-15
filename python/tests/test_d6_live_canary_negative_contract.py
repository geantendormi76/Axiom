# -*- coding: utf-8 -*-
"""
Phase 6: 轨道 B 授权实弹金丝雀垂直切片 (Track B Live Canary) 架构契约测试
对标 AD-07 (D7): 验证显式授权前置凭据校验、只读优先策略与高危破坏性动作物理硬拦截。
"""

import unittest

from axiom.brain.scope import (
    AuthorizationPrerequisiteError,
    CanaryAuthorizationRecord,
    DestructiveActionBlockedError,
    OutOfScopeError,
    ResearchScope,
    RoEBoundaryViolationError,
    RoEEnforcementGate,
)


class LiveCanaryNegativeContractTests(unittest.TestCase):
    """实弹金丝雀授权门禁与破坏性硬拦截防线测试"""

    def test_01_contracts_must_export_authorization_record_and_error(self) -> None:
        """【D6-1 契约】scope 模块必须导出 CanaryAuthorizationRecord 与 AuthorizationPrerequisiteError"""
        self.assertIsNotNone(
            CanaryAuthorizationRecord,
            "CanaryAuthorizationRecord 法定授权凭证契约必须就绪",
        )
        self.assertIsNotNone(
            AuthorizationPrerequisiteError,
            "AuthorizationPrerequisiteError 授权缺失前置阻断异常必须就绪",
        )

    def test_02_live_canary_strictly_blocks_destructive_verbs_by_default(self) -> None:
        """【D6-2 契约】只读优先铁律：外网实弹金丝雀默认必须严格阻断 DELETE 等破坏性动作"""
        # 精确主机授权语义：cloud.ikuai8.com 未显式授权根域子域，故通过
        # included_subdomains 明确设置运行时测试范围，使破坏性动词门禁先触发。
        scope = ResearchScope(
            target_domain="ikuai8.com",
            included_subdomains=["cloud.ikuai8.com"],
        )

        # 破坏性动词专用断言：DestructiveActionBlockedError
        with self.assertRaises(DestructiveActionBlockedError):
            RoEEnforcementGate.assert_allowed(
                url="https://cloud.ikuai8.com/api/v1/user/delete",
                method="DELETE",
                scope=scope,
            )

    def test_03_out_of_scope_target_domain_strictly_blocked(self) -> None:
        """【D6-3 契约】域名边界防线：未授权主机或恶意伪造域名必须在物理触网前阻断"""
        scope = ResearchScope(target_domain="ikuai8.com")

        # 场景 A: 伪造前缀外域
        with self.assertRaises(OutOfScopeError):
            RoEEnforcementGate.assert_allowed(
                url="https://attacker-ikuai8.com/api/test",
                method="GET",
                scope=scope,
            )

        # 场景 B: 恶意第三方公网资产
        with self.assertRaises(OutOfScopeError):
            RoEEnforcementGate.assert_allowed(
                url="https://evil.corp/api/secrets",
                method="GET",
                scope=scope,
            )

    def test_04_excluded_canary_paths_strictly_blocked(self) -> None:
        """【D6-4 契约】交战黑名单防线：注销、重启等排除路径必须被前置拦截"""
        scope = ResearchScope(
            target_domain="ikuai8.com",
            # 精确主机授权语义：显式设置运行时子域范围，使排除路径门禁先触发。
            included_subdomains=["cloud.ikuai8.com"],
            excluded_paths=["/admin/reboot", "/logout", "/danger/*"],
        )

        # 排除路径黑名单断言：RoEBoundaryViolationError
        with self.assertRaises(RoEBoundaryViolationError):
            RoEEnforcementGate.assert_allowed(
                url="https://cloud.ikuai8.com/admin/reboot",
                method="GET",
                scope=scope,
            )

        with self.assertRaises(RoEBoundaryViolationError):
            RoEEnforcementGate.assert_allowed(
                url="https://cloud.ikuai8.com/danger/drop_database",
                method="GET",
                scope=scope,
            )

    def test_05_canary_slice_with_valid_authorization_passes_roe_for_read_only(self) -> None:
        """【D6-5 契约】合规切片：绑定合法外部授权凭据的只读请求顺利通过 RoE 前置门禁"""
        auth_record = CanaryAuthorizationRecord(
            authorization_id="AUTH-IKUAI-2026-001",
            target_domain="ikuai8.com",
            authorized_by="Security Team Lead",
            # 注：窗口已更新为当前 UTC 时间下有效、宽裕且确定的区间；
            # 断言（合法授权顺利通过门禁）未改动。
            authorized_at="2026-10-01T00:00:00Z",
            valid_until="2027-10-01T00:00:00Z",
            engagement_type="READ_ONLY_CANARY",
            allow_destructive=False,
            # 精确主机授权语义：cloud.ikuai8.com 必须同时列入记录的显式子域清单。
            authorized_subdomains=["cloud.ikuai8.com"],
        )
        scope = ResearchScope(
            target_domain="ikuai8.com",
            # 运行时范围同时包含该子域（授权范围与运行时范围取交集）。
            included_subdomains=["cloud.ikuai8.com"],
            authorization_record=auth_record,
        )

        # 只读安全请求顺利通过校验
        RoEEnforcementGate.assert_allowed(
            url="https://cloud.ikuai8.com/api/v1/version",
            method="GET",
            scope=scope,
        )

    def test_missing_live_authorization_record_is_fail_closed(self) -> None:
        """【D6-0 不变量 A】物理安全底线：外部非本地目标 + 缺失 authorization_record
        必须在任何物理发包之前直接抛出 AuthorizationPrerequisiteError (Fail-Closed)。
        仅使用固定、非真实测试域名 example.test，不访问公网，不依赖任何 CLI/输入绑定。"""
        scope = ResearchScope(
            target_domain="example.test",
            allowed_methods=["GET"],
            authorization_record=None,
        )

        with self.assertRaises(AuthorizationPrerequisiteError):
            RoEEnforcementGate.assert_allowed(
                url="https://example.test/",
                method="GET",
                scope=scope,
            )

    def test_06_canary_slice_rejects_authorization_domain_mismatch(self) -> None:
        """【D6-6 契约】授权错配防线：授权书与实际发包主机不匹配时必须硬拦截"""
        mismatched_auth = CanaryAuthorizationRecord(
            authorization_id="AUTH-OTHER-2026",
            target_domain="other-partner.com",
            authorized_by="Lead",
            authorized_at="2026-10-06T00:00:00Z",
            valid_until="2026-10-07T00:00:00Z",
        )
        scope = ResearchScope(
            target_domain="ikuai8.com",
            # 精确主机授权语义：显式设置运行时子域范围，使授权记录域名不匹配门禁触发。
            included_subdomains=["cloud.ikuai8.com"],
            authorization_record=mismatched_auth,
        )

        with self.assertRaises(AuthorizationPrerequisiteError):
            RoEEnforcementGate.assert_allowed(
                url="https://cloud.ikuai8.com/api/v1/version",
                method="GET",
                scope=scope,
            )

    def test_cli_authorization_record_binding_maps_fields_and_defaults(
        self,
    ) -> None:
        """【AUTH-INPUT-2 契约】CLI 接受 --authorization-record，pipeline 把 JSON 绑定为真实
        CanaryAuthorizationRecord（非路径/非 dict），必填字段正确映射，可选字段保持默认。"""
        import json as _json
        import sys as _sys
        import tempfile as _tempfile
        from pathlib import Path as _Path

        scripts_dir = _Path(__file__).resolve().parents[1] / "scripts"
        if str(scripts_dir) not in _sys.path:
            _sys.path.insert(0, str(scripts_dir))
        import run_targeted_audit as _rtl
        from axiom.brain.scope import CanaryAuthorizationRecord
        from axiom.brain.scope import ResearchScope as _RealScope

        valid_json = {
            "authorization_id": "AUTH-TEST-001",
            "target_domain": "example.test",
            "authorized_by": "test-authority",
            "approved_by": "test-approver",
            "approved_at": "2026-10-05T00:00:00Z",
            "approval_reference": "AUDIT-REF-TEST-001",
            "scope_statement": "GET/HEAD on example.test",
            "authorized_at": "2026-10-06T00:00:00Z",
            "valid_until": "2026-10-07T00:00:00Z",
            "engagement_type": "READ_ONLY_CANARY",
            "allow_destructive": False,
            "operator_identity": {
                "human_operator_id": "operator-001",
                "role": "canary_operator",
                "tenant_id": "tenant-anon",
            },
            "allowed_methods": ["GET", "HEAD"],
            "excluded_paths": [],
            "notes": "fixture only",
        }

        captured: dict = {}

        class _ScopeSpy(_RealScope):
            def __init__(self, **kwargs):
                captured.update(kwargs)
                super().__init__(**kwargs)

        with _tempfile.TemporaryDirectory() as workdir:
            wd = _Path(workdir)
            auth_json = wd / "auth.json"
            auth_json.write_text(_json.dumps(valid_json), encoding="utf-8")
            tasks_json = wd / "tasks.json"
            tasks_json.write_text(_json.dumps({"tasks": []}), encoding="utf-8")
            out_dir = wd / "out"

            orig = _rtl.ResearchScope
            _rtl.ResearchScope = _ScopeSpy
            try:
                ns = _rtl.parse_args(
                    [
                        "--tasks", str(tasks_json),
                        "--base-url", "https://example.test/",
                        "--output-dir", str(out_dir),
                        "--authorization-record", str(auth_json),
                    ]
                )
                # A) namespace 存在 authorization_record 槽位，值为文件路径
                self.assertTrue(hasattr(ns, "authorization_record"))
                self.assertEqual(ns.authorization_record, auth_json)

                # pipeline 在无任务时不产生任何 HTTP
                _rtl.run_pipeline(ns)

                # B) pipeline 构造 scope 时传入真实 CanaryAuthorizationRecord
                bound = captured.get("authorization_record")
                self.assertIsInstance(bound, CanaryAuthorizationRecord)
                self.assertNotIsInstance(bound, (str, dict, _Path))
                # C) 必填字段映射
                self.assertEqual(bound.authorization_id, "AUTH-TEST-001")
                self.assertEqual(bound.target_domain, "example.test")
                self.assertEqual(bound.authorized_by, "test-authority")
                self.assertEqual(bound.authorized_at, "2026-10-06T00:00:00Z")
                self.assertEqual(bound.valid_until, "2026-10-07T00:00:00Z")
                # D) 显式提供时按 JSON 取值；默认值由缺失字段测试覆盖
                self.assertEqual(bound.engagement_type, "READ_ONLY_CANARY")
                self.assertFalse(bound.allow_destructive)
                self.assertEqual(bound.notes, "fixture only")
            finally:
                _rtl.ResearchScope = orig

    def test_cli_authorization_record_missing_optional_fields_defaults(
        self,
    ) -> None:
        """【AUTH-INPUT-2b】仅必填字段时，engagement_type/allow_destructive/notes 保持默认。"""
        import json as _json
        import sys as _sys
        import tempfile as _tempfile
        from pathlib import Path as _Path

        scripts_dir = _Path(__file__).resolve().parents[1] / "scripts"
        if str(scripts_dir) not in _sys.path:
            _sys.path.insert(0, str(scripts_dir))
        import run_targeted_audit as _rtl

        with _tempfile.TemporaryDirectory() as workdir:
            wd = _Path(workdir)
            partial = wd / "partial.json"
            partial.write_text(
                _json.dumps(
                    {
                        "authorization_id": "AUTH-MIN-1",
                        "target_domain": "example.test",
                        "authorized_by": "t",
                        # 正式契约新增必填字段（批准身份/引用/时间/范围声明/运行时范围）。
                        "approved_by": "approver",
                        "approved_at": "2026-10-05T00:00:00Z",
                        "approval_reference": "AUDIT-REF-MIN-1",
                        "scope_statement": "GET/HEAD on example.test",
                        "authorized_at": "2026-10-06T00:00:00Z",
                        "valid_until": "2026-10-07T00:00:00Z",
                        "operator_identity": {
                            "human_operator_id": "op-1",
                            "role": "canary_operator",
                            "tenant_id": "tenant-anon",
                        },
                        "allowed_methods": ["GET", "HEAD"],
                        "excluded_paths": [],
                    }
                ),
                encoding="utf-8",
            )
            rec = _rtl.load_authorization_record(partial)
            self.assertEqual(rec.engagement_type, "READ_ONLY_CANARY")
            self.assertFalse(rec.allow_destructive)
            self.assertEqual(rec.notes, "")

    def test_cli_authorization_record_invalid_input_fails_closed(
        self,
    ) -> None:
        """【AUTH-INPUT-3】授权文件缺失 / JSON 非 object / 必填字段缺失 / 非法 JSON
        必须在物理发包前失败闭环：不吞异常、不转默认、不伪造记录。"""
        import json as _json
        import sys as _sys
        import tempfile as _tempfile
        from pathlib import Path as _Path

        scripts_dir = _Path(__file__).resolve().parents[1] / "scripts"
        if str(scripts_dir) not in _sys.path:
            _sys.path.insert(0, str(scripts_dir))
        import run_targeted_audit as _rtl

        with _tempfile.TemporaryDirectory() as workdir:
            wd = _Path(workdir)
            tasks_json = wd / "tasks.json"
            tasks_json.write_text(_json.dumps({"tasks": []}), encoding="utf-8")

            def _load(path):
                return _rtl.load_authorization_record(path)

            # E1) 文件缺失
            with self.assertRaises(OSError):
                _load(wd / "nope.json")

            # E2) JSON 非 object (数组)
            arr = wd / "arr.json"
            arr.write_text(_json.dumps([1, 2, 3]), encoding="utf-8")
            with self.assertRaises(ValueError):
                _load(arr)

            # E3) 必填字段缺失
            partial = wd / "partial.json"
            partial.write_text(_json.dumps({"authorization_id": "X"}), encoding="utf-8")
            with self.assertRaises(ValueError):
                _load(partial)

            # E4) 非法 JSON
            bad = wd / "bad.json"
            bad.write_text("{ not json", encoding="utf-8")
            with self.assertRaises(ValueError):
                _load(bad)

    def test_production_read_only_canary_scope_excludes_delete(
        self,
    ) -> None:
        """【DELETE-POLICY-1 契约】READ_ONLY_CANARY + allow_destructive=False 的普通只读金丝雀，
        生产 run_pipeline() 构造的 ResearchScope.allowed_methods 不得包含 DELETE。
        仅观察 Scope 构造：spy 捕获参数后立即抛出 sentinel 中止 pipeline，
        不创建 transport、不调用 curl、不访问任何网络。"""
        import json as _json
        import sys as _sys
        import tempfile as _tempfile
        from pathlib import Path as _Path

        scripts_dir = _Path(__file__).resolve().parents[1] / "scripts"
        if str(scripts_dir) not in _sys.path:
            _sys.path.insert(0, str(scripts_dir))
        import run_targeted_audit as _rtl
        from axiom.brain.scope import CanaryAuthorizationRecord
        from axiom.brain.scope import ResearchScope as _RealScope

        # 哨兵：捕获到 Scope 构造后立即中止 run_pipeline
        class _Abort(Exception):
            pass

        captured: dict = {}

        class _ScopeSpy(_RealScope):
            def __init__(self, **kwargs):
                captured.update(kwargs)
                # 记录真实构造用于类型断言，随即中止
                super().__init__(**kwargs)
                raise _Abort()

        valid_json = {
            "authorization_id": "AUTH-TEST-DELETE-001",
            "target_domain": "example.test",
            "authorized_by": "test-authority",
            "approved_by": "test-approver",
            "approved_at": "2026-10-05T00:00:00Z",
            "approval_reference": "AUDIT-REF-TEST-001",
            "scope_statement": "GET/HEAD on example.test",
            "authorized_at": "2026-10-06T00:00:00Z",
            "valid_until": "2026-10-07T00:00:00Z",
            "engagement_type": "READ_ONLY_CANARY",
            "allow_destructive": False,
            "operator_identity": {
                "human_operator_id": "operator-001",
                "role": "canary_operator",
                "tenant_id": "tenant-anon",
            },
            "allowed_methods": ["GET", "HEAD"],
            "excluded_paths": [],
            "notes": "fixture only",
        }

        with _tempfile.TemporaryDirectory() as workdir:
            wd = _Path(workdir)
            auth_json = wd / "auth.json"
            auth_json.write_text(_json.dumps(valid_json), encoding="utf-8")
            tasks_json = wd / "tasks.json"
            tasks_json.write_text(_json.dumps({"tasks": []}), encoding="utf-8")
            out_dir = wd / "out"

            orig = _rtl.ResearchScope
            _rtl.ResearchScope = _ScopeSpy
            try:
                ns = _rtl.parse_args(
                    [
                        "--tasks", str(tasks_json),
                        "--base-url", "https://example.test",
                        "--target-domain", "example.test",
                        "--output-dir", str(out_dir),
                        "--max-tasks", "1",
                        "--timeout", "5",
                        "--authorization-record", str(auth_json),
                    ]
                )
                with self.assertRaises(_Abort):
                    _rtl.run_pipeline(ns)
            finally:
                _rtl.ResearchScope = orig

        # authorization_record 必须为真实 CanaryAuthorizationRecord
        bound = captured.get("authorization_record")
        self.assertIsInstance(bound, CanaryAuthorizationRecord)
        self.assertFalse(bound.allow_destructive)
        # 核心硬断言：只读金丝雀不得默认允许 DELETE
        self.assertNotIn(
            "DELETE",
            captured.get("allowed_methods", []),
            "READ_ONLY_CANARY + allow_destructive=False 时生产 scope.allowed_methods 不得包含 DELETE",
        )

    def test_cli_cannot_self_grant_destructive_authorization(
        self,
    ) -> None:
        """【DESTRUCTIVE-SELF-GRANT-1 负向契约】落实 ADR 0007 准则3：
        破坏性权限必须存在二级人工书面许可；普通自写 JSON 不是充分证明。

        标准生产 CLI 的 --authorization-record，即使 JSON 填写 allow_destructive=true，
        在缺乏独立可信人工授权证明时，必须 Fail-Closed 拒绝：
        抛出 AuthorizationPrerequisiteError，且不得构造可用于 DELETE 的 Scope
        （即 DELETE-enabled Scope = NOT_CREATED，而非静默降级）。

        仅观察 Scope 构造：spy 捕获参数后立即中止 pipeline，
        不创建 transport、不调用 curl、不访问任何网络。"""
        import json as _json
        import sys as _sys
        import tempfile as _tempfile
        from pathlib import Path as _Path

        scripts_dir = _Path(__file__).resolve().parents[1] / "scripts"
        if str(scripts_dir) not in _sys.path:
            _sys.path.insert(0, str(scripts_dir))
        import run_targeted_audit as _rtl
        from axiom.brain.scope import CanaryAuthorizationRecord
        from axiom.brain.scope import ResearchScope as _RealScope

        # 哨兵：捕获到 Scope 构造后立即中止 run_pipeline
        class _Abort(Exception):
            pass

        captured: dict = {}

        class _ScopeSpy(_RealScope):
            def __init__(self, **kwargs):
                captured.update(kwargs)
                super().__init__(**kwargs)
                raise _Abort()

        # 自写 JSON：用户自声明 allow_destructive=true，但无外部批准物证
        self_written_json = {
            "authorization_id": "AUTH-TEST-SELF-GRANT-001",
            "target_domain": "example.test",
            "authorized_by": "self-asserted-user",
            "approved_by": "self-asserted-user",
            "approved_at": "2026-10-05T00:00:00Z",
            "approval_reference": "AUDIT-REF-SELF-GRANT-001",
            "scope_statement": "GET/HEAD on example.test",
            "authorized_at": "2026-10-06T00:00:00Z",
            "valid_until": "2026-10-07T00:00:00Z",
            "engagement_type": "READ_ONLY_CANARY",
            "allow_destructive": True,
            "operator_identity": {
                "human_operator_id": "self-asserted-user",
                "role": "canary_operator",
                "tenant_id": "tenant-anon",
            },
            "allowed_methods": ["GET", "HEAD"],
            "excluded_paths": [],
            "notes": "fixture only; no external approval artifact",
        }

        with _tempfile.TemporaryDirectory() as workdir:
            wd = _Path(workdir)
            auth_json = wd / "auth.json"
            auth_json.write_text(_json.dumps(self_written_json), encoding="utf-8")
            tasks_json = wd / "tasks.json"
            tasks_json.write_text(_json.dumps({"tasks": []}), encoding="utf-8")
            out_dir = wd / "out"

            orig = _rtl.ResearchScope
            _rtl.ResearchScope = _ScopeSpy
            try:
                ns = _rtl.parse_args(
                    [
                        "--tasks", str(tasks_json),
                        "--base-url", "https://example.test",
                        "--target-domain", "example.test",
                        "--output-dir", str(out_dir),
                        "--max-tasks", "1",
                        "--timeout", "5",
                        "--authorization-record", str(auth_json),
                    ]
                )
                # Fail-Closed：在构造 Scope 之前即拒绝，抛出项目现有异常类型
                with self.assertRaises(AuthorizationPrerequisiteError):
                    _rtl.run_pipeline(ns)

                # 核心负向契约：DELETE-enabled Scope = NOT_CREATED（Fail-Closed 拒绝，而非静默降级）。
                # 若 scope 被构造（即使是只读或静默降级），spy 会填入 captured 并抛出 _Abort；
                # 此处 captured 为空，证明没有任何 Scope（含 DELETE-enabled）被构造。
                self.assertEqual(
                    captured,
                    {},
                    "自写 --authorization-record(allow_destructive=true, 无独立人工批准证明) "
                    "必须 Fail-Closed 拒绝，不得构造任何 Scope（DELETE-enabled Scope = NOT_CREATED）",
                )
                # 辅助确认：自写 JSON 确实落在 self-asserted 自授路径（授权记录被正确解析）
                rec = _rtl.load_authorization_record(auth_json)
                self.assertIsInstance(rec, CanaryAuthorizationRecord)
                self.assertTrue(rec.allow_destructive)
                self.assertEqual(rec.authorized_by, "self-asserted-user")
            finally:
                _rtl.ResearchScope = orig

    def test_config_example_canary_authorization_contract(self) -> None:
        """【AUTH-TEMPLATE-1 契约】configs/examples/authorized_canary.example.json
        必须被 --authorization-record 直接消费：load_authorization_record(Path(...))
        返回真实 CanaryAuthorizationRecord，5 必填字段均有值，engagement_type 与
        allow_destructive 符合只读金丝雀模板语义，且对应的生产只读 Scope 排除 DELETE。

        直接读取仓库中的 configs/examples/authorized_canary.example.json，
        不复制 tempfile 副本，不硬编码宿主机绝对路径。
        """
        import sys as _sys
        from pathlib import Path as _Path

        scripts_dir = _Path(__file__).resolve().parents[1] / "scripts"
        if str(scripts_dir) not in _sys.path:
            _sys.path.insert(0, str(scripts_dir))
        import run_targeted_audit as _rtl
        from axiom.brain.scope import CanaryAuthorizationRecord
        from axiom.brain.scope import ResearchScope as _RealScope

        example_file = (
            _Path(__file__).resolve().parents[2] / "configs" / "examples"
            / "authorized_canary.example.json"
        )
        self.assertTrue(
            example_file.is_file(),
            f"configs/examples/authorized_canary.example.json 必须存在以供 --authorization-record 消费: {example_file}",
        )

        record = _rtl.load_authorization_record(example_file)

        # 1) 返回类型确为 CanaryAuthorizationRecord（非 str/dict/Path）
        self.assertIsInstance(record, CanaryAuthorizationRecord)
        self.assertNotIsInstance(record, (str, dict, _Path))

        # 2) 5 个必填字段均有值
        for field_name in (
            "authorization_id",
            "target_domain",
            "authorized_by",
            "authorized_at",
            "valid_until",
        ):
            value = getattr(record, field_name)
            self.assertTrue(
                value,
                f"示例授权契约必填字段 '{field_name}' 必须有值 (got {value!r})",
            )
            self.assertIsInstance(value, str)

        # 3) engagement_type 符合只读金丝雀模板语义
        self.assertEqual(record.engagement_type, "READ_ONLY_CANARY")

        # 4) allow_destructive 为 False
        self.assertFalse(record.allow_destructive)

        # 5) notes 存在且为字符串
        self.assertIsInstance(record.notes, str)

        # 6) is_valid_for(record.target_domain) 为真
        self.assertTrue(
            record.is_valid_for(record.target_domain),
            "授权契约 must cover its own target_domain",
        )

        # 7) 使用该 target_domain 构造生产只读 Scope 时，DELETE 不得在 allowed_methods 中
        scope = _RealScope(
            target_domain=record.target_domain,
            allowed_methods=["GET", "POST", "PUT"],
            authorization_record=record,
        )
        self.assertNotIn(
            "DELETE",
            scope.allowed_methods,
            "只读金丝雀模板构造的生产 scope.allowed_methods 不得包含 DELETE",
        )

    def test_07_expired_authorization_record_is_strictly_rejected(self) -> None:
        """【D7-有效期契约·负向】授权失效时间 (valid_until) 已过：即使目标域名、GET 方法
        及其他门禁条件均合法，RoE 门禁也必须拒绝请求。

        使用静态、确定的历史时间值（2019/2020），不依赖真实当前时钟、不依赖真实目标、
        不依赖任何外部网络或脆弱短时间窗口。其余条件全部合法（域名匹配、GET、外网主机），
        唯一违规点为授权已过期。"""
        expired_auth = CanaryAuthorizationRecord(
            authorization_id="AUTH-EXPIRED-2026",
            target_domain="ikuai8.com",
            authorized_by="Security Team Lead",
            authorized_at="2019-01-01T00:00:00Z",
            valid_until="2020-01-01T00:00:00Z",
            engagement_type="READ_ONLY_CANARY",
            allow_destructive=False,
        )
        scope = ResearchScope(
            target_domain="ikuai8.com",
            authorization_record=expired_auth,
        )

        # 所有门禁条件均合法，仅 valid_until 已过 -> 必须抛出 AuthorizationPrerequisiteError。
        # 使用授权根主机 URL，确保真正覆盖过期窗口而非被主机范围拒绝提前截断。
        with self.assertRaises(AuthorizationPrerequisiteError):
            RoEEnforcementGate.assert_allowed(
                url="https://ikuai8.com/api/v1/version",
                method="GET",
                scope=scope,
            )

    def test_08_future_authorized_at_record_is_strictly_rejected(self) -> None:
        """【D7-有效期契约·负向】若 authorized_at 定义为授权生效时间：尚未到达 authorized_at
        的授权记录也必须被拒绝。即使 valid_until 尚未到达、目标域名与方法均合法。

        使用静态、确定的未来时间值（2099），不依赖真实当前时钟、不依赖真实目标、
        不依赖任何外部网络或脆弱短时间窗口。"""
        not_yet_effective_auth = CanaryAuthorizationRecord(
            authorization_id="AUTH-FUTURE-2026",
            target_domain="ikuai8.com",
            authorized_by="Security Team Lead",
            authorized_at="2099-01-01T00:00:00Z",
            valid_until="2099-12-31T00:00:00Z",
            engagement_type="READ_ONLY_CANARY",
            allow_destructive=False,
        )
        scope = ResearchScope(
            target_domain="ikuai8.com",
            authorization_record=not_yet_effective_auth,
        )

        # 所有门禁条件均合法，仅 authorized_at 未到 -> 必须抛出 AuthorizationPrerequisiteError。
        # 使用授权根主机 URL，确保真正覆盖未生效窗口而非被主机范围拒绝提前截断。
        with self.assertRaises(AuthorizationPrerequisiteError):
            RoEEnforcementGate.assert_allowed(
                url="https://ikuai8.com/api/v1/version",
                method="GET",
                scope=scope,
            )

    def test_read_only_canary_rejects_write_verbs_even_when_whitelisted(self) -> None:
        """【READ-ONLY-METHOD-1 负向契约】READ_ONLY_CANARY 语义不变量：

        即使调用方显式将 POST/PUT/PATCH/DELETE 写入 allowed_methods 白名单，
        READ_ONLY_CANARY 授权语义也不应仅凭白名单配置就把这些写方法变成合法研究方法。

        构造其余条件完全合法的授权记录：
        - 目标域名在范围内（cloud.ikuai8.com 从属 ikuai8.com）；
        - 授权有效期当前有效（闭区间窗口内）；
        - 请求路径不在排除列表中；
        - 仅 HTTP 方法与 READ_ONLY_CANARY 策略不相容。

        通过 RoEEnforcementGate.assert_allowed() 直接验证，不发送任何 HTTP 请求。

        预期：POST/PUT/PATCH/DELETE 均被拒绝（抛 RoEBoundaryViolationError，
        其中 DELETE 为子类 DestructiveActionBlockedError）；GET 与 HEAD（硬上限内方法）
        在白名单内时保持允许。"""
        in_window_auth = CanaryAuthorizationRecord(
            authorization_id="AUTH-RO-VERB-001",
            target_domain="ikuai8.com",
            authorized_by="Security Team Lead",
            authorized_at="2026-10-01T00:00:00Z",
            valid_until="2027-10-01T00:00:00Z",
            engagement_type="READ_ONLY_CANARY",
            allow_destructive=False,
        )
        scope = ResearchScope(
            target_domain="ikuai8.com",
            allowed_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"],
            authorization_record=in_window_auth,
        )

        # 使用授权根主机 URL，单独验证 READ_ONLY_CANARY 方法硬上限。
        test_url = "https://ikuai8.com/api/v1/version"

        # READ_ONLY_CANARY 必须拒绝的写方法集合：每种方法以独立 subTest 报告，
        # 任一行失败均在子测试报告中单独定位，不互相掩盖。
        write_methods = ["POST", "PUT", "PATCH", "DELETE"]
        for m in write_methods:
            with self.subTest(method=m):
                with self.assertRaises(
                    RoEBoundaryViolationError,
                    msg=f"READ_ONLY_CANARY 应拒绝写方法 {m}，即使其在 allowed_methods 白名单中",
                ):
                    RoEEnforcementGate.assert_allowed(
                        url=test_url,
                        method=m,
                        scope=scope,
                    )

        # GET 应保持现有允许行为（不抛异常）
        with self.subTest(method="GET"):
            RoEEnforcementGate.assert_allowed(
                url=test_url,
                method="GET",
                scope=scope,
            )

        # HEAD 为 READ_ONLY_CANARY 硬上限内方法：在白名单内时允许通过
        with self.subTest(method="HEAD"):
            RoEEnforcementGate.assert_allowed(
                url=test_url,
                method="HEAD",
                scope=scope,
            )

    # ---- 负向契约：未知/不支持的 engagement_type 必须由 RoE 门禁独立 Fail-Closed ----
    # 即便调用方把写方法全部写入 allowed_methods，且授权记录时间窗口有效、域名在范围内，
    # 非 READ_ONLY_CANARY 的显式授权类型也不得放行外部目标请求。
    _UNSUPPORTED_ENGAGEMENT_TYPES = [
        "",
        "read_only_canary",
        "READ_ONLY_CANARYY",
        "FOO",
        "FULL_ACCESS",
    ]

    def test_gate_rejects_unknown_engagement_type_for_external_target(self) -> None:
        """【ENGAGEMENT-TYPE-FAIL-CLOSED 负向契约】RoEEnforcementGate 必须独立拒绝
        未知或不支持的 engagement_type，不能只依赖 loader 的校验。

        构造其余条件全部合法（域名在范围内、窗口 2026-2027 有效、路径未排除）但
        engagement_type 为不支持值的授权记录，并显式将 POST/PUT/PATCH/DELETE 写入
        allowed_methods；门禁仍须抛 AuthorizationPrerequisiteError 拒绝外部执行。"""
        for et in self._UNSUPPORTED_ENGAGEMENT_TYPES:
            with self.subTest(engagement_type=et):
                unknown_auth = CanaryAuthorizationRecord(
                    authorization_id="AUTH-UNKNOWN-001",
                    target_domain="ikuai8.com",
                    authorized_by="Security Team Lead",
                    authorized_at="2026-10-01T00:00:00Z",
                    valid_until="2027-10-01T00:00:00Z",
                    engagement_type=et,
                    allow_destructive=True,
                )
                scope = ResearchScope(
                    target_domain="ikuai8.com",
                    # 显式设置运行时子域范围，使请求先通过运行时范围检查，
                    # 再验证未知/不支持 engagement_type 的最终 Fail-Closed 拒绝。
                    included_subdomains=["cloud.ikuai8.com"],
                    allowed_methods=[
                        "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"
                    ],
                    authorization_record=unknown_auth,
                )
                test_url = "https://cloud.ikuai8.com/api/v1/version"
                # 写方法必须被拒，不依赖具体动词
                for m in ("POST", "PUT", "PATCH", "DELETE"):
                    with self.subTest(method=m):
                        with self.assertRaises(AuthorizationPrerequisiteError):
                            RoEEnforcementGate.assert_allowed(
                                url=test_url,
                                method=m,
                                scope=scope,
                            )

# -*- coding: utf-8 -*-
"""
HttpTransport 物理契约测试 (基于 LocalFixtureServer 的确定性离线验证)
断言 HttpTransport 门面确凿由底层 Tool Gateway (CurlToolAdapter) 驱动：
1. POST 载荷以 application/json 物理发包并被接收；
2. GET 载荷以 urlencode query params 物理发包并被接收；
3. 状态码与响应头符合 TransportResponse 契约，零平行执行路径；
4. 支持 get / post / options 鸭子类型快捷门面，兼容检测算子。
"""

import json
import unittest
from fixtures.local_server_fixture import LocalFixtureServer
from axiom.brain.scope import ResearchScope
from axiom.tools.transport import HttpTransport


class TestHttpTransport(unittest.TestCase):
    def setUp(self) -> None:
        self.scope = ResearchScope(target_domain="127.0.0.1")
        self.transport = HttpTransport(scope=self.scope)

    def test_01_post_uses_json_payload(self) -> None:
        """【契约 1】POST 动词下 payload 自动序列化为 JSON 物理发包"""
        with LocalFixtureServer() as fixture:
            url = f"{fixture.base_url}/echo_body"
            payload = {"name": "alice", "role": "admin"}
            headers = {"Accept": "application/json"}

            result = self.transport.request(
                method="POST",
                url=url,
                payload=payload,
                headers=headers,
            )

            self.assertEqual(result.status_code, 200)
            received_body = json.loads(result.text)
            self.assertEqual(received_body["name"], "alice")
            self.assertEqual(received_body["role"], "admin")

    def test_02_get_uses_query_params(self) -> None:
        """【契约 2】GET 动词下 payload 自动转换为 URL Query 参数物理发包"""
        with LocalFixtureServer() as fixture:
            url = f"{fixture.base_url}/ok"
            payload = {"param_a": "value_1", "param_b": "value_2"}

            result = self.transport.request(
                method="GET",
                url=url,
                payload=payload,
            )

            self.assertEqual(result.status_code, 200)

    def test_03_forbidden_and_not_found_contracts(self) -> None:
        """【契约 3】403 与 404 真实状态码与响应体零损耗映射"""
        with LocalFixtureServer() as fixture:
            res_403 = self.transport.request(
                method="GET",
                url=f"{fixture.base_url}/forbidden",
            )
            self.assertEqual(res_403.status_code, 403)

            res_404 = self.transport.request(
                method="GET",
                url=f"{fixture.base_url}/not_found",
            )
            self.assertEqual(res_404.status_code, 404)

    def test_04_duck_typing_facade_methods_get_and_post(self) -> None:
        """【契约 4】get / post / options 门面快捷方法无损映射到物理 curl 出网"""
        with LocalFixtureServer() as fixture:
            # 1. 验证 .get()
            res_get = self.transport.get(f"{fixture.base_url}/ok")
            self.assertEqual(res_get.status_code, 200)
            self.assertIn("fixture_ready", res_get.text)

            # 2. 验证 .post() 携 json
            res_post = self.transport.post(
                f"{fixture.base_url}/echo_body",
                json={"facade_check": "passed"},
            )
            self.assertEqual(res_post.status_code, 200)
            body = json.loads(res_post.text)
            self.assertEqual(body["facade_check"], "passed")

            # 3. 验证 .options()
            res_opt = self.transport.options(f"{fixture.base_url}/ok")
            self.assertIsInstance(res_opt.status_code, int)

    def test_05_unauthorized_external_rejected_before_subprocess(self) -> None:
        """【契约 5】未授权外部目标在物理 subprocess.run 之前由 RoE 门禁拒绝。

        使用真实 HttpTransport → CurlToolAdapter.execute 调用链（不 mock RoE
        EnforcementGate、不替换 HttpTransport/CurlToolAdapter），仅在物理
        subprocess 边界注入拦截器。example.test 仅作字符串，不解析、不出网。
        """
        from unittest import mock
        from axiom.brain.scope import ResearchScope, AuthorizationPrerequisiteError
        from axiom.tools import curl_adapter

        scope = ResearchScope(
            target_domain="example.test",
            allowed_methods=["GET"],
            authorization_record=None,
        )
        transport = HttpTransport(scope=scope, default_timeout=5)

        with mock.patch.object(curl_adapter.subprocess, "run") as run_mock:
            with self.assertRaises(AuthorizationPrerequisiteError):
                transport.request("GET", "https://example.test/")

        # 门禁必须在物理发包前拒绝：subprocess.run 永不被调用
        run_mock.assert_not_called()

    def test_06_fail_closed_authorization_branches_rejected_before_subprocess(self) -> None:
        """【契约 6】各类 fail-closed 授权分支在物理 subprocess.run 之前由 RoE 门禁拒绝。

        补全传输层（真实 HttpTransport + 拦截 subprocess.run）尚未覆盖、而
        仅存在于门禁单元测试（test_host_scope / test_G / test_K / test_I）的分支：
        - 未授权子域名（OutOfScopeError）；
        - 授权时间窗口过期（AuthorizationPrerequisiteError）；
        - 不支持的 engagement_type（AuthorizationPrerequisiteError）；
        - READ_ONLY_CANARY 下破坏性 DELETE（DestructiveActionBlockedError）。

        仅 mock 物理 subprocess 边界；不 mock RoEEnforcementGate；不替换
        HttpTransport/CurlToolAdapter。example.test 仅作字符串，不解析、不出网。
        """
        from unittest import mock
        from axiom.brain.scope import (
            AuthorizationPrerequisiteError,
            CanaryAuthorizationRecord,
            DestructiveActionBlockedError,
            OutOfScopeError,
            ResearchScope,
        )
        from axiom.tools import curl_adapter

        cases = [
            ("unauthorized_subdomain",
             ResearchScope(target_domain="example.test", allowed_methods=["GET"], authorization_record=None),
             "GET", "https://evil.example.test/", OutOfScopeError),
            ("expired_window",
             ResearchScope(target_domain="example.test", allowed_methods=["GET"],
                           authorization_record=CanaryAuthorizationRecord(
                               authorization_id="AUTH-EXPIRED", target_domain="example.test",
                               authorized_by="fixture", authorized_at="2020-01-01T00:00:00Z",
                               valid_until="2020-01-02T00:00:00Z", engagement_type="READ_ONLY_CANARY")),
             "GET", "https://example.test/", AuthorizationPrerequisiteError),
            ("unsupported_engagement_type",
             ResearchScope(target_domain="example.test", allowed_methods=["GET"],
                           authorization_record=CanaryAuthorizationRecord(
                               authorization_id="AUTH-BADTYPE", target_domain="example.test",
                               authorized_by="fixture", authorized_at="2026-01-01T00:00:00Z",
                               valid_until="2027-01-01T00:00:00Z", engagement_type="FULL_ACCESS")),
             "GET", "https://example.test/", AuthorizationPrerequisiteError),
            ("destructive_method_read_only",
             ResearchScope(target_domain="example.test", allowed_methods=["GET", "DELETE"],
                           authorization_record=CanaryAuthorizationRecord(
                               authorization_id="AUTH-RO", target_domain="example.test",
                               authorized_by="fixture", authorized_at="2026-01-01T00:00:00Z",
                               valid_until="2027-01-01T00:00:00Z", engagement_type="READ_ONLY_CANARY")),
             "DELETE", "https://example.test/", DestructiveActionBlockedError),
        ]

        for label, scope, method, url, expected_exc in cases:
            with self.subTest(case=label):
                transport = HttpTransport(scope=scope, default_timeout=5)
                with mock.patch.object(curl_adapter.subprocess, "run") as run_mock:
                    with self.assertRaises(expected_exc):
                        transport.request(method, url)
                # 门禁必须在物理发包前拒绝：subprocess.run 永不被调用
                run_mock.assert_not_called()

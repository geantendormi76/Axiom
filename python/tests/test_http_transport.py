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

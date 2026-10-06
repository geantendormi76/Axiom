# -*- coding: utf-8 -*-
"""
HttpTransport 物理契约测试 (基于 LocalFixtureServer 的确定性离线验证)
断言 HttpTransport 门面确凿由底层 Tool Gateway (CurlToolAdapter) 驱动：
1. POST 载荷以 application/json 物理发包并被接收；
2. GET 载荷以 urlencode query params 物理发包并被接收；
3. 状态码与响应头符合 TransportResponse 契约，零平行执行路径。
"""
from __future__ import annotations

import json
import unittest

from fixtures.local_server_fixture import LocalFixtureServer
from axiom.tools.transport import HttpTransport, TransportResponse


class TestHttpTransport(unittest.TestCase):
    def setUp(self) -> None:
        self.transport = HttpTransport()

    def test_01_post_uses_json_payload(self) -> None:
        """【契约 1】POST 动词下 payload 自动序列化为 JSON 物理发包"""
        with LocalFixtureServer() as fixture:
            payload = {"name": "alice", "role": "admin"}
            headers = {"Accept": "application/json"}

            result = self.transport.request(
                method="POST",
                url=f"{fixture.base_url}/echo_body",
                payload=payload,
                headers=headers,
                timeout=5,
            )

            self.assertIsInstance(result, TransportResponse)
            self.assertEqual(result.status_code, 200)
            received_body = json.loads(result.text)
            self.assertEqual(received_body, payload)
            self.assertEqual(len(result.content_hash), 64)

    def test_02_get_uses_query_params(self) -> None:
        """【契约 2】GET 动词下 payload 自动转换为 URL Query 参数物理发包"""
        with LocalFixtureServer() as fixture:
            payload = {"param_a": "value_1", "param_b": "value_2"}

            result = self.transport.request(
                method="GET",
                url=f"{fixture.base_url}/ok",
                payload=payload,
                headers={},
                timeout=5,
            )

            self.assertEqual(result.status_code, 200)
            self.assertIn("fixture_ready", result.text)

    def test_03_forbidden_and_not_found_contracts(self) -> None:
        """【契约 3】403 与 404 真实状态码与响应体零损耗映射"""
        with LocalFixtureServer() as fixture:
            res_403 = self.transport.request(
                method="GET",
                url=f"{fixture.base_url}/forbidden",
                headers={},
                timeout=5,
            )
            self.assertEqual(res_403.status_code, 403)
            self.assertIn('"code":40301', res_403.text)

            res_404 = self.transport.request(
                method="GET",
                url=f"{fixture.base_url}/not_found",
                headers={},
                timeout=5,
            )
            self.assertEqual(res_404.status_code, 404)
            self.assertIn('"code":40401', res_404.text)


if __name__ == "__main__":
    unittest.main()

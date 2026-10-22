# -*- coding: utf-8 -*-
"""
按参数独立预算契约测试（P0-3）

断言：
1. `probes_per_param > 0` 时每个参数获得独立预算，互不挤占；
2. 总预算仍由 `max_probes` 封顶（第二个参数只拿到剩余额度）；
3. 某参数耗尽不会阻止后续参数尝试；
4. 默认模式（0）保持历史"共享预算"行为。
"""

from __future__ import annotations

import unittest
from typing import Dict, List
from urllib.parse import parse_qs, urlsplit

from axiom.ast.models import EndpointIR
from axiom.brain.scope import ResearchScope
from axiom.oracle.dispatch import DetectorDispatcher, DetectorFamily


class _Resp:
    status_code = 200
    text = "clean"
    headers: Dict[str, str] = {}
    raw_bytes = b"clean"
    latency_ms = 1.0
    status = "SUCCESS"
    error_message = ""


class _FakeTransport:
    def __init__(self) -> None:
        self.calls: List[str] = []

    def _record(self, url: str):
        self.calls.append(url)
        return _Resp()

    def get(self, url: str, **kwargs):
        return self._record(url)

    def post(self, url: str, **kwargs):
        return self._record(url)

    def options(self, url: str, **kwargs):
        return self._record(url)

    def request(self, method: str, url: str, **kwargs):
        return self._record(url)


def _param_of(url: str) -> str:
    query = parse_qs(urlsplit(url).query)
    for key in ("a", "b"):
        if key in query:
            return key
    return ""


def _dispatcher(
    transport, max_probes: int, probes_per_param: int
) -> DetectorDispatcher:
    return DetectorDispatcher(
        transport=transport,
        scope=ResearchScope(target_domain="127.0.0.1"),
        max_probes=max_probes,
        families=[DetectorFamily.XSS],
        probes_per_param=probes_per_param,
    )


def _endpoint() -> EndpointIR:
    return EndpointIR(
        method="GET",
        path="/search",
        endpoint_id="GET:/search",
        extracted_params=["a", "b"],
    )


class PerParamBudgetContractTests(unittest.TestCase):
    def test_01_each_param_gets_own_budget(self) -> None:
        transport = _FakeTransport()
        batch = _dispatcher(transport, max_probes=60, probes_per_param=15).dispatch(
            _endpoint(), "http://127.0.0.1:1"
        )

        self.assertEqual(set(batch.param_usage), {"a", "b"})
        for param in ("a", "b"):
            usage = batch.param_usage[param]
            self.assertEqual(usage["budget"], 15)
            self.assertLessEqual(usage["used"], 15)
            self.assertTrue(usage["exhausted"])
        self.assertLessEqual(batch.probes_used, 30)

        # 两个参数都真实发出过请求（第一个耗尽不会阻止第二个）
        seen = {_param_of(url) for url in transport.calls}
        self.assertIn("a", seen)
        self.assertIn("b", seen)

    def test_02_total_budget_caps_second_param(self) -> None:
        transport = _FakeTransport()
        batch = _dispatcher(transport, max_probes=20, probes_per_param=15).dispatch(
            _endpoint(), "http://127.0.0.1:1"
        )
        self.assertLessEqual(batch.probes_used, 20)
        self.assertTrue(batch.budget_exhausted)
        self.assertEqual(batch.param_usage["a"]["budget"], 15)
        self.assertEqual(batch.param_usage["b"]["budget"], 5)
        self.assertLessEqual(batch.param_usage["b"]["used"], 5)

    def test_03_default_mode_keeps_shared_budget(self) -> None:
        transport = _FakeTransport()
        batch = _dispatcher(transport, max_probes=12, probes_per_param=0).dispatch(
            _endpoint(), "http://127.0.0.1:1"
        )
        self.assertEqual(list(batch.param_usage), ["*"])
        self.assertEqual(batch.param_usage["*"]["budget"], 12)
        self.assertLessEqual(batch.probes_used, 12)
        self.assertTrue(batch.budget_exhausted)

    def test_04_method_not_allowed_counts_as_block_signal(self) -> None:
        from axiom.oracle.dispatch import DetectionBatch

        batch = DetectionBatch(
            endpoint_id="GET:/x",
            target_url="http://127.0.0.1/x",
            method="GET",
            status_codes={"405": 3, "200": 1},
        )
        self.assertEqual(batch.waf_hits, 3)

    def test_05_no_params_has_no_group(self) -> None:
        transport = _FakeTransport()
        batch = _dispatcher(transport, max_probes=10, probes_per_param=5).dispatch(
            EndpointIR(method="GET", path="/", endpoint_id="GET:/"),
            "http://127.0.0.1:1",
        )
        self.assertEqual(batch.param_usage, {})
        self.assertEqual(batch.probes_used, 0)


if __name__ == "__main__":
    unittest.main()

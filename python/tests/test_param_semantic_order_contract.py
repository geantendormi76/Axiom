# -*- coding: utf-8 -*-
"""
参数语义排序契约（Phase 2 工作项 1）

断言：
1. 参数名只做**重排**：`file`→LFI 先、`q`→XSS 先、`id`→SQLI 先，其余保持默认序；
2. 不增删族：语义重排前后族集合完全一致；
3. 参数之间高信号优先：`q` 先于 `option` 取预算（低信号排最后）；
4. header/cookie 位置不受语义排序影响，仍显式 `LOCATION_NOT_EXECUTABLE` 阻断。
"""

from __future__ import annotations

import unittest
from typing import Dict, List
from urllib.parse import parse_qs, urlsplit

from axiom.ast.models import EndpointIR
from axiom.brain.scope import ResearchScope
from axiom.oracle.dispatch import DetectorDispatcher, DetectorFamily
from axiom.oracle.semantics import (
    order_families,
    param_priority,
    preferred_families,
    semantic_bucket,
    split_tokens,
)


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


def _dispatcher(transport, families=None, max_probes=8, probes_per_param=8):
    return DetectorDispatcher(
        transport=transport,
        scope=ResearchScope(target_domain="127.0.0.1"),
        max_probes=max_probes,
        families=families
        or [
            DetectorFamily.SQLI,
            DetectorFamily.XSS,
            DetectorFamily.LFI,
            DetectorFamily.SSTI,
        ],
        probes_per_param=probes_per_param,
    )


class SemanticTableTests(unittest.TestCase):
    def test_01_tokenization(self) -> None:
        self.assertEqual(split_tokens("content_id"), ("content", "id"))
        self.assertEqual(split_tokens("contentId"), ("content", "id"))
        self.assertEqual(split_tokens("Content-ID"), ("content", "id"))

    def test_02_buckets(self) -> None:
        self.assertEqual(semantic_bucket("content_id"), "identifier")
        self.assertEqual(semantic_bucket("q"), "search")
        self.assertEqual(semantic_bucket("search_term"), "search")
        self.assertEqual(semantic_bucket("filepath"), "file")
        self.assertEqual(semantic_bucket("template"), "template")
        self.assertEqual(semantic_bucket("option"), "")
        self.assertEqual(semantic_bucket("zzz"), "")

    def test_03_preferred_families(self) -> None:
        self.assertEqual(preferred_families("content_id"), ("sqli", "lfi"))
        self.assertEqual(preferred_families("q"), ("xss", "sqli"))
        self.assertEqual(preferred_families("file"), ("lfi",))
        self.assertEqual(preferred_families("template"), ("ssti",))
        self.assertEqual(preferred_families("option"), ())
        # 路线图 §8：SSRF/OOB 需 Phase 3 授权，语义层不得因 url 提升 SSRF。
        self.assertEqual(preferred_families("redirect_url"), ())

    def test_04_param_priority(self) -> None:
        self.assertEqual(param_priority("q"), 0)
        self.assertEqual(param_priority("content_id"), 0)
        self.assertEqual(param_priority("zzz"), 1)
        self.assertEqual(param_priority("option"), 2)
        self.assertEqual(param_priority("view"), 2)

    def test_05_order_families_is_permutation(self) -> None:
        families = ("sqli", "xss", "ssti", "cmdi", "lfi", "nosqli", "ssrf", "cors", "unauth", "xxe")
        for param in ("q", "file", "content_id", "template", "option", "zzz"):
            ordered, _source = order_families(families, param)
            self.assertEqual(set(ordered), set(families), param)
            self.assertEqual(len(ordered), len(families), param)


class DispatchOrderingTests(unittest.TestCase):
    def _batch(self, param: str, families=None):
        transport = _FakeTransport()
        endpoint = EndpointIR(
            method="GET",
            path="/item",
            endpoint_id="GET:/item",
            extracted_params=[param],
        )
        batch = _dispatcher(transport, families=families).dispatch(
            endpoint, "http://127.0.0.1:1"
        )
        return transport, batch

    def test_10_file_param_runs_lfi_first(self) -> None:
        _transport, batch = self._batch("file")
        self.assertEqual(batch.family_usage[0]["family"], "lfi")
        self.assertEqual(batch.param_usage["file"]["family_order"], "semantic:file")

    def test_11_search_param_runs_xss_first(self) -> None:
        _transport, batch = self._batch("q")
        self.assertEqual(batch.family_usage[0]["family"], "xss")
        self.assertEqual(batch.param_usage["q"]["family_order"], "semantic:search")

    def test_12_id_param_runs_sqli_first(self) -> None:
        _transport, batch = self._batch("content_id")
        self.assertEqual(batch.family_usage[0]["family"], "sqli")
        self.assertEqual(
            batch.param_usage["content_id"]["family_order"], "semantic:identifier"
        )

    def test_13_unknown_and_low_signal_keep_default_order(self) -> None:
        _transport, batch = self._batch("zzz")
        self.assertEqual(batch.family_usage[0]["family"], "sqli")
        self.assertEqual(batch.param_usage["zzz"]["family_order"], "default")
        _transport, batch = self._batch("option")
        self.assertEqual(batch.family_usage[0]["family"], "sqli")
        self.assertEqual(batch.param_usage["option"]["family_order"], "default")

    def test_14_reorder_does_not_add_or_drop_families(self) -> None:
        families = [DetectorFamily.SQLI, DetectorFamily.XSS, DetectorFamily.LFI]
        _transport, batch = self._batch("file", families=families)
        seen = {entry["family"] for entry in batch.family_usage}
        self.assertEqual(seen, {"sqli", "xss", "lfi"})

    def test_15_high_signal_param_takes_budget_first(self) -> None:
        transport = _FakeTransport()
        endpoint = EndpointIR(
            method="GET",
            path="/list",
            endpoint_id="GET:/list",
            extracted_params=["option", "q"],
        )
        batch = DetectorDispatcher(
            transport=transport,
            scope=ResearchScope(target_domain="127.0.0.1"),
            max_probes=4,
            families=[DetectorFamily.SQLI],
            probes_per_param=2,
        ).dispatch(endpoint, "http://127.0.0.1:1")
        self.assertEqual(list(batch.param_usage), ["q", "option"])
        first_params = [
            entry["param"] for entry in batch.family_usage if entry["group"] == "q"
        ]
        self.assertTrue(first_params)

    def test_16_header_location_still_blocked(self) -> None:
        transport = _FakeTransport()
        endpoint = EndpointIR(
            method="GET",
            path="/api",
            endpoint_id="GET:/api",
            extracted_params=["q", "x-api-key"],
            param_locations={"q": "query", "x-api-key": "header"},
        )
        batch = DetectorDispatcher(
            transport=transport,
            scope=ResearchScope(target_domain="127.0.0.1"),
            max_probes=6,
            families=[DetectorFamily.XSS],
            probes_per_param=3,
        ).dispatch(endpoint, "http://127.0.0.1:1")
        reasons = {(s.family, s.param, s.reason) for s in batch.skips}
        self.assertIn(("xss", "x-api-key", "LOCATION_NOT_EXECUTABLE:header"), reasons)
        for url in transport.calls:
            self.assertNotIn("x-api-key", parse_qs(urlsplit(url).query))


if __name__ == "__main__":
    unittest.main()

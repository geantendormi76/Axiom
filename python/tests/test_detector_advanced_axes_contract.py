# -*- coding: utf-8 -*-
"""
P1+ 契约测试：全局并发闸门 / 时间型盲注轴 / XXE 原始体轴

覆盖：
1. `ConcurrencyLimiter` 严格限制同时在飞数，并被物理出口真实调用；
2. 时间型盲注：派发器实测耗时下限 -> `response_time_floor` 不变量 -> Fresh 复验确认；
3. XXE：原始 XML 体逐字节重放 + `/etc/passwd` 行标记 -> Fresh 复验确认；
4. 未接线族（OOB / boolean / deser / JWT）以**带原因映射**如实声明，而非静默跳过。
"""

from __future__ import annotations

import json
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any, Dict, List
from urllib.parse import parse_qs, urlparse

from axiom.ast.models import EndpointIR
from axiom.brain.detector_audit import DetectorAuditBridge, derive_proof_axis
from axiom.brain.scope import ResearchScope
from axiom.oracle.dispatch import (
    UNWIRED_FAMILIES_REASONS,
    DetectionBatch,
    DetectorDispatcher,
    DetectorFamily,
)
from axiom.tools import curl_adapter
from axiom.tools.capability import canonical_capability_context
from axiom.tools.ratelimit import (
    ConcurrencyLimiter,
    configure_global_concurrency,
    get_global_concurrency_limiter,
    reset_global_concurrency,
)
from axiom.tools.transport import HttpTransport
from axiom.verifier.fresh_verifier import FreshSandboxVerifier
from fixtures.capability_fixture import capability_context

PASSWD_LINE = "root:x:0:0:root:/root:/bin/bash"


class _AdvancedHandler(BaseHTTPRequestHandler):
    request_log: List[str] = []

    def log_message(self, format, *args):  # noqa: A002
        pass

    def _send(self, status: int, body: bytes, content_type: str = "text/html") -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:  # noqa: N802
        type(self).request_log.append(f"POST {self.path}")
        length = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(length).decode("utf-8", "ignore")
        if urlparse(self.path).path == "/xml" and "<!ENTITY" in body:
            self._send(200, f"{PASSWD_LINE}\n".encode(), "text/plain")
            return
        self._send(200, b"<html><body>ok</body></html>")

    def do_GET(self) -> None:  # noqa: N802
        type(self).request_log.append(f"GET {self.path}")
        parsed = urlparse(self.path)
        value = parse_qs(parsed.query).get("q", [""])[0]
        if parsed.path == "/timesqli":
            lowered = value.lower()
            if any(
                token in lowered
                for token in ("sleep", "waitfor", "benchmark", "dbms_lock", "randomblob")
            ):
                time.sleep(2.5)
            self._send(200, b"<html><body>ok</body></html>")
            return
        self._send(200, b"<html><body>ok</body></html>")


class _AdvancedSite:
    def __enter__(self):
        _AdvancedHandler.request_log = []
        self.httpd = HTTPServer(("127.0.0.1", 0), _AdvancedHandler)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.base_url = f"http://127.0.0.1:{self.port}"
        return self

    def __exit__(self, *exc):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=5)
        return False


def _transport(scope: ResearchScope) -> HttpTransport:
    return HttpTransport(scope=scope, default_timeout=10, skill_context=capability_context())


class ConcurrencyContractTests(unittest.TestCase):
    def test_01_limiter_caps_in_flight(self) -> None:
        limiter = ConcurrencyLimiter(1)
        observed: List[int] = []
        lock = threading.Lock()

        def worker() -> None:
            limiter.acquire()
            try:
                with lock:
                    observed.append(limiter.active)
                time.sleep(0.05)
            finally:
                limiter.release()

        threads = [threading.Thread(target=worker) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(max(observed), 1)
        self.assertEqual(limiter.peak, 1)
        self.assertEqual(limiter.active, 0)

    def test_02_physical_egress_acquires_and_releases_slot(self) -> None:
        class _RecordingLimiter:
            def __init__(self) -> None:
                self.acquired = 0
                self.released = 0

            def acquire(self) -> None:
                self.acquired += 1

            def release(self) -> None:
                self.released += 1

        recorder = _RecordingLimiter()
        original_getter = curl_adapter.get_global_concurrency_limiter
        curl_adapter.get_global_concurrency_limiter = lambda: recorder  # type: ignore[assignment]
        try:
            with _AdvancedSite() as site:
                transport = _transport(ResearchScope(target_domain="127.0.0.1"))
                transport.get(f"{site.base_url}/")
                transport.get(f"{site.base_url}/")
        finally:
            curl_adapter.get_global_concurrency_limiter = original_getter  # type: ignore[assignment]
        self.assertEqual(recorder.acquired, 2)
        self.assertEqual(recorder.released, 2)

    def test_03_global_configure_and_reset(self) -> None:
        limiter = configure_global_concurrency(2)
        try:
            self.assertIs(get_global_concurrency_limiter(), limiter)
            assert limiter is not None
            self.assertEqual(limiter.max_in_flight, 2)
        finally:
            reset_global_concurrency()
        self.assertIsNone(get_global_concurrency_limiter())


class TimeBlindSqliContractTests(unittest.TestCase):
    def test_01_time_axis_and_fresh_confirmation(self) -> None:
        with _AdvancedSite() as site:
            scope = ResearchScope(target_domain="127.0.0.1", allowed_methods=["GET"])
            dispatcher = DetectorDispatcher(
                transport=_transport(scope),
                scope=scope,
                timeout=8.0,
                max_probes=600,
                families=[DetectorFamily.SQLI],
            )
            endpoint = EndpointIR(
                method="GET",
                path="/timesqli",
                endpoint_id="GET:/timesqli",
                extracted_params=["q"],
            )
            batch = dispatcher.dispatch(endpoint, site.base_url)
            time_hits = [h for h in batch.vulnerable_hits if h.proof_min_latency_ms > 0]
            self.assertTrue(time_hits, "时间型命中必须带派发器实测的耗时下限")
            hit = time_hits[0]
            axis = derive_proof_axis(hit)
            assert axis is not None
            self.assertEqual(axis.kind.value, "latency")
            self.assertGreaterEqual(axis.min_latency_ms, 1500.0)

            bridge = DetectorAuditBridge(
                run_id="RUN-TEST-TIME",
                verifier=FreshSandboxVerifier(scope=scope),
            )
            outcome = bridge.audit(endpoint, site.base_url, dispatcher)
            confirmed = [f for f in outcome.findings if f.verdict.value == "confirmed"]
            self.assertTrue(confirmed, "时间型盲注经 Fresh 复验后必须晋级为 CONFIRMED")
            verification = outcome.fresh_results[confirmed[0].fingerprint]
            self.assertEqual(verification.invariant_evaluation.invariant_type, "response_time_floor")
            self.assertTrue(verification.is_reproduced)


class XxeRawBodyContractTests(unittest.TestCase):
    def test_01_xxe_is_skipped_for_get_only_scope(self) -> None:
        scope = ResearchScope(target_domain="127.0.0.1", allowed_methods=["GET"])
        dispatcher = DetectorDispatcher(
            transport=_transport(scope),
            scope=scope,
            max_probes=10,
            families=[DetectorFamily.XXE],
        )
        endpoint = EndpointIR(method="GET", path="/xml", endpoint_id="GET:/xml")
        batch = dispatcher.dispatch(endpoint, "http://127.0.0.1:1")
        self.assertEqual(batch.probes_used, 0)
        self.assertTrue(any(s.reason == "REQUIRES_WRITE_METHOD:POST" for s in batch.skips))

    def test_02_xxe_raw_body_confirmed_by_fresh_replay(self) -> None:
        with _AdvancedSite() as site:
            scope = ResearchScope(
                target_domain="127.0.0.1",
                allowed_methods=["GET", "POST"],
                allow_destructive=True,
            )
            dispatcher = DetectorDispatcher(
                transport=_transport(scope),
                scope=scope,
                timeout=5.0,
                max_probes=60,
                families=[DetectorFamily.XXE],
            )
            endpoint = EndpointIR(method="POST", path="/xml", endpoint_id="POST:/xml")
            batch = dispatcher.dispatch(endpoint, site.base_url)
            self.assertTrue(batch.vulnerable_hits, "XXE 文件读取必须被算子命中")
            hit = batch.vulnerable_hits[0]
            self.assertIn("root:x:0:0:", " ".join(hit.proof_markers))
            axis = derive_proof_axis(hit)
            assert axis is not None
            self.assertTrue(axis.request_body)
            self.assertEqual(axis.kind.value, "marker")

            bridge = DetectorAuditBridge(
                run_id="RUN-TEST-XXE",
                verifier=FreshSandboxVerifier(scope=scope),
            )
            outcome = bridge.audit(endpoint, site.base_url, dispatcher)
            confirmed = [f for f in outcome.findings if f.verdict.value == "confirmed"]
            self.assertTrue(confirmed, "XXE 原始体重放确凿时必须晋级为 CONFIRMED")


class UnwiredRegistryContractTests(unittest.TestCase):
    def test_01_unwired_families_carry_explicit_reasons(self) -> None:
        self.assertIn("sqli_oob", UNWIRED_FAMILIES_REASONS)
        self.assertIn("sqli_boolean", UNWIRED_FAMILIES_REASONS)
        self.assertIn("deserialization", UNWIRED_FAMILIES_REASONS)
        self.assertIn("jwt", UNWIRED_FAMILIES_REASONS)
        for reason in UNWIRED_FAMILIES_REASONS.values():
            self.assertTrue(reason.isupper())

    def test_02_batch_serializes_unwired_reasons(self) -> None:
        batch = DetectionBatch(
            endpoint_id="GET:/x", target_url="http://127.0.0.1/x", method="GET"
        )
        payload = batch.to_dict()
        self.assertIsInstance(payload["unwired_families"], dict)
        self.assertEqual(
            payload["unwired_families"]["sqli_boolean"],
            "DETECTOR_EXPOSES_NO_TRUE_FALSE_PAYLOAD_PAIR",
        )
        json.dumps(payload)  # 必须可序列化


if __name__ == "__main__":
    unittest.main()

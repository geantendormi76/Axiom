# -*- coding: utf-8 -*-
"""
未授权访问接线契约测试（P0-3）

断言：
1. `check_unauthorized` 已进入派发：GET 端点会实际产生无凭据请求；
2. 只有「2xx + PII/业务字段标记 + 同主机控制路径 4xx」才产生可复现标记；
3. 任意 200 页面（无标记）与 catch-all SPA 不产生 hits，只留确定性 skip 原因；
4. 401 受保护端点不产生 hits；
5. 标记经 Fresh 双盲复验以 `unauth_data_exposure` 不变量晋级为 CONFIRMED；
6. PoC 不含任何 Cookie / Authorization。
"""

from __future__ import annotations

import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import List

from axiom.ast.models import EndpointIR
from axiom.brain.detector_audit import DetectorAuditBridge, build_poc, derive_proof_axis
from axiom.findings.models import Severity
from axiom.brain.scope import ResearchScope
from axiom.oracle.dispatch import DetectorDispatcher, DetectorFamily, extract_unauth_markers
from axiom.tools.transport import HttpTransport
from axiom.verifier.fresh_verifier import FreshSandboxVerifier
from fixtures.capability_fixture import capability_context

PROFILE_JSON = json.dumps(
    {
        "user_id": 1001,
        "username": "alice",
        "email": "alice@example.com",
        "gwid": "a1b2c3d4e5f6a7b8",
        "order_id": "ORD-9",
    }
).encode()


class _UnauthHandler(BaseHTTPRequestHandler):
    request_log: List[str] = []
    catch_all = False

    def log_message(self, format, *args):  # noqa: A002
        pass

    def _send(self, status: int, body: bytes, ctype: str = "application/json") -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        type(self).request_log.append(self.path)
        if type(self).catch_all:
            self._send(200, PROFILE_JSON)
            return
        if self.path.startswith("/api/profile"):
            self._send(200, PROFILE_JSON)
            return
        if self.path.startswith("/public"):
            self._send(200, b"<html><body>welcome to our public site</body></html>", "text/html")
            return
        if self.path.startswith("/about"):
            # 公开营销页，含邮箱与电话：不得判为未授权访问。
            self._send(
                200,
                b"<html><head><title>About</title></head><body>"
                b"contact: sales@example.com, 13800138000</body></html>",
                "text/html",
            )
            return
        if self.path.startswith("/protected"):
            self._send(401, b'{"error":"unauthorized"}')
            return
        self._send(404, b'{"error":"not found"}')


class _Site:
    def __init__(self, catch_all: bool = False):
        self.catch_all = catch_all

    def __enter__(self):
        _UnauthHandler.request_log = []
        _UnauthHandler.catch_all = self.catch_all
        self.httpd = HTTPServer(("127.0.0.1", 0), _UnauthHandler)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.base_url = f"http://127.0.0.1:{self.port}"
        return self

    def __exit__(self, *exc):
        _UnauthHandler.catch_all = False
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=5)
        return False


def _dispatcher(scope: ResearchScope, max_probes: int = 20) -> DetectorDispatcher:
    transport = HttpTransport(scope=scope, default_timeout=5, skill_context=capability_context())
    return DetectorDispatcher(
        transport=transport,
        scope=scope,
        timeout=5.0,
        max_probes=max_probes,
        families=[DetectorFamily.UNAUTH],
    )


def _endpoint(path: str) -> EndpointIR:
    return EndpointIR(method="GET", path=path, endpoint_id=f"GET:{path}")


class MarkerExtractionContractTests(unittest.TestCase):
    def test_01_pii_value_is_marker(self) -> None:
        markers = extract_unauth_markers(PROFILE_JSON.decode())
        self.assertTrue(any("alice@example.com" in m for m in markers))
        self.assertTrue(any("user_id" in m for m in markers))

    def test_02_plain_html_has_no_marker(self) -> None:
        self.assertEqual(extract_unauth_markers("<html><body>welcome</body></html>"), ())

    def test_03_single_business_key_without_pii_is_not_enough(self) -> None:
        self.assertEqual(extract_unauth_markers('{"user_id": 1}'), ())


class UnauthDispatchContractTests(unittest.TestCase):
    def test_01_unauthenticated_profile_is_detected_and_confirmed(self) -> None:
        with _Site() as site:
            scope = ResearchScope(target_domain="127.0.0.1", allowed_methods=["GET"])
            dispatcher = _dispatcher(scope)
            endpoint = _endpoint("/api/profile")
            batch = dispatcher.dispatch(endpoint, site.base_url)

            self.assertTrue(batch.vulnerable_hits, "无凭据返回业务数据必须命中")
            self.assertEqual(batch.probes_used, 3, "目标 + 控制 + 差分复核 = 3 次物理请求")
            hit = batch.vulnerable_hits[0]
            self.assertTrue(hit.proof_markers)
            self.assertEqual(hit.response_status, 200)
            self.assertEqual(hit.family, "unauth_access")

            # 控制路径必须被真实请求过（差分成立）
            self.assertTrue(
                any("__axiom_unauth_control_" in path for path in _UnauthHandler.request_log)
            )

            axis = derive_proof_axis(hit)
            assert axis is not None
            poc = build_poc(hit, endpoint, site.base_url)
            assert poc is not None
            self.assertEqual(poc.method, "GET")
            self.assertEqual(dict(poc.headers), {})
            self.assertNotIn("Authorization", poc.reproducible_curl)
            self.assertNotIn("Cookie", poc.reproducible_curl)

            bridge = DetectorAuditBridge(
                run_id="RUN-UNAUTH",
                verifier=FreshSandboxVerifier(scope=scope),
            )
            outcome = bridge.audit(endpoint, site.base_url, dispatcher)
            confirmed = [f for f in outcome.findings if f.verdict.value == "confirmed"]
            self.assertTrue(confirmed, "无凭据数据暴露经 Fresh 复验必须晋级为 CONFIRMED")
            verification = outcome.fresh_results[confirmed[0].fingerprint]
            self.assertEqual(
                verification.invariant_evaluation.invariant_type, "unauth_data_exposure"
            )
            self.assertTrue(verification.is_reproduced)
            finding = confirmed[0]
            self.assertEqual(finding.severity, Severity.HIGH)  # 含 PII 值
            self.assertIn("Unauthenticated Access", finding.title)
            self.assertIn("without requiring authentication", finding.root_cause)
            self.assertIn("Require authentication", finding.remediation.summary)

    def test_02_public_page_without_data_is_not_hit(self) -> None:
        with _Site() as site:
            scope = ResearchScope(target_domain="127.0.0.1", allowed_methods=["GET"])
            batch = _dispatcher(scope).dispatch(_endpoint("/public"), site.base_url)
            self.assertEqual(batch.vulnerable_hits, [])
            self.assertTrue(
                any(s.reason == "UNAUTH_HTML_PUBLIC_PAGE" for s in batch.skips)
            )
            # 弱信号仍进入 evaluated，但不进入 hits（不污染 NEEDS-VALIDATION）
            self.assertTrue(batch.evaluated)

    def test_02b_public_html_with_pii_is_not_a_finding(self) -> None:
        """公开营销页含邮箱/电话 -> 必须拒绝（否则生产首页会被误报）。"""
        with _Site() as site:
            scope = ResearchScope(target_domain="127.0.0.1", allowed_methods=["GET"])
            batch = _dispatcher(scope).dispatch(_endpoint("/about"), site.base_url)
            self.assertEqual(batch.vulnerable_hits, [])
            self.assertTrue(
                any(s.reason == "UNAUTH_HTML_PUBLIC_PAGE" for s in batch.skips)
            )

    def test_03_catch_all_spa_is_rejected(self) -> None:
        with _Site(catch_all=True) as site:
            scope = ResearchScope(target_domain="127.0.0.1", allowed_methods=["GET"])
            batch = _dispatcher(scope).dispatch(_endpoint("/api/profile"), site.base_url)
            self.assertEqual(batch.vulnerable_hits, [])
            self.assertTrue(
                any(s.reason == "UNAUTH_CONTROL_IS_CATCH_ALL" for s in batch.skips)
            )

    def test_04_protected_endpoint_is_not_hit(self) -> None:
        with _Site() as site:
            scope = ResearchScope(target_domain="127.0.0.1", allowed_methods=["GET"])
            batch = _dispatcher(scope).dispatch(_endpoint("/protected"), site.base_url)
            self.assertEqual(batch.vulnerable_hits, [])

    def test_05_budget_exhaustion_prevents_differential(self) -> None:
        with _Site() as site:
            scope = ResearchScope(target_domain="127.0.0.1", allowed_methods=["GET"])
            batch = _dispatcher(scope, max_probes=1).dispatch(
                _endpoint("/api/profile"), site.base_url
            )
            self.assertEqual(batch.vulnerable_hits, [])
            self.assertTrue(batch.budget_exhausted)
            self.assertLessEqual(batch.probes_used, 1)


if __name__ == "__main__":
    unittest.main()

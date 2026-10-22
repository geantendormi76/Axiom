# -*- coding: utf-8 -*-
"""
SQLi 体量差分轴契约测试（P1）

场景：错误/时间轴无信号，但闭合+注释载荷导致返回集体量暴增（Juice Shop 同型）。
断言：
1. 体量差分命中，vector 为闭合载荷，proof_markers 为基线不存在的稳定字符串；
2. Fresh 双盲复验可确认（response_marker）；
3. 干净端点不误报；
4. 预算内完成（体量轴先于重型算子）。
"""

from __future__ import annotations

import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

from axiom.ast.models import EndpointIR
from axiom.brain.detector_audit import DetectorAuditBridge, derive_proof_axis
from axiom.brain.scope import ResearchScope
from axiom.oracle.dispatch import DEFAULT_FAMILY_ORDER, DetectorDispatcher, DetectorFamily
from axiom.tools.transport import HttpTransport
from axiom.verifier.fresh_verifier import FreshSandboxVerifier
from fixtures.capability_fixture import capability_context

PRODUCTS = [
    {"id": i, "name": f"Product {i} Juice (1000ml)", "price": 10 + i}
    for i in range(1, 7)
]


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):  # noqa: A002
        pass

    def _send(self, status: int, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        value = parse_qs(parsed.query).get("q", [""])[0]
        if parsed.path == "/volume" and "'))--" in value:
            self._send(200, json.dumps({"data": PRODUCTS}).encode())
            return
        self._send(200, json.dumps({"data": []}).encode())


class _Site:
    def __enter__(self):
        self.httpd = HTTPServer(("127.0.0.1", 0), _Handler)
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


def _dispatcher(max_probes: int = 60) -> DetectorDispatcher:
    scope = ResearchScope(target_domain="127.0.0.1", allowed_methods=["GET"])
    return DetectorDispatcher(
        transport=HttpTransport(scope=scope, default_timeout=5, skill_context=capability_context()),
        scope=scope,
        timeout=5.0,
        max_probes=max_probes,
        families=[DetectorFamily.SQLI],
    )


class SqliVolumeDiffContractTests(unittest.TestCase):
    def test_01_volume_diff_hit_and_confirmation(self) -> None:
        with _Site() as site:
            endpoint = EndpointIR(
                method="GET", path="/volume", endpoint_id="GET:/volume", extracted_params=["q"]
            )
            batch = _dispatcher().dispatch(endpoint, site.base_url)
            self.assertTrue(batch.vulnerable_hits, "体量差分必须命中")
            hit = batch.vulnerable_hits[0]
            self.assertEqual(hit.detector_type, "volume_diff")
            self.assertIn("--", hit.vector)
            self.assertEqual(hit.response_status, 200)
            self.assertTrue(hit.proof_markers)
            self.assertIn("Product", hit.proof_markers[0])

            axis = derive_proof_axis(hit)
            assert axis is not None
            self.assertEqual(axis.injection, hit.vector)
            self.assertEqual(axis.markers, hit.proof_markers)

            scope = ResearchScope(target_domain="127.0.0.1", allowed_methods=["GET"])
            bridge = DetectorAuditBridge(
                run_id="RUN-VOLUME",
                verifier=FreshSandboxVerifier(scope=scope),
            )
            outcome = bridge.audit(endpoint, site.base_url, _dispatcher())
            confirmed = [f for f in outcome.findings if f.verdict.value == "confirmed"]
            self.assertTrue(confirmed, "体量差分信号经 Fresh 复验必须晋级为 CONFIRMED")
            verification = outcome.fresh_results[confirmed[0].fingerprint]
            self.assertTrue(verification.is_reproduced)

    def test_02_default_families_do_not_starve_sqli(self) -> None:
        """Phase 2: SQLi volume axis must run before XSS under the default order."""
        assert DEFAULT_FAMILY_ORDER.index(DetectorFamily.SQLI) < DEFAULT_FAMILY_ORDER.index(
            DetectorFamily.XSS
        )
        with _Site() as site:
            scope = ResearchScope(target_domain="127.0.0.1", allowed_methods=["GET"])
            dispatcher = DetectorDispatcher(
                transport=HttpTransport(
                    scope=scope, default_timeout=5, skill_context=capability_context()
                ),
                scope=scope,
                timeout=5.0,
                max_probes=20,
                probes_per_param=20,
            )
            endpoint = EndpointIR(
                method="GET",
                path="/volume",
                endpoint_id="GET:/volume",
                extracted_params=["q"],
            )
            batch = dispatcher.dispatch(endpoint, site.base_url)
            self.assertTrue(batch.vulnerable_hits, "默认族顺序不得让 XSS 饿死 SQLi")
            self.assertEqual(batch.vulnerable_hits[0].family, "sqli")
            self.assertLessEqual(batch.probes_used, 20)
            usage = {item["family"]: item for item in batch.family_usage}
            self.assertGreaterEqual(usage["sqli"]["budget"], 2)
            self.assertLess(
                usage["xss"]["budget"],
                batch.param_usage["q"]["budget"],
                "XSS 不得独占整个参数预算",
            )
            self.assertLessEqual(
                sum(
                    item["used"]
                    for item in batch.family_usage
                    if item["group"] == "q"
                ),
                batch.param_usage["q"]["budget"],
            )

    def test_02c_unused_param_budget_rolls_to_next_param(self) -> None:
        """Phase 2: unused per-param probes are carried to the next param."""
        with _Site() as site:
            scope = ResearchScope(target_domain="127.0.0.1", allowed_methods=["GET"])
            dispatcher = DetectorDispatcher(
                transport=HttpTransport(
                    scope=scope, default_timeout=5, skill_context=capability_context()
                ),
                scope=scope,
                timeout=5.0,
                max_probes=30,
                probes_per_param=10,
                families=[DetectorFamily.SQLI],
            )
            endpoint = EndpointIR(
                method="GET",
                path="/volume",
                endpoint_id="GET:/volume",
                extracted_params=["q", "b"],
            )
            batch = dispatcher.dispatch(endpoint, site.base_url)
            self.assertEqual(batch.param_usage["q"]["budget"], 10)
            self.assertEqual(batch.param_usage["b"]["budget"], 18)
            self.assertTrue(batch.vulnerable_hits)

    def test_02b_clean_endpoint_not_flagged(self) -> None:
        with _Site() as site:
            endpoint = EndpointIR(
                method="GET", path="/clean", endpoint_id="GET:/clean", extracted_params=["q"]
            )
            batch = _dispatcher(max_probes=40).dispatch(endpoint, site.base_url)
            self.assertEqual(batch.vulnerable_hits, [])

    def test_03_volume_axis_runs_before_heavy_detector(self) -> None:
        with _Site() as site:
            endpoint = EndpointIR(
                method="GET", path="/volume", endpoint_id="GET:/volume", extracted_params=["q"]
            )
            batch = _dispatcher(max_probes=20).dispatch(endpoint, site.base_url)
            self.assertTrue(batch.vulnerable_hits)
            self.assertLessEqual(batch.probes_used, 20)
            self.assertFalse(batch.budget_exhausted)


if __name__ == "__main__":
    unittest.main()

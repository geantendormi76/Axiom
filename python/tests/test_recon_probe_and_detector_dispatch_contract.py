# -*- coding: utf-8 -*-
"""
Axiom 原生探针 / 检测派发 / 检测桥 契约测试

覆盖的硬约束：
1. 探针只做只读 GET，**不跟随重定向**（跨主机跳转不得发生）；
2. 未授权主机在物理发包前被阻断，`request_count == 0`；
3. 检测派发受方法白名单与物理请求预算硬约束，超限即停；
4. 未知会话参数 TypeError（拒绝静默丢弃，ADR 0005）；
5. XSS 反射命中经 Fresh 双盲复验 + PromotionGate 才成为 CONFIRMED；
6. 无可复现轴的族只落 NEEDS_VALIDATION，绝不伪造确认。
"""

from __future__ import annotations

import json
import threading
import unittest
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import parse_qs, urlparse

from axiom.ast.models import EndpointIR
from axiom.brain.detector_audit import (
    DetectorAuditBridge,
    build_invariant,
    derive_markers,
)
from axiom.brain.scope import ResearchScope
from axiom.oracle.dispatch import (
    DetectionHit,
    DetectorDispatcher,
    DetectorFamily,
    ProbeBudgetExceeded,
)
from axiom.recon.probe import HostProbeEngine, load_hosts_file, write_probe_artifacts
from axiom.tools.transport import HttpTransport
from axiom.verifier.fresh_verifier import FreshSandboxVerifier
from fixtures.capability_fixture import capability_context


class _ReflectHandler(BaseHTTPRequestHandler):
    """确定性本地桩：回显 q 参数（不转义）、提供 302 跨主机跳转。"""

    request_log: List[str] = []

    def log_message(self, format, *args):  # noqa: A002 - 标准库签名
        pass

    def do_GET(self) -> None:  # noqa: N802 - 标准库签名
        type(self).request_log.append(self.path)
        parsed = urlparse(self.path)
        if parsed.path == "/redir":
            self.send_response(302)
            self.send_header("Location", "http://evil.invalid/landing")
            self.end_headers()
            return
        if parsed.path == "/search":
            value = parse_qs(parsed.query).get("q", [""])[0]
            body = f"<html><head><title>Search</title></head><body>result: {value}</body></html>"
        else:
            body = "<html><head><title>Fixture</title></head><body>fixture_ready</body></html>"
        payload = body.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


class _ReflectServer:
    def __enter__(self):
        _ReflectHandler.request_log = []
        self.httpd = HTTPServer(("127.0.0.1", 0), _ReflectHandler)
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


class _CountingTransport:
    """记录物理调用次数的 HttpTransport 代理（不改变门禁顺序）。"""

    def __init__(self, inner: Any) -> None:
        self.inner = inner
        self.calls: List[str] = []

    def request(self, method: str, url: str, **kwargs: Any) -> Any:
        self.calls.append(url)
        return self.inner.request(method, url, **kwargs)

    def get(self, url: str, **kwargs: Any) -> Any:
        self.calls.append(url)
        return self.inner.get(url, **kwargs)

    def post(self, url: str, **kwargs: Any) -> Any:
        self.calls.append(url)
        return self.inner.post(url, **kwargs)

    def options(self, url: str, **kwargs: Any) -> Any:
        self.calls.append(url)
        return self.inner.options(url, **kwargs)


class _FakeTransport:
    """完全离线的假 transport：返回固定 200 空响应。"""

    def __init__(self) -> None:
        self.calls = 0

    @staticmethod
    def _response():
        @dataclass
        class _Resp:
            status_code: int = 200
            text: str = ""
            headers: Dict[str, str] = None
            raw_bytes: bytes = b""

        resp = _Resp()
        resp.headers = {}
        return resp

    def get(self, url: str, **kwargs: Any):
        self.calls += 1
        return self._response()

    def post(self, url: str, **kwargs: Any):
        self.calls += 1
        return self._response()

    def options(self, url: str, **kwargs: Any):
        self.calls += 1
        return self._response()

    def request(self, method: str, url: str, **kwargs: Any):
        self.calls += 1
        return self._response()


def _loopback_transport(scope: Optional[ResearchScope] = None) -> HttpTransport:
    return HttpTransport(
        scope=scope or ResearchScope(target_domain="127.0.0.1"),
        default_timeout=5,
        skill_context=capability_context(),
    )


class ProbeContractTests(unittest.TestCase):
    def test_01_probe_returns_live_record_without_following_redirect(self) -> None:
        with _ReflectServer() as server:
            engine = HostProbeEngine(
                authorization_record=None,
                timeout_seconds=5,
                delay_seconds=0.0,
                scheme_order=("http",),
            )
            result = engine.probe_host("127.0.0.1", port=server.port)

            self.assertTrue(result.is_live)
            assert result.live_record is not None
            self.assertEqual(result.live_record.status_code, 200)
            self.assertEqual(result.live_record.title, "Fixture")
            self.assertEqual(len(result.live_record.content_hash), 64)
            self.assertEqual(engine.request_count, 1)

    def test_02_probe_records_cross_host_redirect_as_observation_only(self) -> None:
        with _ReflectServer() as server:
            transport = _CountingTransport(_loopback_transport())
            engine = HostProbeEngine(
                authorization_record=None,
                timeout_seconds=5,
                delay_seconds=0.0,
                scheme_order=("http",),
                transport_factory=lambda scope: transport,
            )
            result = engine.probe_host("127.0.0.1", port=server.port)

            self.assertTrue(result.is_live)
            assert result.live_record is not None
            self.assertEqual(result.live_record.status_code, 200)
            # /redir 未被请求：探针根路径只发一次，且绝不跟随跳转
            self.assertEqual(len(transport.calls), 1)
            self.assertEqual(transport.calls[0], f"http://127.0.0.1:{server.port}/")

    def test_03_probe_blocks_unauthorized_host_before_any_request(self) -> None:
        engine = HostProbeEngine(
            authorization_record=None,
            timeout_seconds=1,
            delay_seconds=0.0,
            scheme_order=("https",),
        )
        result = engine.probe_host("not-authorized.example")
        self.assertFalse(result.is_live)
        self.assertIn("AuthorizationPrerequisiteError", result.blocked_reason)
        self.assertEqual(engine.request_count, 0)

    def test_03b_probe_records_transport_failure_reason(self) -> None:
        """传输层无状态码时必须把失败原因写进 probe 事实（诊断用）。"""

        class _Resp:
            status_code = 0
            text = ""
            headers: dict = {}
            raw_bytes = b""
            latency_ms = 0.0
            status = "TIMEOUT"
            error_message = "cURL error (code 28): timed out"

        class _DeadTransport:
            def request(self, method, url, **kwargs):
                return _Resp()

            def get(self, url, **kwargs):
                return _Resp()

        engine = HostProbeEngine(
            authorization_record=None,
            timeout_seconds=1,
            delay_seconds=0.0,
            scheme_order=("https",),
            transport_factory=lambda scope: _DeadTransport(),
        )
        result = engine.probe_host("127.0.0.1")
        self.assertFalse(result.is_live)
        assert result.attempts
        self.assertIn("code 28", result.attempts[0].error)

    def test_04_probe_artifacts_are_deterministic(self) -> None:
        with _ReflectServer() as server:
            engine = HostProbeEngine(
                authorization_record=None,
                timeout_seconds=5,
                delay_seconds=0.0,
                scheme_order=("http",),
            )
            results = [engine.probe_host("127.0.0.1", port=server.port)]
            out = Path(self._tmpdir()) / "recon"
            paths = write_probe_artifacts(results, out)

            live_lines = paths["live_hosts"].read_text(encoding="utf-8").strip().splitlines()
            self.assertEqual(len(live_lines), 1)
            record = json.loads(live_lines[0])
            self.assertEqual(record["host"], "127.0.0.1")
            self.assertEqual(record["status_code"], 200)
            summary = json.loads(paths["summary"].read_text(encoding="utf-8"))
            self.assertEqual(summary["live_hosts"], 1)
            self.assertEqual(summary["total_hosts"], 1)

            hosts_file = out / "hosts.txt"
            hosts_file.write_text("# comment\nhttps://ok.example/path\n\nBAD HOST\n", encoding="utf-8")
            parsed = load_hosts_file(hosts_file)
            self.assertEqual(parsed, ["ok.example"])

    @staticmethod
    def _tmpdir() -> str:
        import tempfile

        return tempfile.mkdtemp(prefix="axiom-recon-")


class DispatcherContractTests(unittest.TestCase):
    def test_01_skip_when_method_not_allowed_by_scope(self) -> None:
        scope = ResearchScope(target_domain="127.0.0.1", allowed_methods=["GET"])
        fake = _FakeTransport()
        dispatcher = DetectorDispatcher(
            transport=fake, scope=scope, max_probes=10, families=[DetectorFamily.XSS]
        )
        endpoint = EndpointIR(method="POST", path="/api/save", endpoint_id="POST:/api/save", extracted_params=["q"])
        batch = dispatcher.dispatch(endpoint, "http://127.0.0.1:1")
        self.assertEqual(batch.probes_used, 0)
        self.assertEqual(fake.calls, 0)
        self.assertTrue(any(s.reason == "METHOD_NOT_ALLOWED_BY_SCOPE:POST" for s in batch.skips))

    def test_02_no_params_records_skip_instead_of_silent_success(self) -> None:
        fake = _FakeTransport()
        dispatcher = DetectorDispatcher(
            transport=fake, scope=ResearchScope(target_domain="127.0.0.1"), families=[DetectorFamily.SQLI]
        )
        endpoint = EndpointIR(method="GET", path="/api/list", endpoint_id="GET:/api/list")
        batch = dispatcher.dispatch(endpoint, "http://127.0.0.1:1")
        self.assertTrue(any(s.reason == "NO_EXTRACTED_PARAMS" for s in batch.skips))
        self.assertEqual(batch.probes_used, 0)

    def test_03_budget_is_hard_capped(self) -> None:
        fake = _FakeTransport()
        dispatcher = DetectorDispatcher(
            transport=fake, scope=ResearchScope(target_domain="127.0.0.1"), max_probes=2, families=[DetectorFamily.XSS]
        )
        endpoint = EndpointIR(method="GET", path="/search", endpoint_id="GET:/search", extracted_params=["q"])
        batch = dispatcher.dispatch(endpoint, "http://127.0.0.1:1")
        self.assertLessEqual(fake.calls, 2)
        self.assertTrue(batch.budget_exhausted)
        self.assertEqual(batch.probes_used, 2)

    def test_04_budgeted_session_raises_before_egress(self) -> None:
        from axiom.oracle.dispatch import BudgetedSession

        fake = _FakeTransport()
        session = BudgetedSession(fake, max_probes=1)
        session.get("http://127.0.0.1:1/")
        with self.assertRaises(ProbeBudgetExceeded):
            session.get("http://127.0.0.1:1/")
        self.assertEqual(fake.calls, 1)

    def test_05_unknown_session_kwargs_are_rejected_not_dropped(self) -> None:
        transport = _loopback_transport()
        with self.assertRaises(TypeError):
            transport.get("http://127.0.0.1:1/", stream=True)


class DetectorBridgeContractTests(unittest.TestCase):
    def test_01_marker_derivation_rules(self) -> None:
        reflected = DetectionHit(
            family="xss", param="q", vulnerable=True, vector="<svg/onload=alert(1)>"
        )
        self.assertEqual(derive_markers(reflected), ("<svg/onload=alert(1)>",))
        # 非 xss 族无确定性标记轴 -> 空（落 NEEDS_VALIDATION）
        sqli = DetectionHit(family="sqli", param="id", vulnerable=True, vector="1'")
        self.assertEqual(derive_markers(sqli), ())
        # 无元字符的"向量"无法证明未转义
        weak = DetectionHit(family="xss", param="q", vulnerable=True, vector="alert1alert")
        self.assertEqual(derive_markers(weak), ())

    def test_02_hit_without_marker_yields_needs_validation(self) -> None:
        bridge = DetectorAuditBridge(run_id="RUN-TEST", verifier=FreshSandboxVerifier(scope=ResearchScope(target_domain="127.0.0.1")))
        endpoint = EndpointIR(method="GET", path="/api/item", endpoint_id="GET:/api/item", extracted_params=["id"])
        hit = DetectionHit(family="sqli", param="id", vulnerable=True, confidence="high", vector="1' OR 1=1--")
        finding, verification = bridge.audit_hit(hit, endpoint, "http://127.0.0.1:1")
        self.assertIsNone(verification)
        self.assertEqual(finding.verdict.value, "needs_validation")
        self.assertIn("DETECTOR_EVIDENCE_ONLY", finding.unresolved_blocker)

    def test_03_reflected_xss_is_confirmed_only_after_fresh_replay(self) -> None:
        with _ReflectServer() as server:
            scope = ResearchScope(target_domain="127.0.0.1")
            transport = _loopback_transport(scope)
            dispatcher = DetectorDispatcher(
                transport=transport,
                scope=scope,
                timeout=5.0,
                max_probes=80,
                families=[DetectorFamily.XSS],
            )
            endpoint = EndpointIR(
                method="GET",
                path="/search",
                endpoint_id="GET:/search",
                extracted_params=["q"],
            )
            bridge = DetectorAuditBridge(
                run_id="RUN-TEST-XSS",
                verifier=FreshSandboxVerifier(scope=scope),
            )
            outcome = bridge.audit(endpoint, server.base_url, dispatcher)

            self.assertGreaterEqual(len(outcome.batch.vulnerable_hits), 1)
            self.assertTrue(outcome.findings)
            confirmed = [f for f in outcome.findings if f.verdict.value == "confirmed"]
            self.assertTrue(confirmed, "反射型 XSS 经 Fresh 复验后必须晋级为 CONFIRMED")
            finding = confirmed[0]
            self.assertTrue(finding.evidence_refs)
            self.assertIn(finding.fingerprint, outcome.fresh_results)
            verification = outcome.fresh_results[finding.fingerprint]
            self.assertTrue(verification.is_reproduced)
            self.assertEqual(len(verification.content_hash), 64)

    def test_04_invariant_requires_declared_markers(self) -> None:
        endpoint = EndpointIR(method="GET", path="/x", endpoint_id="GET:/x", extracted_params=["q"])
        hit = DetectionHit(family="ssti", param="q", vulnerable=True, vector="{{7*7}}")
        self.assertIsNone(build_invariant(hit, endpoint))


if __name__ == "__main__":
    unittest.main()

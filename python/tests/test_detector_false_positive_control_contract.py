# -*- coding: utf-8 -*-
"""Phase 2 负控契约：回显页不得被当作 SSTI / NoSQLi 漏洞。

真实瓶颈（artifacts/phase2/semantic-order-20261022/run-negative）：
干净负控页把注入值原样回显（HTML 转义），SSTI 的 ``{{config}}`` 指示符
"config" 命中回显文本，NoSQLi 布尔轴用"响应长度 - 基线长度 > 30"判定，
回显使长度随载荷变化 —— 两条都没有"注入响应 vs 基线 / 反射"判别，与
Phase 2 已修的 CMDi 静默文本假阳性同族。

本契约固定三件事：
1. 回显页（负控）→ ssti / nosqli 均 ``vulnerable=False``，且不产生证据；
2. 真求值页（``{{7*7}}`` → 49）仍被检出，防止"修成永不报警"；
3. 真布尔差异页（``1==1`` 命中更多行）仍被检出。

口径：全部走 canonical HttpTransport（127.0.0.1 回环），不连真实目标。
"""

from __future__ import annotations

import html
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

from axiom.brain.scope import ResearchScope
from axiom.oracle.detectors import nosqli_detector, ssti_detector
from axiom.tools.transport import HttpTransport
from fixtures.capability_fixture import capability_context

ROW = "<p>row</p>"


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):  # noqa: A002
        pass

    def _send(self, body: str) -> None:
        payload = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        query = parse_qs(parsed.query)
        value = query.get("file", query.get("q", [""]))[0]
        if parsed.path == "/echo":
            # 负控：静态页面，只把注入值原样（HTML 转义）回显，不做任何求值。
            self._send("<html><body><p>value: %s</p></body></html>" % html.escape(value))
            return
        if parsed.path == "/tpl":
            # 真求值：只对 {{7*7}} 求值，其余原样回显（回显仍不应被当证据）。
            if value == "{{7*7}}":
                self._send("<html><body><p>result: 49</p></body></html>")
                return
            self._send("<html><body><p>value: %s</p></body></html>" % html.escape(value))
            return
        if parsed.path == "/nosql":
            # 真布尔差异：只有 1==1 的分支返回更多行。
            if "1==1" in value:
                self._send("<html><body>%s</body></html>" % (ROW * 200))
                return
            self._send("<html><body><p>no rows</p></body></html>")
            return
        self._send("<html><body><p>not found</p></body></html>")


class _Site:
    def __enter__(self):
        self.httpd = HTTPServer(("127.0.0.1", 0), _Handler)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.base_url = "http://127.0.0.1:%d" % self.port
        return self

    def __exit__(self, *exc):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=5)
        return False


def _transport() -> HttpTransport:
    scope = ResearchScope(target_domain="127.0.0.1", allowed_methods=["GET"])
    return HttpTransport(scope=scope, default_timeout=5, skill_context=capability_context())


class DetectorFalsePositiveControlContractTests(unittest.TestCase):
    def test_01_reflection_page_is_not_ssti(self) -> None:
        with _Site() as site:
            result = ssti_detector.check(site.base_url + "/echo", "file", sess=_transport(), timeout=5.0)
            self.assertFalse(result["vulnerable"], "回显页不得判为 SSTI")
            self.assertEqual(result["evidence"], [])
            self.assertEqual(result["baseline"], "ok")

    def test_02_reflection_page_is_not_nosqli(self) -> None:
        with _Site() as site:
            result = nosqli_detector.check(site.base_url + "/echo", "file", sess=_transport(), timeout=5.0)
            self.assertFalse(result["vulnerable"], "回显页不得判为 NoSQLi")
            self.assertEqual(result["evidence"], [])
            self.assertEqual(result["baseline"], "ok")

    def test_03_real_template_evaluation_is_still_detected(self) -> None:
        with _Site() as site:
            result = ssti_detector.check(site.base_url + "/tpl", "file", sess=_transport(), timeout=5.0)
            self.assertTrue(result["vulnerable"], "真求值必须仍被检出")
            self.assertEqual(result["payload"], "{{7*7}}")

    def test_04_real_boolean_difference_is_still_detected(self) -> None:
        with _Site() as site:
            result = nosqli_detector.check(site.base_url + "/nosql", "q", sess=_transport(), timeout=5.0)
            self.assertTrue(result["vulnerable"], "真布尔差异必须仍被检出")
            self.assertEqual(result["type"], "boolean")

    def test_05_baseline_failure_is_fail_closed(self) -> None:
        """基线拿不到时不得把"没有基线"当成命中（fail-closed）。"""

        class _Broken:
            def get(self, *args, **kwargs):
                raise RuntimeError("baseline unavailable")

        for result in (
            ssti_detector.check("http://127.0.0.1:1/x", "file", sess=_Broken(), timeout=1.0),
            nosqli_detector.check("http://127.0.0.1:1/x", "q", sess=_Broken(), timeout=1.0),
        ):
            self.assertFalse(result["vulnerable"])
            self.assertEqual(result["evidence"], [])
            self.assertEqual(result["baseline"], "unavailable")


if __name__ == "__main__":
    unittest.main()

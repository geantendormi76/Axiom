# -*- coding: utf-8 -*-
"""
P1 契约测试：原生爬取 / 全局节流 / JS 下载 CLI / SQLi 标记轴

覆盖的硬约束：
1. 爬取深度、请求数、页面数三重上限；跨主机链接不入队；越界计数如实；
2. 爬取产物与 KatanaNormalizer 视图一致，`javascript.jsonl` 可直接喂下载器；
3. 全局节流在物理出口被调用（进程级唯一），且测试确定性（注入时钟/睡眠）；
4. JS 下载 CLI 只接受精确主机，越界 URL 一律拒绝并计数；
5. SQLi 标记轴 = 派发器亲自基线差分得到的错误签名；注入值与标记分离。
"""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any, Dict, List
from urllib.parse import parse_qs, urlparse

from axiom.ast.models import EndpointIR
from axiom.brain.detector_audit import (
    DetectorAuditBridge,
    build_poc,
    derive_proof_axis,
)
from axiom.brain.scope import ResearchScope
from axiom.oracle.dispatch import DetectorDispatcher, DetectorFamily
from axiom.recon.crawl import (
    CrawlConfig,
    Crawler,
    extract_links,
    load_seed_urls,
    write_crawl_artifacts,
)
from axiom.tools.capability import canonical_capability_context
from axiom.tools.ratelimit import (
    RateLimiter,
    configure_global_rate_limit,
    get_global_rate_limiter,
    reset_global_rate_limit,
)
from axiom.tools.transport import HttpTransport
from axiom.verifier.fresh_verifier import FreshSandboxVerifier
from fixtures.capability_fixture import capability_context

SQL_ERROR_BODY = (
    "You have an error in your SQL syntax; check the manual that corresponds to "
    "your MySQL server version for the right syntax to use near"
)


class _SiteHandler(BaseHTTPRequestHandler):
    request_log: List[str] = []

    def log_message(self, format, *args):  # noqa: A002
        pass

    def _send(self, status: int, body: bytes, content_type: str = "text/html; charset=utf-8") -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        type(self).request_log.append(self.path)
        parsed = urlparse(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)

        if path == "/":
            self._send(200, b'<html><body><a href="/a">a</a><script src="/app.js"></script>'
                            b'<a href="http://evil.invalid/x">e</a><a href="#frag">f</a>'
                            b'<a href="/a">dup</a></body></html>')
            return
        if path == "/a":
            self._send(200, b'<html><body><a href="/b">b</a></body></html>')
            return
        if path == "/b":
            self._send(200, b'<html><body><a href="/c">c</a></body></html>')
            return
        if path == "/c":
            self._send(200, b"<html><body>deep</body></html>")
            return
        if path == "/app.js":
            self._send(200, b"var x = 1;\n", content_type="application/javascript")
            return
        if path == "/search":
            value = query.get("q", [""])[0]
            self._send(200, f"<html><body>result: {value}</body></html>".encode())
            return
        if path == "/sqli":
            value = query.get("q", [""])[0]
            if "'" in value:
                self._send(500, SQL_ERROR_BODY.encode())
            else:
                self._send(200, b"<html><body>ok</body></html>")
            return
        self._send(404, b"not found")


class _Site:
    def __enter__(self):
        _SiteHandler.request_log = []
        self.httpd = HTTPServer(("127.0.0.1", 0), _SiteHandler)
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
    return HttpTransport(scope=scope, default_timeout=5, skill_context=capability_context())


class CrawlContractTests(unittest.TestCase):
    def test_01_extract_links_is_pure_and_deterministic(self) -> None:
        html = (
            '<a href="/a">a</a><script src="app.js"></script>'
            '<a href="javascript:void(0)">j</a><a href="#x">x</a>'
            '<a href="/a">dup</a><a href="mailto:x@y.z">m</a>'
        )
        links = extract_links(html, "https://h.example/base/")
        self.assertEqual(
            links,
            ["https://h.example/a", "https://h.example/base/app.js"],
        )

    def test_01b_html_entity_in_href_is_unescaped(self) -> None:
        """`&amp;` 必须还原：否则 Joomla 式链接被拆成假参数 `amp;Itemid`。"""
        html = (
            '<a href="/article?option=com_content&amp;id=642&amp;Itemid=509">a</a>'
            '<a href="/keep?a=1&b=2">b</a>'
        )
        links = extract_links(html, "https://h.example/")
        self.assertEqual(
            links,
            [
                "https://h.example/article?option=com_content&id=642&Itemid=509",
                "https://h.example/keep?a=1&b=2",
            ],
        )
        for link in links:
            self.assertNotIn("amp;", link)

    def test_02_bfs_respects_depth_and_host_boundary(self) -> None:
        with _Site() as site:
            scope = ResearchScope(target_domain="127.0.0.1", allowed_methods=["GET"])
            crawler = Crawler(
                transport=_transport(scope),
                scope=scope,
                target="127.0.0.1",
                config=CrawlConfig(max_depth=2, max_requests=50, max_pages=50, timeout=5),
            )
            result = crawler.crawl([f"{site.base_url}/"])

            fetched = [r.url.replace(site.base_url, "") for r in result.records]
            self.assertEqual(fetched, ["/", "/a", "/app.js", "/b"])
            assert result.assets is not None
            asset_paths = [a.path for a in result.assets.urls]
            # /c 在 depth=3 被登记为资产但不抓取
            self.assertIn("/c", asset_paths)
            self.assertNotIn("/c", fetched)
            # 跨主机链接既不入队也不入资产
            self.assertFalse(any("evil.invalid" in a.url for a in result.assets.urls))
            self.assertEqual(
                [a.path for a in result.assets.javascript_assets], ["/app.js"]
            )
            self.assertGreaterEqual(result.filtered_out_of_scope, 1)

    def test_03_request_budget_stops_crawling(self) -> None:
        with _Site() as site:
            scope = ResearchScope(target_domain="127.0.0.1", allowed_methods=["GET"])
            crawler = Crawler(
                transport=_transport(scope),
                scope=scope,
                target="127.0.0.1",
                config=CrawlConfig(max_depth=5, max_requests=2, max_pages=50, timeout=5),
            )
            result = crawler.crawl([f"{site.base_url}/"])
            self.assertEqual(result.requests, 2)
            self.assertTrue(result.budget_exhausted)
            self.assertEqual(len(result.records), 2)

    def test_04_artifacts_are_katana_compatible(self) -> None:
        with _Site() as site:
            scope = ResearchScope(target_domain="127.0.0.1", allowed_methods=["GET"])
            crawler = Crawler(
                transport=_transport(scope),
                scope=scope,
                target="127.0.0.1",
                config=CrawlConfig(max_depth=2, max_requests=50, max_pages=50, timeout=5),
            )
            result = crawler.crawl([f"{site.base_url}/"])
            out = Path(tempfile.mkdtemp(prefix="axiom-crawl-"))
            paths = write_crawl_artifacts(result, out)

            js_records = [
                json.loads(line)
                for line in paths["javascript"].read_text(encoding="utf-8").splitlines()
            ]
            self.assertEqual([r["path"] for r in js_records], ["/app.js"])
            self.assertTrue(js_records[0]["is_javascript"])

            summary = json.loads(paths["summary"].read_text(encoding="utf-8"))
            self.assertEqual(summary["requests"], 4)
            self.assertEqual(summary["javascript_assets"], 1)

            seeds_file = out / "seeds.txt"
            seeds_file.write_text("# c\n127.0.0.1\nhttp://a.example/\n", encoding="utf-8")
            self.assertEqual(
                load_seed_urls(seeds_file), ["https://127.0.0.1/", "http://a.example/"]
            )


class RateLimitContractTests(unittest.TestCase):
    def test_01_limiter_is_deterministic_with_injected_clock(self) -> None:
        sleeps: List[float] = []
        clock = {"now": 0.0}
        limiter = RateLimiter(
            1.0,
            clock=lambda: clock["now"],
            sleeper=lambda s: (sleeps.append(s), clock.__setitem__("now", clock["now"] + s)),
        )
        limiter.wait()
        limiter.wait()
        limiter.wait()
        self.assertEqual(len(sleeps), 2)
        self.assertAlmostEqual(sum(sleeps), 2.0, places=6)

    def test_02_global_limiter_is_applied_at_physical_egress(self) -> None:
        sleeps: List[float] = []
        clock = {"now": 0.0}
        limiter = configure_global_rate_limit(
            0.5,
            clock=lambda: clock["now"],
            sleeper=lambda s: (sleeps.append(s), clock.__setitem__("now", clock["now"] + s)),
        )
        try:
            self.assertIs(get_global_rate_limiter(), limiter)
            with _Site() as site:
                transport = _transport(ResearchScope(target_domain="127.0.0.1"))
                transport.get(f"{site.base_url}/")
                transport.get(f"{site.base_url}/a")
                transport.get(f"{site.base_url}/b")
            self.assertEqual(len(sleeps), 2)
            self.assertEqual(limiter.sleep_count, 2)
        finally:
            reset_global_rate_limit()
        self.assertIsNone(get_global_rate_limiter())


class DownloadCliContractTests(unittest.TestCase):
    def test_01_input_and_partition_are_fail_closed(self) -> None:
        import sys

        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
        from download_javascript import load_url_entries, partition_by_host

        tmp = Path(tempfile.mkdtemp(prefix="axiom-dl-")) / "in.jsonl"
        tmp.write_text(
            "\n".join(
                [
                    json.dumps({"url": "http://127.0.0.1/a.js"}),
                    json.dumps({"url": "http://127.0.0.1/a.js"}),  # dup
                    json.dumps({"url": "http://evil.invalid/b.js"}),
                    json.dumps({"url": "http://sub.127.0.0.1/c.js"}),
                    "http://127.0.0.1/plain.js",
                ]
            ),
            encoding="utf-8",
        )
        urls = load_url_entries(tmp)
        self.assertEqual(len(urls), 4)
        allowed, rejected = partition_by_host(urls, "127.0.0.1")
        self.assertEqual(len(allowed), 2)
        reasons = dict(rejected)
        self.assertEqual(reasons["http://evil.invalid/b.js"], "HOST_NOT_EXACT_MATCH")
        self.assertEqual(reasons["http://sub.127.0.0.1/c.js"], "HOST_NOT_EXACT_MATCH")

    def test_02_end_to_end_download_writes_manifest_and_file(self) -> None:
        import sys

        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
        from download_javascript import main as download_main

        with _Site() as site:
            workdir = Path(tempfile.mkdtemp(prefix="axiom-dl-run-"))
            urls_file = workdir / "javascript.jsonl"
            urls_file.write_text(
                json.dumps({"url": f"{site.base_url}/app.js"}) + "\n", encoding="utf-8"
            )
            manifest_path = workdir / "manifest.jsonl"
            code = download_main(
                [
                    "--input", str(urls_file),
                    "--target", "127.0.0.1",
                    "--output-dir", str(workdir / "js"),
                    "--manifest", str(manifest_path),
                    "--workers", "2",
                    "--rate-limit", "0",
                ]
            )
            self.assertEqual(code, 0)
            lines = manifest_path.read_text(encoding="utf-8").strip().splitlines()
            self.assertEqual(len(lines), 1)
            record = json.loads(lines[0])
            self.assertEqual(record["status"], "SUCCESS")
            self.assertEqual(len(record["sha256"]), 64)
            self.assertTrue(Path(record["file_path"]).is_file())


class SqliMarkerAxisContractTests(unittest.TestCase):
    def test_01_dispatcher_derives_signature_from_baseline_diff(self) -> None:
        with _Site() as site:
            scope = ResearchScope(target_domain="127.0.0.1", allowed_methods=["GET"])
            transport = _transport(scope)
            dispatcher = DetectorDispatcher(
                transport=transport,
                scope=scope,
                timeout=5.0,
                max_probes=80,
                families=[DetectorFamily.SQLI],
            )
            endpoint = EndpointIR(
                method="GET",
                path="/sqli",
                endpoint_id="GET:/sqli",
                extracted_params=["q"],
            )
            batch = dispatcher.dispatch(endpoint, site.base_url)

            self.assertTrue(batch.vulnerable_hits, "错误型 SQLi 应被算子命中")
            hit = batch.vulnerable_hits[0]
            self.assertTrue(hit.proof_markers, "必须由派发器亲自差分出错误签名")
            # 标记保留响应中的原始大小写（Fresh 复验逐字比对）
            self.assertTrue(
                any("you have an error in your sql syntax" in m.lower() for m in hit.proof_markers)
            )
            axis = derive_proof_axis(hit)
            assert axis is not None
            self.assertEqual(axis.injection, hit.vector)
            self.assertEqual(axis.markers, hit.proof_markers)

            poc = build_poc(hit, endpoint, site.base_url)
            assert poc is not None
            # 注入的是载荷本体，而不是错误签名（杜绝自证循环）
            self.assertNotIn("sql syntax", poc.target_url)
            self.assertEqual(poc.expected_markers, list(hit.proof_markers))

    def test_02_sqli_hit_with_signature_is_confirmed_by_fresh_replay(self) -> None:
        with _Site() as site:
            scope = ResearchScope(target_domain="127.0.0.1", allowed_methods=["GET"])
            dispatcher = DetectorDispatcher(
                transport=_transport(scope),
                scope=scope,
                timeout=5.0,
                max_probes=80,
                families=[DetectorFamily.SQLI],
            )
            endpoint = EndpointIR(
                method="GET",
                path="/sqli",
                endpoint_id="GET:/sqli",
                extracted_params=["q"],
            )
            bridge = DetectorAuditBridge(
                run_id="RUN-TEST-SQLI",
                verifier=FreshSandboxVerifier(scope=scope),
            )
            outcome = bridge.audit(endpoint, site.base_url, dispatcher)
            confirmed = [f for f in outcome.findings if f.verdict.value == "confirmed"]
            self.assertTrue(confirmed, "错误签名经 Fresh 复验后必须晋级为 CONFIRMED")
            finding = confirmed[0]
            verification = outcome.fresh_results[finding.fingerprint]
            self.assertTrue(verification.is_reproduced)
            self.assertEqual(verification.invariant_evaluation.status, "vulnerable")


class UnwiredFamilyContractTests(unittest.TestCase):
    def test_01_ssti_hit_still_requires_manual_review(self) -> None:
        from axiom.oracle.dispatch import DetectionHit

        hit = DetectionHit(
            family="ssti", param="q", vulnerable=True, vector="{{7*7}}"
        )
        self.assertIsNone(derive_proof_axis(hit))
        endpoint = EndpointIR(method="GET", path="/x", endpoint_id="GET:/x", extracted_params=["q"])
        bridge = DetectorAuditBridge(
            run_id="RUN-X", verifier=FreshSandboxVerifier(scope=ResearchScope(target_domain="127.0.0.1"))
        )
        finding, verification = bridge.audit_hit(hit, endpoint, "http://127.0.0.1:1")
        self.assertIsNone(verification)
        self.assertEqual(finding.verdict.value, "needs_validation")


if __name__ == "__main__":
    unittest.main()

# -*- coding: utf-8 -*-
"""
内容发现契约测试（P0-2）

覆盖：
1. 词表候选：同源过滤、注释/空行、绝对 URL；
2. 变体候选：`.js.map`、脚本备份后缀、目录残留、根级配置探针；
3. 软 404 基线：未知路径不得误报；
4. 命中分类：2xx 差异、302 跳转差异、401/403 受保护端点；
5. 预算硬上限与 WAF（429/406）停机；
6. 产物落盘（all/hits/summary）。
"""

from __future__ import annotations

import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from tempfile import mkdtemp

from axiom.brain.scope import ResearchScope
from axiom.recon.discovery import (
    ContentDiscovery,
    DiscoveryConfig,
    candidates_from_variants,
    candidates_from_wordlist,
    write_discovery_artifacts,
)
from axiom.tools.transport import HttpTransport
from fixtures.capability_fixture import capability_context

SOFT_404 = b"<html><body>not found</body></html>"


class _Handler(BaseHTTPRequestHandler):
    request_log: list[str] = []

    def log_message(self, format, *args):  # noqa: A002
        pass

    def _send(self, status: int, body: bytes, ctype: str = "text/html", location: str = "") -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        if location:
            self.send_header("Location", location)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        type(self).request_log.append(self.path)
        path = self.path.split("?", 1)[0]
        if path == "/robots.txt":
            self._send(200, b"User-agent: *\nDisallow: /ftp\n", "text/plain")
            return
        if path == "/backup.zip":
            self._send(200, b"PK\x03\x04backup", "application/zip")
            return
        if path == "/admin/":
            self._send(403, b"forbidden", "text/plain")
            return
        if path == "/app.js":
            self._send(200, b"var app = 1;\n", "application/javascript")
            return
        if path == "/app.js.map":
            self._send(200, b'{"version":3,"sources":["app.js"]}', "application/json")
            return
        if path == "/.git/config":
            self._send(200, b"[core]\n\trepositoryformatversion = 0\n", "text/plain")
            return
        if path == "/login":
            self._send(302, b"", "text/html", location="/auth")
            return
        if path == "/crash":
            self._send(500, b"internal error", "text/plain")
            return
        if path.startswith("/waf-"):
            self._send(429, b"too many requests", "text/plain")
            return
        if path == "/":
            self._send(200, b"<html><body>home</body></html>")
            return
        self._send(200, SOFT_404)


class _Site:
    def __enter__(self):
        _Handler.request_log = []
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


def _discovery(max_requests: int = 60, stop_on_waf: int = 5) -> ContentDiscovery:
    scope = ResearchScope(target_domain="127.0.0.1", allowed_methods=["GET"])
    transport = HttpTransport(scope=scope, default_timeout=5, skill_context=capability_context())
    return ContentDiscovery(
        transport=transport,
        scope=scope,
        config=DiscoveryConfig(
            max_requests=max_requests, timeout=5, stop_on_waf=stop_on_waf
        ),
    )


class CandidateContractTests(unittest.TestCase):
    def test_01_wordlist_filters_cross_origin_and_comments(self) -> None:
        lines = [
            "# comment",
            "",
            "robots.txt",
            "/admin/",
            "https://evil.example/x",
            "https://h.example/api",
        ]
        out = candidates_from_wordlist("https://h.example", lines)
        urls = [u for u, _s, _r in out]
        self.assertEqual(
            urls,
            ["https://h.example/robots.txt", "https://h.example/admin/", "https://h.example/api"],
        )

    def test_02_variants_cover_sourcemap_backup_and_root_probes(self) -> None:
        out = candidates_from_variants(
            "https://h.example",
            ["https://h.example/app.js", "https://h.example/index.php", "https://h.example/admin/"],
        )
        urls = {u for u, _s, _r in out}
        self.assertIn("https://h.example/app.js.map", urls)
        self.assertIn("https://h.example/index.php.bak", urls)
        self.assertIn("https://h.example/index.php~", urls)
        self.assertIn("https://h.example/admin/backup.zip", urls)
        self.assertIn("https://h.example/.git/config", urls)
        self.assertIn("https://h.example/swagger-ui.html", urls)
        # 外源种子不产生候选
        self.assertFalse(any("evil.example" in u for u in urls))


class DiscoveryContractTests(unittest.TestCase):
    def test_01_hits_and_soft_404(self) -> None:
        with _Site() as site:
            words = Path(mkdtemp(prefix="axiom-words-")) / "words.txt"
            words.write_text(
                "robots.txt\nbackup.zip\nadmin/\nmissing-page\nlogin\ncrash\n", encoding="utf-8"
            )
            result = _discovery().run(
                base_url=site.base_url,
                wordlist_path=words,
                seed_urls=[f"{site.base_url}/app.js"],
            )
            hits = {h.url.replace(site.base_url, ""): h for h in result.hits}

            self.assertIn("/robots.txt", hits)
            self.assertIn("/backup.zip", hits)
            self.assertIn("/admin/", hits)
            self.assertTrue(hits["/admin/"].protected)
            self.assertIn("/app.js.map", hits)
            self.assertIn("/.git/config", hits)
            self.assertIn("/login", hits)
            self.assertEqual(hits["/login"].status_code, 302)
            self.assertIn("/crash", hits)
            self.assertEqual(hits["/crash"].reason, "server-error")

            self.assertNotIn("/missing-page", hits)
            missing = next(a for a in result.attempts if a.url.endswith("/missing-page"))
            self.assertEqual(missing.reason, "soft-404-baseline-match")
            self.assertGreater(result.requests, 5)

    def test_02_budget_is_hard_capped(self) -> None:
        with _Site() as site:
            words = Path(mkdtemp(prefix="axiom-words-")) / "words.txt"
            words.write_text("\n".join(f"path-{i}" for i in range(20)), encoding="utf-8")
            result = _discovery(max_requests=3).run(
                base_url=site.base_url, wordlist_path=words
            )
            self.assertLessEqual(result.requests, 3)
            self.assertTrue(result.budget_exhausted)

    def test_03_waf_status_stops_run(self) -> None:
        with _Site() as site:
            words = Path(mkdtemp(prefix="axiom-words-")) / "words.txt"
            words.write_text("\n".join(f"waf-{i}" for i in range(10)), encoding="utf-8")
            result = _discovery(max_requests=50, stop_on_waf=2).run(
                base_url=site.base_url, wordlist_path=words
            )
            self.assertEqual(result.waf_hits, 2)
            # 快速路径在前；两个 429 之后不再发出任何 waf-* 候选
            attempted_waf = [a for a in result.attempts if "/waf-" in a.url]
            self.assertEqual(len(attempted_waf), 2)
            self.assertGreater(result.requests, 2)

    def test_04_artifacts(self) -> None:
        with _Site() as site:
            words = Path(mkdtemp(prefix="axiom-words-")) / "words.txt"
            words.write_text("robots.txt\nmissing-page\n", encoding="utf-8")
            result = _discovery().run(base_url=site.base_url, wordlist_path=words)
            out = Path(mkdtemp(prefix="axiom-discovery-"))
            paths = write_discovery_artifacts(result, out)
            summary = json.loads(paths["summary"].read_text(encoding="utf-8"))
            self.assertEqual(summary["base_url"], site.base_url)
            self.assertGreaterEqual(summary["hits"], 1)
            self.assertTrue(summary["baseline"]["status_code"] == 200)
            all_lines = paths["all"].read_text(encoding="utf-8").strip().splitlines()
            hit_lines = paths["hits"].read_text(encoding="utf-8").strip().splitlines()
            self.assertGreater(len(all_lines), len(hit_lines))
            self.assertTrue(all(json.loads(line)["is_hit"] for line in hit_lines))


if __name__ == "__main__":
    unittest.main()

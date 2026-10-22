# -*- coding: utf-8 -*-
"""
Campaign 编排契约测试（P1-4）

覆盖：
1. 主机条目解析（host / host:port / URL）与失格输入；
2. URL + AST 任务构造、按 base path 合并、精确主机过滤；
3. 跨运行去重底账（load/record/save/known）；
4. 执行指标与 WAF/传输失败停机判定；
5. 汇总渲染（确定性）；
6. 端到端 campaign：探针 → 爬取 → JS 下载 → 任务 → 审计 → 汇总/底账。
"""

from __future__ import annotations

import json
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

_SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
if str(_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS))

import campaign  # noqa: E402
from axiom.recon.campaign import (  # noqa: E402
    CampaignLedger,
    load_host_entries,
    merge_metrics,
    parse_host_entry,
    read_detection_metrics,
    read_execution_metrics,
    render_summary,
    stop_reason,
)
from axiom.recon.tasks import (  # noqa: E402
    merge_tasks,
    prioritize_tasks,
    tasks_from_js_files,
    tasks_from_urls,
)

PROFILE_JSON = json.dumps(
    {"user_id": 1001, "username": "alice", "email": "alice@example.com", "gwid": "a1b2c3d4e5f6a7b8"}
).encode()


class _SiteHandler(BaseHTTPRequestHandler):
    request_log: list[str] = []

    def log_message(self, format, *args):  # noqa: A002
        pass

    def _send(self, status: int, body: bytes, ctype: str = "text/html; charset=utf-8") -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        type(self).request_log.append(self.path)
        parsed = urlparse(self.path)
        if parsed.path == "/":
            self._send(
                200,
                b'<html><body><a href="/search?q=hello">s</a>'
                b'<script src="/app.js"></script></body></html>',
            )
            return
        if parsed.path == "/search":
            value = parse_qs(parsed.query).get("q", [""])[0]
            self._send(200, f"<html><body>result: {value}</body></html>".encode())
            return
        if parsed.path == "/app.js":
            self._send(
                200,
                b"axios.get('/api/profile');\naxios.get('/search?q=1');\n",
                "application/javascript",
            )
            return
        if parsed.path == "/robots.txt":
            self._send(200, b"User-agent: *\nDisallow: /tmp\n", "text/plain")
            return
        if parsed.path == "/api/profile":
            self._send(200, PROFILE_JSON, "application/json")
            return
        self._send(404, b'{"error":"not found"}', "application/json")


class _BlockedHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):  # noqa: A002
        pass

    def do_GET(self) -> None:  # noqa: N802
        body = b"blocked by edge"
        self.send_response(405)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _BlockedSite:
    def __enter__(self):
        self.httpd = HTTPServer(("127.0.0.1", 0), _BlockedHandler)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=5)
        return False


class _Site:
    def __enter__(self):
        _SiteHandler.request_log = []
        self.httpd = HTTPServer(("127.0.0.1", 0), _SiteHandler)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=5)
        return False


class HostEntryContractTests(unittest.TestCase):
    def test_01_parse_forms(self) -> None:
        self.assertEqual(parse_host_entry("example.com"), ("example.com", None))
        self.assertEqual(parse_host_entry("example.com:8443"), ("example.com", 8443))
        self.assertEqual(
            parse_host_entry("https://api.example.com:9443/x?y=1"), ("api.example.com", 9443)
        )

    def test_02_invalid_forms_raise(self) -> None:
        for bad in ("", "# comment", "host:abc", "*.example.com", "[::1]:80"):
            with self.assertRaises(ValueError):
                parse_host_entry(bad)

    def test_03_load_dedupes_and_skips_bad_lines(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="axiom-hosts-")) / "hosts.txt"
        tmp.write_text(
            "# comment\nexample.com\nexample.com\nexample.com:80\nbad host\n",
            encoding="utf-8",
        )
        self.assertEqual(
            load_host_entries(tmp), [("example.com", None), ("example.com", 80)]
        )


class TaskContractTests(unittest.TestCase):
    def test_01_urls_become_tasks_with_params_and_host_filter(self) -> None:
        tasks = tasks_from_urls(
            [
                "https://h.example/search?q=hello&page=2",
                "https://h.example/search?q=other",
                "https://evil.example/search?q=1",
                "mailto:x@y.z",
            ],
            "h.example",
        )
        # Phase 1: same route merges value variants; samples are preserved.
        self.assertEqual(len(tasks), 1)
        first = tasks[0]
        self.assertEqual(first["path"], "/search?q=hello&page=2")
        self.assertEqual(first["extracted_params"], ["q", "page"])
        self.assertEqual(first["sample_values"]["q"], ["hello", "other"])
        self.assertEqual(first["sample_values"]["page"], ["2"])
        self.assertTrue(first["route_id"].startswith("route-"))
        self.assertTrue(first["parameter_ids"])

    def test_02_js_files_become_tasks(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="axiom-js-")) / "app.js"
        tmp.write_text(
            "axios.get('/api/profile');\naxios.get('/api/list?page=1');\n", encoding="utf-8"
        )
        tasks = tasks_from_js_files([tmp])
        paths = {t["path"] for t in tasks}
        self.assertIn("/api/profile", paths)
        self.assertIn("/api/list?page=1", paths)

    def test_03_static_assets_and_cache_busters_are_excluded(self) -> None:
        tasks = tasks_from_urls(
            [
                "https://h.example/images/case.png?aa=1",
                "https://h.example/static/app.css?v=2",
                "https://h.example/app.js?v=3",
                "https://h.example/list.html?v=4",
                "https://h.example/api/list?page=2",
            ],
            "h.example",
        )
        paths = [t["path"] for t in tasks]
        self.assertIn("/list.html", paths)      # 动态页面保留，但缓存参数被过滤
        self.assertIn("/api/list?page=2", paths)
        for static_path in ("case.png", "app.css", "app.js"):
            self.assertFalse(any(static_path in p for p in paths))
        list_task = next(t for t in tasks if t["path"] == "/list.html")
        self.assertEqual(list_task["extracted_params"], [])
        api_task = next(t for t in tasks if t["path"].startswith("/api/list"))
        self.assertEqual(api_task["extracted_params"], ["page"])

    def test_03b_prioritize_prefers_param_api_endpoints_over_marketing_pages(self) -> None:
        tasks = [
            {"method": "GET", "path": "/aboutus/introduction.html", "extracted_params": []},
            {"method": "GET", "path": "/", "extracted_params": []},
            {"method": "GET", "path": "/api/profile", "extracted_params": []},
            {"method": "GET", "path": "/api/list?page=1", "extracted_params": ["page"]},
        ]
        ordered = prioritize_tasks(tasks)
        self.assertEqual(ordered[0]["path"], "/api/list?page=1")
        self.assertEqual(ordered[1]["path"], "/api/profile")
        self.assertEqual(ordered[-1]["path"], "/aboutus/introduction.html")
        self.assertEqual([t["task_id"] for t in ordered], ["T-001", "T-002", "T-003", "T-004"])

    def test_04_merge_by_base_path_unions_params(self) -> None:
        url_tasks = tasks_from_urls(["https://h.example/search?q=hello"], "h.example")
        js_tasks = [
            {
                "method": "GET",
                "path": "/search?q=hello",
                "extracted_params": ["q", "lang"],
                "source_file": "app.js",
                "line": 3,
            }
        ]
        merged = merge_tasks(url_tasks, js_tasks)
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0]["path"], "/search?q=hello")
        self.assertEqual(merged[0]["extracted_params"], ["q", "lang"])
        self.assertEqual(merged[0]["task_id"], "T-001")


class LedgerContractTests(unittest.TestCase):
    def test_01_record_and_reload(self) -> None:
        path = Path(tempfile.mkdtemp(prefix="axiom-ledger-")) / "ledger.json"
        ledger = CampaignLedger.load(path)
        self.assertEqual(ledger.known_fingerprints(), [])
        ledger.record({"fingerprint": "fp:x:1", "title": "X", "verdict": "confirmed"}, "h", "r1")
        ledger.record({"fingerprint": "", "title": "skip"}, "h", "r1")
        ledger.save()

        reloaded = CampaignLedger.load(path)
        self.assertEqual(reloaded.known_fingerprints(), ["fp:x:1"])
        self.assertEqual(reloaded.fingerprints["fp:x:1"]["host"], "h")

    def test_02_corrupt_ledger_fails_loud(self) -> None:
        path = Path(tempfile.mkdtemp(prefix="axiom-ledger-")) / "ledger.json"
        path.write_text("{not json", encoding="utf-8")
        with self.assertRaises(ValueError):
            CampaignLedger.load(path)


class MetricsContractTests(unittest.TestCase):
    def _write_execution(self) -> Path:
        path = Path(tempfile.mkdtemp(prefix="axiom-exec-")) / "execution.jsonl"
        records = [
            {
                "responses": {"status_codes": [200, 403], "final_status_code": 403},
                "execution": {"runner_status": "completed"},
            },
            {
                "responses": {"status_codes": [429], "final_status_code": 429},
                "execution": {"runner_status": "completed"},
            },
            {
                "responses": {"status_codes": [200], "final_status_code": 0},
                "execution": {"runner_status": "completed"},
            },
        ]
        path.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")
        return path

    def test_01_metrics(self) -> None:
        metrics = read_execution_metrics(self._write_execution())
        self.assertEqual(metrics["tasks"], 3)
        self.assertEqual(metrics["probes"], 4)
        self.assertEqual(metrics["waf_hits"], 2)
        self.assertEqual(metrics["transport_errors"], 1)

    def test_02_stop_rules(self) -> None:
        metrics = read_execution_metrics(self._write_execution())
        self.assertEqual(stop_reason(metrics, stop_on_waf=2), "WAF_OR_RATE_LIMIT")
        self.assertIsNone(stop_reason(metrics, stop_on_waf=0, min_probes=10))
        self.assertEqual(
            stop_reason(metrics, stop_on_waf=0, min_probes=3, max_transport_error_ratio=0.2),
            "TRANSPORT_FAILURE_RATE",
        )

    def test_03_missing_file_is_zero_metrics(self) -> None:
        metrics = read_execution_metrics("/nonexistent/execution.jsonl")
        self.assertEqual(metrics["tasks"], 0)
        self.assertEqual(metrics["waf_hits"], 0)

    def test_04_detection_metrics_are_merged(self) -> None:
        path = Path(tempfile.mkdtemp(prefix="axiom-detmetrics-")) / "detection-metrics.json"
        path.write_text(
            json.dumps(
                {"probes": 7, "waf_hits": 2, "transport_errors": 1, "status_codes": {"403": 2, "200": 5}}
            ),
            encoding="utf-8",
        )
        detection = read_detection_metrics(path)
        self.assertEqual(detection["probes"], 7)
        base = {"tasks": 1, "probes": 3, "waf_hits": 0, "transport_errors": 0, "status_codes": {"200": 3}}
        merged = merge_metrics(base, detection)
        self.assertEqual(merged["probes"], 10)
        self.assertEqual(merged["waf_hits"], 2)
        self.assertEqual(merged["transport_errors"], 1)
        self.assertEqual(merged["status_codes"], {"200": 8, "403": 2})
        self.assertEqual(read_detection_metrics("/nonexistent.json")["probes"], 0)


class DetectorMetricsContractTests(unittest.TestCase):
    class _Resp:
        def __init__(self, status: int, text: str = "forbidden") -> None:
            self.status_code = status
            self.text = text
            self.headers: dict = {}
            self.raw_bytes = text.encode()
            self.latency_ms = 1.0

    class _ForbiddenTransport:
        def get(self, url: str, **kwargs):
            return DetectorMetricsContractTests._Resp(403)

        def post(self, url: str, **kwargs):
            return DetectorMetricsContractTests._Resp(403)

        def options(self, url: str, **kwargs):
            return DetectorMetricsContractTests._Resp(403)

        def request(self, method: str, url: str, **kwargs):
            return DetectorMetricsContractTests._Resp(403)

    def test_01_detector_waf_hits_are_counted(self) -> None:
        from axiom.ast.models import EndpointIR
        from axiom.brain.scope import ResearchScope
        from axiom.oracle.dispatch import DetectorDispatcher, DetectorFamily

        dispatcher = DetectorDispatcher(
            transport=self._ForbiddenTransport(),
            scope=ResearchScope(target_domain="127.0.0.1"),
            max_probes=8,
            families=[DetectorFamily.XSS],
        )
        endpoint = EndpointIR(
            method="GET", path="/search", endpoint_id="GET:/search", extracted_params=["q"]
        )
        batch = dispatcher.dispatch(endpoint, "http://127.0.0.1:1")
        self.assertGreater(batch.probes_used, 0)
        self.assertEqual(batch.waf_hits, batch.probes_used)
        self.assertEqual(batch.status_codes.get("403"), batch.probes_used)
        self.assertEqual(batch.transport_errors, 0)


class SummaryContractTests(unittest.TestCase):
    def test_01_summary_is_deterministic_and_lists_confirmed(self) -> None:
        ledger = CampaignLedger(path=Path("/tmp/ledger.json"))
        ledger.fingerprints["fp:x:1"] = {"host": "h"}
        records = [
            {
                "host": "h",
                "status": "processed",
                "live_url": "https://h",
                "url_assets": 3,
                "js_assets": 1,
                "task_count": 2,
                "metrics": {"probes": 5, "waf_hits": 0, "transport_errors": 0},
                "confirmed": 1,
                "needs_validation": 0,
                "findings": [
                    {
                        "title": "XSS on GET:/search",
                        "severity": "high",
                        "verdict": "confirmed",
                        "fingerprint": "fp:xss:1",
                    }
                ],
            }
        ]
        a = render_summary(records, ledger, authorization_id="AUTH-1", generated_at="2026-01-01T00:00:00Z")
        b = render_summary(records, ledger, authorization_id="AUTH-1", generated_at="2026-01-01T00:00:00Z")
        self.assertEqual(a, b)
        self.assertIn("| h | processed |", a)
        self.assertIn("XSS on GET:/search", a)
        self.assertIn("AUTH-1", a)


class CampaignEndToEndTests(unittest.TestCase):
    def test_01_full_campaign_on_local_fixture(self) -> None:
        with _Site() as site:
            workdir = Path(tempfile.mkdtemp(prefix="axiom-campaign-"))
            hosts = workdir / "hosts.txt"
            hosts.write_text(f"127.0.0.1:{site.port}\n", encoding="utf-8")
            wordlist = workdir / "words.txt"
            wordlist.write_text("robots.txt\nmissing-page\n", encoding="utf-8")

            code = campaign.main(
                [
                    "--hosts", str(hosts),
                    "--out-root", str(workdir / "out"),
                    "--detector-families", "xss,unauth_access",
                    "--max-probes", "30",
                    "--max-tasks-per-host", "5",
                    "--max-depth", "1",
                    "--rate-limit", "0.01",
                    "--max-concurrency", "1",
                    "--timeout", "3",
                    "--workers", "2",
                    "--stop-on-waf", "0",
                    "--discover",
                    "--wordlist", str(wordlist),
                    "--discovery-max-requests", "40",
                ]
            )
            self.assertEqual(code, 0)

            out = workdir / "out"
            summary = (out / "campaign-summary.md").read_text(encoding="utf-8")
            self.assertIn("127.0.0.1", summary)

            host_dir = out / "127.0.0.1"
            self.assertTrue((host_dir / "recon" / "probe.jsonl").is_file())
            self.assertTrue((host_dir / "recon" / "crawl.jsonl").is_file())
            self.assertTrue((host_dir / "tasks.json").is_file())
            self.assertTrue((host_dir / "js-manifest.jsonl").is_file())

            findings = json.loads((host_dir / "audit" / "findings.json").read_text(encoding="utf-8"))
            confirmed = [f for f in findings["findings"] if f.get("verdict") == "confirmed"]
            self.assertTrue(confirmed, "campaign 必须产出至少一条 CONFIRMED 发现")

            ledger = json.loads((out / "campaign-ledger.json").read_text(encoding="utf-8"))
            self.assertTrue(ledger["fingerprints"])
            self.assertIn("campaign-summary.md", {p.name for p in out.iterdir()})

            state = json.loads((out / "campaign-state.json").read_text(encoding="utf-8"))
            host_record = state["records"][0]
            self.assertEqual(host_record["status"], "processed")
            self.assertGreater(host_record["metrics"]["probes"], 0, "检测阶段请求必须计入指标")
            self.assertTrue((host_dir / "audit" / "detection-metrics.json").is_file())
            discovery = host_record.get("discovery") or {}
            self.assertGreaterEqual(discovery.get("hits", 0), 1, "内容发现应命中 robots.txt")
            self.assertTrue((host_dir / "recon" / "discovery" / "discovery-hits.jsonl").is_file())


class CampaignEdgeBlockTests(unittest.TestCase):
    def test_01_edge_blocked_host_is_not_scanned(self) -> None:
        with _BlockedSite() as site:
            workdir = Path(tempfile.mkdtemp(prefix="axiom-blocked-"))
            hosts = workdir / "hosts.txt"
            hosts.write_text(f"127.0.0.1:{site.port}\n", encoding="utf-8")
            code = campaign.main(
                [
                    "--hosts", str(hosts),
                    "--out-root", str(workdir / "out"),
                    "--detector-families", "cors",
                    "--rate-limit", "0",
                    "--max-concurrency", "1",
                    "--timeout", "3",
                    "--stop-on-waf", "0",
                ]
            )
            self.assertEqual(code, 2)
            state = json.loads(
                (workdir / "out" / "campaign-state.json").read_text(encoding="utf-8")
            )
            record = state["records"][0]
            self.assertEqual(record["status"], "edge_blocked")
            self.assertIn("EDGE_BLOCKED:405", record["reason"])
            self.assertFalse((workdir / "out" / "127.0.0.1" / "tasks.json").exists())


if __name__ == "__main__":
    unittest.main()

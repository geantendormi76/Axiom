# -*- coding: utf-8 -*-
"""
提交包叙事与提交字段骨架契约测试（P0-1 / P0-2）

断言：
1. 非越权族（xss / sqli / xxe）不得复用"跨租户越权"叙事；
2. 影响陈述不得超出 PoC 证明范围；
3. 请求方法/URL/参数/请求头体从 PoC 解析，解析失败显式留空；
4. 补证清单按族生成，凭证类请求头必须脱敏；
5. `authorization` 族保持既有叙事（历史契约不回归）。
"""

from __future__ import annotations

import unittest

from axiom.ast.models import EndpointIR
from axiom.findings.models import (
    Candidate,
    CandidateFingerprint,
    CandidateStatus,
    CanonicalFactors,
    Remediation,
    Severity,
    TraceStep,
    Verdict,
)
from axiom.reporting.models import BountySubmissionPackage
from axiom.reporting.narratives import parse_curl_poc


def _finding(
    attack_class: str,
    *,
    path: str = "/search",
    method: str = "GET",
    evidence_refs: list[str] | None = None,
    signal: str = "signal",
    poc_code: str = "",
):
    factors = CanonicalFactors(
        attack_class=attack_class,
        boundary="input_handling",
        sink_component=f"{method}:{path}",
        missing_control="missing_input_sanitization",
    )
    candidate = Candidate(
        fingerprint=CandidateFingerprint.from_factors(factors),
        title=f"{attack_class.upper()} on {method}:{path}",
        description="detector confirmed",
        claimed_root_cause="untrusted input reaches sink",
        endpoint_refs=[f"{method}:{path}"],
        evidence_refs=evidence_refs or [],
        trace=[
            TraceStep(
                step_type="sink",
                file_path="app.js",
                line=1,
                scope="handler",
                description=f"{attack_class} detector signal ({signal})",
            )
        ],
        status=CandidateStatus.VALIDATING,
    )
    finding = candidate.to_finding_record(
        run_id="RUN-TEST",
        verdict=Verdict.CONFIRMED,
        severity=Severity.HIGH,
        poc_code=poc_code,
    )
    finding.remediation = Remediation(summary="fix", guidance="encode output")
    return finding


def _compose(finding, method: str = "GET", path: str = "/search", scope: str = "www.ikuai8.com"):
    endpoint = EndpointIR(method=method, path=path, endpoint_id=f"{method}:{path}")
    return BountySubmissionPackage.compose_from_finding(
        finding=finding, endpoint=endpoint, target_scope=scope
    )


class NarrativeContractTests(unittest.TestCase):
    def test_01_xss_narrative_is_reflection_specific(self) -> None:
        poc = "curl -s -i -X GET 'https://www.ikuai8.com/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E'"
        finding = _finding(
            "xss",
            evidence_refs=[
                "DETECTOR:xss:q:mutation_xss",
                "CONFIDENCE:high:1.00",
                "VECTOR:<script>alert(1)</script>",
            ],
            signal="mutation_xss",
            poc_code=poc,
        )
        pkg = _compose(finding)

        joined = "\n".join(pkg.step_by_step_poc)
        self.assertIn("无需认证", joined)
        self.assertNotIn("Login or obtain credentials", joined)
        self.assertNotIn("bypassing authorization checks", joined)
        self.assertIn("同源上下文", pkg.security_impact)
        self.assertNotIn("victim confidential data", pkg.security_impact)
        self.assertIn("未编码", pkg.security_impact)

        self.assertEqual(pkg.request_method, "GET")
        self.assertEqual(pkg.request_url, "https://www.ikuai8.com/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E")
        self.assertEqual(pkg.injection_param, "q")

        md = pkg.render_markdown()
        self.assertIn("## 提交字段（人工填报）", md)
        self.assertIn("https://www.ikuai8.com/search", md)
        self.assertIn("`q`", md)
        self.assertIn("## 人工补证清单", md)
        self.assertIn("归属证明", md)
        self.assertIn("浏览器渲染截图", md)
        self.assertIn("未认证远程攻击者", md)

    def test_02_sqli_time_narrative_mentions_latency(self) -> None:
        finding = _finding(
            "sqli",
            path="/api/list",
            evidence_refs=["DETECTOR:sqli:id:time"],
            signal="time",
            poc_code="curl -s -i -X GET 'https://www.ikuai8.com/api/list?id=1'",
        )
        pkg = _compose(finding, path="/api/list")
        joined = "\n".join(pkg.step_by_step_poc)
        self.assertIn("无需认证", joined)
        self.assertIn("延时", joined + pkg.security_impact)
        self.assertNotIn("跨租户", pkg.security_impact)
        self.assertIn("SQL 注入证据截图", "\n".join(pkg.screenshot_checklist))

    def test_03_xxe_narrative_keeps_raw_body_reference(self) -> None:
        finding = _finding(
            "xxe",
            path="/xml",
            method="POST",
            evidence_refs=["DETECTOR:xxe::in_band_file_read"],
            signal="in_band_file_read",
            poc_code="curl -s -i -X POST 'https://www.ikuai8.com/xml' --data-binary @payload.xml",
        )
        pkg = _compose(finding, method="POST", path="/xml")
        self.assertEqual(pkg.request_method, "POST")
        self.assertIn("payload.xml", pkg.request_body)
        joined = "\n".join(pkg.step_by_step_poc)
        self.assertIn("原始 XML", joined)
        self.assertIn("本地文件", pkg.security_impact)
        self.assertIn("XXE 证据截图", "\n".join(pkg.screenshot_checklist))

    def test_04_authorization_narrative_is_unchanged(self) -> None:
        finding = _finding(
            "authorization",
            path="/api/orders/1",
            poc_code="curl -s -i -X GET 'https://www.ikuai8.com/api/orders/1'",
        )
        pkg = _compose(finding, path="/api/orders/1")
        joined = "\n".join(pkg.step_by_step_poc)
        self.assertIn("bypassing authorization checks", joined)
        self.assertIn("confidential data is returned", joined)
        md = pkg.render_markdown()
        self.assertIn("External / Cross-Tenant", md)
        self.assertIn("Victim Resource Owner", md)

    def test_05_sensitive_request_headers_are_redacted(self) -> None:
        finding = _finding(
            "xss",
            evidence_refs=["DETECTOR:xss:q:mutation_xss", "VECTOR:<b>x</b>"],
            poc_code=(
                "curl -s -i -X GET 'https://www.ikuai8.com/search?q=1' "
                "-H 'Cookie: session=secret123' -H 'Accept: text/html'"
            ),
        )
        pkg = _compose(finding)
        # 结构化"请求头"字段是派生视图 -> 必须脱敏；
        # PoC 是逐字证据 -> 保留原文，但必须给出人工脱敏提示。
        self.assertEqual(pkg.request_headers["Cookie"], "session=secret123")
        md = pkg.render_markdown()
        self.assertIn("Cookie: <REDACTED>", md)
        self.assertIn("逐字证据", md)
        self.assertIn("请人工确认其中是否含真实凭据", md)


class CurlParseContractTests(unittest.TestCase):
    def test_01_parse_method_url_headers_body(self) -> None:
        facts = parse_curl_poc(
            "curl -s -i -X POST 'https://h.example/api?x=1' "
            "-H 'Content-Type: application/xml' -H 'X-Test: 1' --data-binary '<a/>'"
        )
        self.assertEqual(facts.method, "POST")
        self.assertEqual(facts.url, "https://h.example/api?x=1")
        self.assertEqual(facts.headers, {"Content-Type": "application/xml", "X-Test": "1"})
        self.assertEqual(facts.body, "<a/>")

    def test_02_parse_missing_values_stays_empty(self) -> None:
        self.assertEqual(parse_curl_poc(""), parse_curl_poc(None))
        facts = parse_curl_poc("curl -s https://h.example/")
        self.assertEqual(facts.method, "GET")
        self.assertEqual(facts.url, "https://h.example/")
        self.assertEqual(facts.body, "")


if __name__ == "__main__":
    unittest.main()

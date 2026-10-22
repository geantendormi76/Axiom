# -*- coding: utf-8 -*-
"""
A13: Aimy-Skill v3.5 Quantitative Acceptance Suite (10-endpoint lab)
100% 对标 Aimy 官方 lab_audit.py。
通过 Axiom 真实的 HttpTransport (驱动底层 POSIX curl 进程) 物理发包验证全部 10 大黄金端点：
  - 8 个正向漏洞端点 (True Positives, TP) 必须 100% 检出
  - 2 个反向良性端点 (True Negatives, TN) 必须 100% 零误报
"""
import unittest

from axiom.oracle.detectors.sql_injection import check as _sql_check_ref  # noqa: F401
from fixtures.aimy_lab_server import AimyLabServer
from axiom.brain.scope import ResearchScope
from axiom.tools.transport import HttpTransport
from fixtures.capability_fixture import capability_context

from axiom.oracle.detectors import (
    cmdi_detector,
    lfi_scanner,
    nosqli_detector,
    sql_injection,
    ssti_detector,
    xss_detector,
)


class TestAimyA13LabVerification(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.scope = ResearchScope(target_domain="127.0.0.1")
        cls.transport = HttpTransport(scope=cls.scope, default_timeout=5, skill_context=capability_context())
        cls.lab = AimyLabServer()
        cls.base_url = cls.lab.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.lab.stop()

    def test_01_sqli_error_golden(self) -> None:
        """[lab-01] /sqli_error -> sql_injection.check 必须成功检出报错注入 (TP)"""
        url = f"{self.base_url}/sqli_error"
        res = sql_injection.check(url, "id", sess=self.transport, timeout=5)
        self.assertTrue(res.get("vulnerable"), "sqli_error 必须被检出")

    def test_02_sqli_bool_golden(self) -> None:
        """[lab-02] /sqli_bool -> sql_injection.check 必须成功检出布尔盲注 (TP)"""
        url = f"{self.base_url}/sqli_bool"
        res = sql_injection.check(url, "id", sess=self.transport, timeout=5)
        self.assertTrue(res.get("vulnerable"), "sqli_bool 必须被检出")

    def test_03_sqli_union_golden(self) -> None:
        """[lab-03] /sqli_union -> sql_injection.check 必须成功检出联合查询注入 (TP)"""
        url = f"{self.base_url}/sqli_union"
        res = sql_injection.check(url, "id", sess=self.transport, timeout=5)
        self.assertTrue(res.get("vulnerable"), "sqli_union 必须被检出")

    def test_04_xss_reflect_golden(self) -> None:
        """[lab-04] /xss_reflect -> xss_detector.check 必须成功检出反射型 XSS (TP)"""
        url = f"{self.base_url}/xss_reflect"
        res = xss_detector.check(url, "q", sess=self.transport, timeout=5)
        self.assertTrue(res.get("vulnerable"), "xss_reflect 必须被检出")

    def test_05_cmdi_golden(self) -> None:
        """[lab-05] /cmdi -> cmdi_detector.check 必须成功检出系统命令注入 (TP)"""
        url = f"{self.base_url}/cmdi"
        res = cmdi_detector.check(url, "cmd", sess=self.transport, timeout=5)
        self.assertTrue(res.get("vulnerable"), "cmdi 必须被检出")

    def test_06_ssti_golden(self) -> None:
        """[lab-06] /ssti -> ssti_detector.check 必须成功检出服务端模板注入 (TP)"""
        url = f"{self.base_url}/ssti"
        res = ssti_detector.check(url, "name", sess=self.transport, timeout=5)
        self.assertTrue(res.get("vulnerable"), "ssti 必须被检出")

    def test_07_lfi_golden(self) -> None:
        """[lab-07] /lfi -> lfi_scanner.check 必须成功检出本地文件包含 (TP)"""
        url = f"{self.base_url}/lfi"
        res = lfi_scanner.check(url, "file", sess=self.transport, timeout=5)
        self.assertTrue(res.get("vulnerable"), "lfi 必须被检出")

    def test_08_nosql_golden(self) -> None:
        """[lab-08] /nosql -> nosqli_detector.check 必须成功检出 NoSQL 注入 (TP)"""
        url = f"{self.base_url}/nosql"
        res = nosqli_detector.check(url, "id", sess=self.transport, timeout=5)
        self.assertTrue(res.get("vulnerable"), "nosql 必须被检出")

    def test_09_clean_sqli_negative_control(self) -> None:
        """[lab-09] /clean_sqli -> sql_injection.check 必须保持零误报 (TN)"""
        url = f"{self.base_url}/clean_sqli"
        res = sql_injection.check(url, "q", sess=self.transport, timeout=5)
        self.assertFalse(res.get("vulnerable"), "clean_sqli 严禁误报注入")

    def test_10_clean_xss_negative_control(self) -> None:
        """[lab-10] /clean_xss -> xss_detector.check 必须保持零误报 (TN)"""
        url = f"{self.base_url}/clean_xss"
        res = xss_detector.check(url, "q", sess=self.transport, timeout=5)
        self.assertFalse(res.get("vulnerable"), "clean_xss 严禁误报 XSS")

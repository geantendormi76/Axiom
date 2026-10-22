# -*- coding: utf-8 -*-
"""Axiom oracle.detectors: Aimy 核心研究检测算法的高保真迁移集合。

仅产出 research result / candidate interpretation, 不直接对接 PromotionGate /
CONFIRMED / BountyEligibilityGate。
"""
from __future__ import annotations

from axiom.oracle.detectors.cmdi_detector import check as cmdi_check
from axiom.oracle.detectors.sqli_oob import check as sqli_oob_check
from axiom.oracle.detectors.sql_injection import check as sqli_check
from axiom.oracle.detectors.xss_detector import check as xss_check
from axiom.oracle.detectors.nosqli_detector import check as nosqli_check
from axiom.oracle.detectors.ssti_detector import check as ssti_check
from axiom.oracle.detectors.deserialization_detector import check as deser_check
from axiom.oracle.detectors.lfi_scanner import check as lfi_check
from axiom.oracle.detectors.cors_scanner import check as cors_check
from axiom.oracle.detectors.ssrf_detector import check as ssrf_check
from axiom.oracle.detectors.xxe_detector import check as xxe_check

__all__ = [
    "cmdi_check",
    "sqli_oob_check",
    "sqli_check",
    "xss_check",
    "nosqli_check",
    "ssti_check",
    "deser_check",
    "lfi_check",
    "cors_check",
    "ssrf_check",
    "xxe_check",
]

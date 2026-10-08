# -*- coding: utf-8 -*-
"""Axiom oracle.detectors: Aimy 核心研究检测算法的高保真迁移集合。

仅产出 research result / candidate interpretation, 不直接对接 PromotionGate /
CONFIRMED / BountyEligibilityGate。
"""
from __future__ import annotations

from axiom.oracle.detectors.cmdi_detector import check as cmdi_check
from axiom.oracle.detectors.sql_injection import check as sqli_check
from axiom.oracle.detectors.xss_detector import check as xss_check

__all__ = ["cmdi_check", "sqli_check", "xss_check"]

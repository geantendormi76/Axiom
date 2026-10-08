# -*- coding: utf-8 -*-
"""
Axiom False Positive Filter (响应误报清洗与证据质量过滤器)
Aimy ``tools.false_positive_filter`` 的高保真迁移。纯内存无副作用过滤逻辑 (CLASS B)，
不发起任何网络 I/O，不调用 socket/subprocess，零外部副作用。
适配边界 (CONTRACTED_ADAPTATION):
  * 消除对 Aimy 外部 engine.config 的硬编码依赖，通过 FilterThresholds 注入规范阈值
  * tools.response_profiler.ResponseProfiler -> axiom.oracle.detectors._response_profiler.ResponseProfiler
  * tools.log_utils.get_logger -> axiom.utils.logging.get_logger
不变量: NOISE_KEYWORDS / ERROR_PAGE_PATTERNS / 评分与证据量核验算法 / 过滤器原因生成全部保持与 Aimy 一致。
"""
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from axiom.oracle.detectors._response_profiler import ResponseProfiler
from axiom.utils.logging import get_logger

logger = get_logger("false_positive_filter")


@dataclass(frozen=True)
class FilterThresholds:
    min_confidence: float = 0.5
    min_evidence: int = 2
    min_response_bytes: int = 50
    noise_keyword_hits: int = 2
    stale_seconds: float = 86400.0


DEFAULT_THRESHOLDS = FilterThresholds()

NOISE_KEYWORDS = [
    "test", "example", "demo", "sample", "placeholder",
    "coming soon", "under construction", "default",
    "nginx default", "welcome to", "index of",
    "403 forbidden", "404 not found", "500 internal server error",
    "access denied", "access forbidden",
]

ERROR_PAGE_PATTERNS = [
    r"<title>404 Not Found</title>",
    r"<title>403 Forbidden</title>",
    r"<title>500 Internal Server Error</title>",
    r"<title>Service Unavailable</title>",
    r"<!--\s*404|404\s*-->",
    r"Page not found",
    r"The requested URL was not found",
    r"Object not found",
    r"Error 404",
    r"Error 500",
    r"Apache.*Server at",
    r"cgi-bin",
]


class FalsePositiveFilter:
    def __init__(self, profiler: Optional[ResponseProfiler] = None,
                 thresholds: Optional[FilterThresholds] = None) -> None:
        self.profiler = profiler
        self._thresholds = thresholds or DEFAULT_THRESHOLDS
        self._min_confidence_threshold = self._thresholds.min_confidence
        self._min_evidence_count = self._thresholds.min_evidence

    def set_threshold(self, min_confidence: Optional[float] = None,
                      min_evidence: Optional[int] = None) -> None:
        if min_confidence is not None:
            self._min_confidence_threshold = min_confidence
        if min_evidence is not None:
            self._min_evidence_count = min_evidence

    def filter(self, results: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        filtered = []
        for r in results:
            if not r.get("vulnerable"):
                r["filtered"] = False
                filtered.append(r)
                continue
            if self._is_false_positive(r):
                r["filtered"] = True
                r["filter_reason"] = self._get_filter_reason(r)
                continue
            r["filtered"] = False
            filtered.append(r)
        return filtered

    def filter_single(self, result: Dict[str, Any]) -> Dict[str, Any]:
        if not result.get("vulnerable"):
            result["filtered"] = False
            return result
        if self._is_false_positive(result):
            result["filtered"] = True
            result["filter_reason"] = self._get_filter_reason(result)
            result["vulnerable"] = False
        else:
            result["filtered"] = False
        return result

    def _is_false_positive(self, result: Dict[str, Any]) -> bool:
        reasons = self._check_all(result)
        if len(reasons) >= 2:
            return True
        if "error_page" in reasons:
            return True
        if "low_confidence" in reasons:
            return True
        if "insufficient_evidence" in reasons:
            return True
        if "noise_keywords" in reasons:
            return True
        if "stale_data" in reasons:
            return True
        return False

    def _get_filter_reason(self, result: Dict[str, Any]) -> str:
        reasons = self._check_all(result)
        return "; ".join(reasons) if reasons else "unknown"

    def _check_all(self, result: Dict[str, Any]) -> List[str]:
        reasons = []
        if self._check_low_confidence(result):
            reasons.append("low_confidence")
        if self._check_insufficient_evidence(result):
            reasons.append("insufficient_evidence")
        if self._check_error_page(result):
            reasons.append("error_page")
        if self._check_noise_keywords(result):
            reasons.append("noise_keywords")
        if self._check_stale_data(result):
            reasons.append("stale_data")
        return reasons

    def _check_low_confidence(self, result: Dict[str, Any]) -> bool:
        score = result.get("confidence_score", 0)
        if isinstance(score, str):
            try:
                score = float(score)
            except (ValueError, TypeError):
                score = 0
        return float(score) < self._min_confidence_threshold

    def _check_insufficient_evidence(self, result: Dict[str, Any]) -> bool:
        evidence = result.get("evidence", [])
        if not isinstance(evidence, list):
            return True
        return len(evidence) < self._min_evidence_count

    def _check_error_page(self, result: Dict[str, Any]) -> bool:
        response_text = ""
        if "response_text" in result:
            response_text = str(result.get("response_text") or "")
        elif "raw_response" in result:
            raw = result.get("raw_response", {})
            if isinstance(raw, dict):
                response_text = str(raw.get("text") or raw.get("body") or "")
        if not response_text:
            return False
        for pat in ERROR_PAGE_PATTERNS:
            if re.search(pat, response_text, re.IGNORECASE):
                return True
        if len(response_text) < self._thresholds.min_response_bytes:
            return True
        return False

    def _check_noise_keywords(self, result: Dict[str, Any]) -> bool:
        response_text = ""
        if "response_text" in result:
            response_text = str(result.get("response_text") or "")
        elif "raw_response" in result:
            raw = result.get("raw_response", {})
            if isinstance(raw, dict):
                response_text = str(raw.get("text") or raw.get("body") or "")
        if not response_text:
            return False
        text_lower = response_text.lower()
        noise_count = sum(1 for kw in NOISE_KEYWORDS if kw in text_lower)
        return noise_count >= self._thresholds.noise_keyword_hits

    def _check_stale_data(self, result: Dict[str, Any]) -> bool:
        timestamp = result.get("timestamp", 0)
        if not timestamp:
            return False
        import time
        return (time.time() - float(timestamp)) > self._thresholds.stale_seconds


def filter_results(results: List[Dict[str, Any]], min_confidence: float = 0.5,
                   min_evidence: int = 2) -> List[Dict[str, Any]]:
    fpf = FalsePositiveFilter()
    fpf.set_threshold(min_confidence, min_evidence)
    return fpf.filter(results)


def filter_single_result(result: Dict[str, Any], min_confidence: float = 0.5,
                         min_evidence: int = 2) -> Dict[str, Any]:
    fpf = FalsePositiveFilter()
    fpf.set_threshold(min_confidence, min_evidence)
    return fpf.filter_single(result)

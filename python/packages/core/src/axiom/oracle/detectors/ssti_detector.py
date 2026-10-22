# -*- coding: utf-8 -*-
"""
Axiom SSTI Detector (服务端模板注入检测算子)

Aimy ``tools.ssti_detector.check`` 的高保真迁移 -- 纯检测算法迁入。
检测算法是纯逻辑 (payload + 响应指示符/引擎指纹/响应时间的判定), 物理网络 I/O
只是外围输入来源 -- 通过注入的 ``sess`` (Axiom canonical HttpTransport 会话) 完成。
模块内部不裸用 requests、不开 socket、不 spawn 进程、不驱动浏览器、不拥有任何
OOB 监听器或并发 fan-out。

适配边界 (CONTRACTED_ADAPTATION):
  * ``tools.payload_engine.generate("ssti", ...)`` ->
    ``axiom.oracle.detectors._ssti_payloads`` (确定性 payload 快照; Aimy 真实
    payload 的冻结副本; 检测规则/阈值/排序不变)
  * ``tools.http_client.build_url`` -> 本地 ``build_url`` (等价实现, 纯函数)
  * ``tools.verification_oracle.ConfidenceVoter`` -> 本地确定性评分 (见下)
  * ``tools.log_utils.get_logger`` -> ``axiom.utils.logging.get_logger``
  * ``tools.settings.settings.verify_ssl`` -> 仅建默认 sess 时取 False (未使用)
  * ``requests.Timeout`` -> 本地 ``_Timeout`` 哨兵

OOB / Self-Promotion 完全切掉 (A4 统一边界):
  * 无 ``confirmed`` 自声明: 本模块最高只产出 ``confidence`` in {high, medium,
    low} (确定性评分), 绝不自我声明 ``confirmed``。``Verdict.CONFIRMED`` 仍由
    ``PromotionGate.promote()`` 独占。

不变量: 检测规则 / matcher 条件 / 阈值 / 排序 / 默认参数 / 异常语义全部保持与
Aimy 一致; 不引入新 heuristic, 不引入新 false-positive 规则。
物理出口唯一: ``HttpTransport.request(...) -> ToolRequest -> CurlToolAdapter``。
"""
from __future__ import annotations

import re
import statistics
import time
from typing import Dict, Optional

from axiom.utils.logging import get_logger


class _Timeout(Exception):
    """Fallback network-timeout sentinel when requests is unavailable."""


# 传输层超时哨兵：Axiom 只通过注入的 sess 出网，不依赖 requests。
_TIMEOUT = _Timeout


class _NoOpSession:
    """Minimal placeholder used only when sess is None and requests is absent.

    Axiom 生产环境应注入真实传输层会话; 此占位对象仅保证模块在无 requests 时
    仍可导入, 且 ``sess=None`` 时 fail closed (不建真实 Session, 不开网络)。
    """

    verify = False

    def get(self, url, timeout=None, **kwargs):
        raise RuntimeError("no network transport bound: inject a sess")


from axiom.oracle.detectors._ssti_payloads import (  # noqa: E402
    generate_ssti_detect,
    generate_ssti_blind,
)

logger = get_logger("ssti_detector")

TEMPLATE_ENGINE_FINGERPRINTS = {
    "jinja2": [r"\{\{999999\*999999\}\}", r"\{\{config\}\}"],
    "twig": [r"\{\{999999\*999999\}\}", r"\$\{999999\*999999\}"],
    "freemarker": [r"\$\{999999\*999999\}"],
    "velocity": [r"\$\{999999\*999999\}"],
    "smarty": [r"\{999999\*999999\}"],
    "handlebars": [r"\{\{999999\*999999\}\}"],
    "mustache": [r"\{\{999999\*999999\}\}"],
    "mako": [r"\$\{999999\*999999\}"],
    "tornado": [r"\{\{999999\*999999\}\}"],
    "django": [r"\{\{999999\*999999\}\}"],
    "angular": [r"\{\{999999\*999999\}\}"],
}


def build_url(base_url: str, param: str, value: str) -> str:
    """Aimy tools.http_client.build_url 的等价实现 (纯函数, 无 I/O)。"""
    import urllib.parse
    parsed = urllib.parse.urlparse(base_url)
    query = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
    query[param] = [value]
    new_query = urllib.parse.urlencode(query, doseq=True)
    return urllib.parse.ParseResult(
        parsed.scheme, parsed.netloc, parsed.path,
        parsed.params, new_query, parsed.fragment,
    ).geturl()


def _deterministic_confidence(hits: int) -> Dict:
    """Aimy ConfidenceVoter 的确定性等价 ( capped at high / 0.95, never confirmed)。"""
    score = round(min(0.95, 0.5 + 0.15 * min(hits, 3)), 2)
    return {"confidence_score": score, "confidence": "high" if hits >= 2 else "medium"}


CLEAN_VALUE = "axiom_clean_probe"


def _neutralized(text: str, payload: str) -> str:
    """删掉被回显的 payload 后再比较：纯反射不构成服务端差异。"""
    import html
    import urllib.parse

    # 先反转义再抹除：页面回显常把 `'` 编成 `&#x27;`，不反转义就抹不掉。
    stripped = html.unescape(text or "")
    for variant in (payload, urllib.parse.quote_plus(payload), urllib.parse.quote(payload)):
        if variant:
            stripped = stripped.replace(variant, "")
    return stripped


def _measure_baseline(url, param, sess, timeout):
    samples = []
    for _ in range(3):
        try:
            start = time.time()
            sess.get(build_url(url, param, "NOMINAL_TEST"), timeout=timeout)
            samples.append(time.time() - start)
        except Exception:
            pass
    if not samples:
        return 0.3
    return statistics.median(samples) if len(samples) >= 3 else sum(samples) / len(samples)


def check(url: str, param: str, sess: Optional[object] = None,
          timeout: float = 10.0, waf_name: Optional[str] = None) -> dict:
    """SSTI 检测入口 (canonical HttpTransport 注入点)。

    ``sess`` 缺省为 ``None`` 时 fail closed (_NoOpSession, 不建真实 Session)。
    物理出口唯一: ``sess.get(...)`` -> HttpTransport.request -> CurlToolAdapter。

    返回研究信号字典 (research signal / candidate 层级), 不含任何 canonical
    finding/promotion 字段, 不自我声明 confirmed。
    """
    if sess is None:
        # CONTRACTED_ADAPTATION: 删除 Aimy 的真实 requests.Session() fallback。
        sess = _NoOpSession()

    result = {"vulnerable": False, "engine": None, "evidence": [], "payload": None,
              "rce_available": False, "confidence": "low", "confidence_score": 0.0,
              "confidence_votes": [], "baseline": "unavailable"}
    hits = 0

    # 基线：干净值响应。指标只有"注入响应出现、基线不出现"才算证据；
    # 基线拿不到时 fail-closed（不把"没有基线"当成命中）。
    try:
        r_base = sess.get(build_url(url, param, CLEAN_VALUE), timeout=timeout)
        baseline_text = getattr(r_base, "text", "") or ""
        result["baseline"] = "ok"
    except Exception as e:
        logger.debug("ssti baseline: %s", e)
        return result

    context = "numeric" if param.lower() in ("id", "uid", "pid", "page") else "string"

    # detect axis
    detect_hits = 0
    seeds = generate_ssti_detect(waf_name)
    for entry in seeds:
        payload = entry["payload"]
        indicator = entry["indicator"]
        try:
            r = sess.get(build_url(url, param, payload), timeout=timeout)
            # 反射防护：payload 被原样回显时，`indicator` 出现在响应里只是回显。
            if (
                indicator in r.text
                and indicator not in baseline_text
                and payload not in r.text
            ):
                detect_hits += 1
                result["evidence"].append("ssti: %s => %s" % (payload[:25], indicator))
                result["payload"] = payload
                for engine, patterns in TEMPLATE_ENGINE_FINGERPRINTS.items():
                    for pat in patterns:
                        if re.search(pat, r.text):
                            result["engine"] = engine
                            break
        except Exception as e:
            logger.debug("ssti payload %s: %s", payload[:20], e)

    if not result.get("evidence") and context == "string":
        alt_pairs = [
            ('{{"a".toUpperCase()}}', "A", "javascript"),
            ('{{"a".upper()}}', "A", "python"),
            ('${"a".toUpperCase()}', "A", "java"),
            ('#{7+7}', "14", "java"),
        ]
        for payload, indicator, engine_hint in alt_pairs:
            try:
                r = sess.get(build_url(url, param, payload), timeout=timeout)
                if (
                    indicator in r.text
                    and indicator not in baseline_text
                    and payload not in r.text
                ):
                    detect_hits += 1
                    result["evidence"].append("ssti: %s => %s (engine=%s)" % (
                        payload[:25], indicator, engine_hint))
                    result["payload"] = payload
                    result["engine"] = engine_hint
                    break
            except Exception as e:
                logger.debug("ssti alt %s: %s", payload[:20], e)

    if detect_hits >= 2:
        hits += detect_hits
        result["vulnerable"] = True
    elif detect_hits == 1:
        hits += detect_hits
        result["vulnerable"] = True

    if not result["vulnerable"]:
        # boolean blind
        true_payloads = ["{{'a'.startswith('a')}}", "${'a'.startsWith('a')}", "#{7==7}"]
        false_payloads = ["{{'a'.startswith('b')}}", "${'a'.startsWith('b')}", "#{7==8}"]
        for tp, fp in zip(true_payloads, false_payloads):
            try:
                r_true = sess.get(build_url(url, param, tp), timeout=timeout)
                r_false = sess.get(build_url(url, param, fp), timeout=timeout)
                # 去掉被回显的 payload 后仍不同，才算服务端布尔差异。
                if (
                    _neutralized(r_true.text, tp) != _neutralized(r_false.text, fp)
                    and len(r_true.text) > 50
                ):
                    result["vulnerable"] = True
                    result["evidence"].append("ssti: boolean blind (true!=false)")
                    result["payload"] = tp
                    result["engine"] = "detected_boolean"
                    hits += 1
                    break
            except Exception as e:
                logger.debug("ssti boolean blind: %s", e)

    if not result["vulnerable"]:
        # time-based
        baseline = _measure_baseline(url, param, sess, timeout)
        if baseline < timeout * 0.8:
            threshold = max(2.0, baseline * 1.5 + 1.5)
            time_payloads = [
                "{{ ''.__class__.__mro__[1].__subclasses__() and sleep(3) }}",
                "{% if 1==1 %}{% endif %}",
            ]
            for payload in time_payloads:
                try:
                    start = time.time()
                    sess.get(build_url(url, param, payload), timeout=timeout + 3)
                    elapsed = time.time() - start
                    if elapsed >= threshold:
                        result["evidence"].append("ssti: time-based anomaly detected")
                        result["payload"] = payload
                        hits += 1
                        result["vulnerable"] = True
                        break
                except _Timeout:
                    hits += 1
                    result["evidence"].append("ssti: timeout anomaly detected")
                    result["vulnerable"] = True
                    break
                except Exception:
                    continue

    if result["vulnerable"]:
        # blind axis -> rce_available
        blind_seeds = generate_ssti_blind(waf_name)
        for entry in blind_seeds:
            payload = entry["payload"]
            indicator = entry["indicator"]
            try:
                r = sess.get(build_url(url, param, payload), timeout=timeout)
                if indicator in r.text:
                    result["rce_available"] = True
                    result["evidence"].append("ssti rce: %s" % payload[:30])
                    hits += 1
                    break
            except Exception as e:
                logger.debug("ssti blind %s: %s", payload[:20], e)

    if result["vulnerable"]:
        conf = _deterministic_confidence(hits)
        result["confidence"] = conf["confidence"]
        result["confidence_score"] = conf["confidence_score"]
        result["confidence_votes"] = ["ssti_hits:%d" % hits]
    else:
        result["confidence_score"] = 0.0
        result["confidence_votes"] = []

    return result

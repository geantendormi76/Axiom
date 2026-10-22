# -*- coding: utf-8 -*-
"""
Axiom CMDi Detector (命令注入检测算子)

Aimy ``tools.cmdi_detector.check`` 的高保真迁移 -- 仅迁入**非 OOB** 核心。
检测算法是纯逻辑 (payload + 响应文本/指示符/响应时间的判定), 物理网络 I/O 只是
外围输入来源 -- 通过注入的 ``sess`` (Axiom canonical HttpTransport 会话) 完成。
模块内部不裸用 requests、不开 socket、不 spawn 进程、不驱动浏览器、不拥有任何
OOB 监听器或并发 fan-out。

适配边界 (CONTRACTED_ADAPTATION):
  * ``tools.payload_engine.generate("cmdi", ...)`` ->
    ``axiom.oracle.detectors._cmdi_payloads`` (确定性 payload 快照; Aimy 真实
    payload 的冻结副本; 检测规则/阈值/排序不变)
  * ``tools.http_client.build_url`` -> 本地 ``build_url`` (等价实现, 纯函数)
  * ``tools.response_profiler`` / ``tools.waf_bypass`` -> 已弃用 (Aimy cmdi 未引用)
  * ``tools.log_utils.get_logger`` -> ``axiom.utils.logging.get_logger``
  * ``tools.settings.settings.verify_ssl`` -> 仅建默认 sess 时取 False (未使用)
  * ``tools.verification_oracle.ConfidenceVoter`` -> 本地确定性评分 (见下)

OOB / Self-Promotion 完全切掉 (A4-NEXT2 DECISION=DEFERRED):
  * ``_OobServer`` / raw UDP / ``threading.Thread`` / callback correlation ->
    整模块删除, 静态消失 (不保留 dead import / lazy import / fallback)
  * ``vote_oob_callback(True) == 0.95`` 的 promotion 语义 -> 删除
  * ``confidence -> confirmed`` shortcut -> 删除: 本模块最高只产出
    ``confidence`` in {high, medium, low} (对应 Axiom ``Confidence`` enum 的
    candidate/research signal 层级), 绝不自我声明 ``confirmed``。
    ``Verdict.CONFIRMED`` 仍由 ``PromotionGate.promote()`` 独占。

不变量: 检测规则 / matcher 条件 / 阈值 / 排序 / 默认参数 / 异常语义全部保持与
Aimy 非 OOB HTTP 路径一致; 不引入新 heuristic, 不引入新 false-positive 规则。
物理出口唯一: ``HttpTransport.request(...) -> ToolRequest -> CurlToolAdapter``。
"""
from __future__ import annotations

import re
import statistics
import time
import urllib.parse
from typing import Optional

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

    def get(self, url, timeout=None):
        raise RuntimeError("no network transport bound: inject a sess")

    def post(self, url, data=None, timeout=None):
        raise RuntimeError("no network transport bound: inject a sess")


from axiom.oracle.detectors._cmdi_payloads import (  # noqa: E402
    generate_cmdi_output,
    generate_cmdi_time,
)

logger = get_logger("cmdi_detector")

CLEAN_VALUE = "CMDI_NOMINAL_000"


def build_url(base_url: str, param: str, value: str) -> str:
    """Aimy tools.http_client.build_url 的等价实现 (纯函数, 无 I/O)。"""
    parsed = urllib.parse.urlparse(base_url)
    query = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
    query[param] = [value]
    new_query = urllib.parse.urlencode(query, doseq=True)
    return urllib.parse.ParseResult(
        parsed.scheme,
        parsed.netloc,
        parsed.path,
        parsed.params,
        new_query,
        parsed.fragment,
    ).geturl()


OUTPUT_INDICATORS = [
    (r"uid=\d+\([\w]+\)", "id_output"),
    (r"gid=\d+\([\w]+\)", "id_output"),
    (r"groups?=\d+\([\w]+\)", "id_output"),
    (r"Microsoft Windows", "os"),
    (r"NT AUTHORITY", "os"),
    (r"root:[^:]+:\d+:\d+", "passwd"),
    (r"www-data", "user"),
    (r"bin/bash", "shell"),
    (r"bin/sh", "shell"),
    (r"cmd\.exe", "os"),
    (r"command not found", "exec_error"),
    (r"is not recognized", "exec_error"),
    (r"\d+ bytes from", "network"),
    (r"time[<=]\d+", "network"),
    (r"PING |ping statistics", "network"),
    (r"Linux", "os"),
    (r"DIR |dir.*Volume", "directory"),
    (r"total \d+", "directory"),
    (r"drwxr|xr-x", "directory"),
    (r"Name\s+---", "windows_process"),
    (r"TotalVirtualMemorySize", "windows_wmic"),
    (r"FreePhysicalMemory", "windows_wmic"),
    (r"ProcessorId", "windows_wmic"),
    (r"HostName|Domain|UserName", "windows_env"),
    (r"nt authority\\", "windows_whoami"),
    (r"^[a-z0-9_.-]+\\[a-z0-9_.-]+$", "windows_user"),
    (r"Linux \w+ [\d.]+-", "uname"),
    (r"Darwin \w+", "uname"),
    (r"root@", "user"),
    (r"groups?=\d+", "id_output"),
]


def _measure_baseline_timing(url: str, param: str, sess, timeout: float) -> float:
    """Aimy ``_measure_baseline_timing`` 的等价实现: 3 次采样取中位数基线。"""
    samples = []
    for _ in range(3):
        try:
            start = time.time()
            sess.get(build_url(url, param, CLEAN_VALUE), timeout=timeout)
            samples.append(time.time() - start)
        except Exception:
            pass
    if not samples:
        return 0.3
    return statistics.median(samples) if len(samples) >= 3 else sum(samples) / len(samples)


def _probe_output(url: str, param: str, sess, timeout: float, waf_name: Optional[str]):
    """Aimy 非 OOB output 轴: 指示符匹配 + OUTPUT_INDICATORS 模式匹配。

    返回 (hits, total, result_dict)。result_dict 在 hits == 0 时为空。
    证据字符串 / payload 选择 / 阈值与 Aimy 完全一致。
    """
    seeds = generate_cmdi_output(waf_name)
    hits = 0
    total = 0
    result = {"vulnerable": False, "type": "output", "evidence": [], "payload": None}
    try:
        baseline = sess.get(build_url(url, param, CLEAN_VALUE), timeout=timeout)
        baseline_text = getattr(baseline, "text", "") or ""
    except Exception:
        # Fail closed: without a baseline we cannot distinguish command output
        # from static page text (e.g. the word "Linux" in normal HTML).
        return 0, 0, result
    for entry in seeds:
        payload = entry["payload"]
        indicator = entry.get("indicator")
        total += 1
        try:
            r = sess.get(build_url(url, param, payload), timeout=timeout)
        except Exception as e:
            logger.debug("cmdi payload %s: %s", payload[:15], e)
            continue
        if indicator and indicator in r.text and indicator not in baseline_text:
            hits += 1
            result["evidence"].append("cmdi: %s => %s" % (payload[:15], indicator))
            result["payload"] = payload
        for pat, label in OUTPUT_INDICATORS:
            if re.search(pat, r.text) and not re.search(pat, baseline_text):
                hits += 1
                result["evidence"].append("cmdi: %s matched <%s>" % (payload[:15], label))
                result["payload"] = payload
                break
    return hits, total, result


def _probe_time(url: str, param: str, sess, timeout: float, waf_name: Optional[str]):
    """Aimy 非 OOB time 轴: 基线中位数 + 阈值判定 + 负控 (timeout) 分支。

    返回 (hits, total, result_dict)。result_dict 在 hits == 0 时为空。
    """
    baseline_sec = _measure_baseline_timing(url, param, sess, timeout)
    result = {"vulnerable": False, "type": "time", "evidence": [], "payload": None}
    # false-positive guard: 基线已接近超时则跳过 time 轴 (与 Aimy 一致)
    if baseline_sec >= timeout * 0.8:
        return 0, 0, result
    threshold = max(2.5, baseline_sec * 1.5 + 2.0)
    logger.debug("cmdi time baseline=%.2fs threshold=%.2fs", baseline_sec, threshold)
    seeds = generate_cmdi_time(waf_name)
    hits = 0
    total = 0
    for entry in seeds:
        payload = entry["payload"]
        total += 1
        try:
            start = time.time()
            sess.get(build_url(url, param, payload), timeout=timeout + 3)
            elapsed = time.time() - start
            if elapsed >= threshold:
                hits += 1
                result["evidence"].append(
                    "cmdi time: %s => %.1fs (baseline=%.1fs)" % (payload[:15], elapsed, baseline_sec))
                result["payload"] = payload
        except _Timeout:
            hits += 1
        except Exception as e:
            logger.debug("cmdi time %s: %s", payload[:15], e)
    return hits, total, result


def _detect_output_cmdi(url, param, sess, timeout, waf_name=None):
    hits, total, result = _probe_output(url, param, sess, timeout, waf_name)
    if hits >= 2:
        result["vulnerable"] = True
    elif hits == 1:
        result["vulnerable"] = True
    else:
        return {"vulnerable": False, "type": None, "evidence": [], "payload": None}
    # 确定性评分 (对应 Axiom Confidence candidate 层级); 绝不产出 confirmed
    result["confidence_score"] = round(min(0.95, 0.5 + 0.15 * min(hits, 3)), 2)
    result["confidence"] = "high" if hits >= 2 else "medium"
    return result


def _detect_time_cmdi(url, param, sess, timeout, waf_name=None):
    hits, total, result = _probe_time(url, param, sess, timeout, waf_name)
    if hits >= 2:
        result["vulnerable"] = True
    elif hits == 1:
        result["vulnerable"] = True
    else:
        return {"vulnerable": False, "type": None, "evidence": [], "payload": None}
    # 确定性评分 (对应 Axiom Confidence candidate 层级); 绝不产出 confirmed
    result["confidence_score"] = round(min(0.95, 0.5 + 0.15 * min(hits, 3)), 2)
    result["confidence"] = "high" if hits >= 2 else "medium"
    return result


def check(url: str, param: str, sess: Optional[object] = None,
          timeout: float = 10.0, waf_name: Optional[str] = None) -> dict:
    """CMDi 非 OOB 检测入口 (canonical HttpTransport 注入点)。

    ``sess`` 缺省为 ``None`` 时 fail closed (_NoOpSession, 不建真实 Session)。
    物理出口唯一: ``sess.get(build_url(...))`` -> HttpTransport.request ->
    ToolRequest -> CurlToolAdapter。

    返回研究信号字典 (research signal / candidate 层级), 不含任何 canonical
    finding/promotion 字段, 不自我声明 confirmed。
    """
    if sess is None:
        # CONTRACTED_ADAPTATION: 删除 Aimy 的真实 requests.Session() fallback。
        # 传输层缺失 -> fail closed (NoOpSession, 无网络 egress)。
        sess = _NoOpSession()

    result = {"vulnerable": False, "type": None, "evidence": [], "payload": None,
              "waf_detected": waf_name, "confidence": "low", "confidence_score": 0.0,
              "confidence_votes": []}

    # 1) output 轴 (command-output 指示符 / OS 模式)
    out = _detect_output_cmdi(url, param, sess, timeout, waf_name)
    if out["vulnerable"]:
        result.update(out)

    # 2) time 轴 (仅在 output 轴未命中时探测, 与 Aimy 一致)
    if not result["vulnerable"]:
        tm = _detect_time_cmdi(url, param, sess, timeout, waf_name)
        if tm["vulnerable"]:
            result.update(tm)

    if not result["vulnerable"]:
        result["confidence_score"] = 0.0
        result["confidence_votes"] = []

    return result

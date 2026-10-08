# -*- coding: utf-8 -*-
"""
Axiom HTML Context Parser (HTML 注入上下文探测算子)

Aimy ``tools.html_context_parser`` 的高保真迁移。上下文判定是纯逻辑
(对响应 HTML 的结构分析), 唯一的外围 I/O 是通过注入的 ``sess`` 发送一次
probe 请求并读取响应。模块本身不直接开 socket / spawn 进程 / 驱动浏览器。

适配边界:
  * ``tools.http_client.build_url`` -> 本地 ``build_url`` (等价实现)
  * ``tools.log_utils.get_logger`` -> ``axiom.utils.logging.get_logger``
  * ``PROBE_MARKER`` 的随机 marker -> 确定性 seed (marker 取值不影响探测结果,
    仅要求被响应原样回显)
"""
from __future__ import annotations

import random
import re
import urllib.parse
from typing import Optional

from axiom.utils.logging import get_logger

logger = get_logger("html_context_parser")

PROBE_MARKER = "CTXPROBE_%d"


def build_url(base_url: str, param: str, value: str) -> str:
    """Aimy tools.http_client.build_url 的等价实现 (纯函数, 无 I/O)。"""
    parsed = urllib.parse.urlparse(base_url)
    query = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
    query[param] = [value]
    new_query = urllib.parse.urlencode(query, doseq=True)
    return urllib.parse.ParseResult(
        parsed.scheme, parsed.netloc, parsed.path,
        parsed.params, new_query, parsed.fragment,
    ).geturl()


def probe_and_detect(url, param, sess, timeout=10.0, post_body=False, post_data=None):
    marker = PROBE_MARKER % random.randint(10000, 99999)
    try:
        if post_body and post_data:
            d = post_data.copy()
            d[param] = marker
            resp = sess.post(url, data=d, timeout=timeout)
        else:
            resp = sess.get(build_url(url, param, marker), timeout=timeout)
        html = resp.text
    except Exception as e:
        logger.debug("probe failed %s?%s: %s", url, param, e)
        return "unknown"

    return detect_context(html, marker)


def detect_context(html: str, marker: str) -> str:
    if marker not in html:
        return "not_reflected"

    pos = html.index(marker)
    before = html[max(0, pos - 300):pos]
    after = html[pos + len(marker):pos + len(marker) + 300]

    if _inside_comment(before):
        return "comment"

    if _inside_script(html, pos, before):
        return "script"

    ctx = _check_attr_context(before, after)
    if ctx:
        return ctx

    if _inside_style(before):
        return "style"

    if _inside_event_handler(before):
        return "event_handler"

    return "html"


def _inside_comment(before: str) -> bool:
    last_comment_start = before.rfind("<!--")
    last_comment_end = before.rfind("-->")
    return last_comment_start > last_comment_end


def _inside_script(html: str, pos: int, before: str) -> bool:
    before_script = html[:pos]
    script_starts = [m.end() for m in re.finditer(r"<script[^>]*>", before_script, re.I)]
    script_ends = [m.start() for m in re.finditer(r"</script>", before_script, re.I)]
    if not script_starts:
        return False
    last_start = script_starts[-1]
    last_end = 0
    for e in reversed(script_ends):
        if e < last_start:
            break
        last_end = e
    return last_start > last_end


def _inside_style(before: str) -> bool:
    style_starts = [m.end() for m in re.finditer(r"<style[^>]*>", before, re.I)]
    style_ends = [m.start() for m in re.finditer(r"</style>", before, re.I)]
    if not style_starts:
        return False
    last_start = style_starts[-1]
    last_end = 0
    for e in reversed(script_ends):
        if e < last_start:
            break
        last_end = e
    return last_start > last_end


def _inside_event_handler(before: str) -> bool:
    return bool(
        re.search(
            r"(on\w+\s*=\s*['\"]?)[^'\">]*$", before, re.I
        )
    )


def _check_attr_context(before: str, after: str) -> Optional[str]:
    last_tag_open = before.rfind("<")
    last_tag_close = before.rfind(">")

    if last_tag_open <= last_tag_close:
        return None

    double_quotes = before.count('"')
    single_quotes = before.count("'")

    if after.startswith("="):
        return "attr_value_unquoted"

    if double_quotes % 2 == 1:
        if single_quotes % 2 == 1:
            if double_quotes > single_quotes:
                return "attr_double"
            return "attr_single"
        return "attr_double"
    if single_quotes % 2 == 1:
        return "attr_single"

    tag_content = before[last_tag_open + 1:]
    if re.search(r"\w+\s*=\s*$", tag_content):
        return "attr_value_unquoted"

    return "tag_body"

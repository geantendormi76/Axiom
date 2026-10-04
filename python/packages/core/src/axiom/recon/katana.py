# -*- coding: utf-8 -*-
"""
Axiom 权威 Katana 资产归一化解构引擎 (Canonical Katana Asset Normalizer)
职责：
1. 依据法定授权范围 (Target Scope) 执行严格的主机域名边界断言，阻断第三方与非标外链；
2. RFC 3986 规范化：统一去除默认端口 (80/443)，抹除客户端 fragment，完整保留下载所需的 query；
3. 正交分类：将爬取物精确切分为业务路由 (URLs) 与待物理下载的前端代码 (JavaScript Assets)；
4. 保证输出确定性去重与稳定排序。
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Iterable, List, Optional, Set
from urllib.parse import urlsplit, urlunsplit

# 标准前端逻辑脚本扩展名集合
JS_EXTENSIONS: frozenset[str] = frozenset({".js", ".mjs", ".cjs"})

# 常见 JavaScript Content-Type MIME 标识
JS_MIME_KEYWORDS: frozenset[str] = frozenset({
    "application/javascript",
    "text/javascript",
    "application/x-javascript",
})


def is_target_host(hostname: str | None, target: str) -> bool:
    """
    断言主机名是否合法从属于目标授权作用域。
    严格执行点号边界检查，防止如 target.com 匹配到 attackertarget.com。
    """
    if not hostname or not target:
        return False
    h = hostname.lower().rstrip(".")
    t = target.lower().rstrip(".")
    return h == t or h.endswith("." + t)


@dataclass(frozen=True)
class AssetRecord:
    """解构出的单条规范化资产记录"""
    url: str
    hostname: str
    path: str
    is_javascript: bool
    content_type: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class NormalizedAssets:
    """全量归一化解构产物实体"""
    target: str
    urls: List[AssetRecord] = field(default_factory=list)
    javascript_assets: List[AssetRecord] = field(default_factory=list)
    total_raw_records: int = 0
    filtered_out_of_scope: int = 0


class KatanaNormalizer:
    """
    Katana 爬虫流式日志归一化解析器
    """

    @classmethod
    def canonicalize_url(cls, raw_url: str) -> Optional[tuple[str, str, str]]:
        """
        基于 RFC 3986 对 URL 执行规范化清洗。
        返回: (canonical_url, hostname, path)，若解析失败或缺少主机名返回 None。
        """
        raw = raw_url.strip()
        if not raw:
            return None

        try:
            parts = urlsplit(raw)
        except Exception:
            return None

        scheme = parts.scheme.lower()
        if scheme not in {"http", "https"}:
            return None

        netloc = parts.netloc.lower()
        if not netloc:
            return None

        # 剥离标准端口
        if scheme == "http" and netloc.endswith(":80"):
            netloc = netloc[:-3]
        elif scheme == "https" and netloc.endswith(":443"):
            netloc = netloc[:-4]

        hostname = parts.hostname.lower() if parts.hostname else ""
        if not hostname:
            return None

        path = parts.path or "/"
        query = parts.query

        # Fragment (#) 强制剔除，保留 query
        clean_url = urlunsplit((scheme, netloc, path, query, ""))
        return clean_url, hostname, path

    @classmethod
    def is_js_asset(cls, path: str, content_type: Optional[str] = None) -> bool:
        """判定资产是否为前端 JavaScript 代码切片"""
        clean_path = path.lower()
        # 1. 检查扩展名
        for ext in JS_EXTENSIONS:
            if clean_path.endswith(ext):
                return True

        # 2. 检查响应头 Content-Type (若有)
        if content_type:
            ct_lower = content_type.lower()
            if any(kw in ct_lower for kw in JS_MIME_KEYWORDS):
                return True

        return False

    @classmethod
    def parse_line(cls, line: str, target: str) -> Optional[tuple[AssetRecord, bool]]:
        """
        解析单行 Katana JSON 记录。
        返回: (AssetRecord, is_in_scope)
        """
        clean_line = line.strip()
        if not clean_line:
            return None

        try:
            data = json.loads(clean_line)
        except Exception:
            return None

        # 宽容提取 URL 字段 (支持多种 Katana 输出格式)
        raw_url = (
            data.get("endpoint")
            or data.get("url")
            or data.get("request", {}).get("endpoint")
            or ""
        )

        canonical = cls.canonicalize_url(str(raw_url))
        if not canonical:
            return None

        url, hostname, path = canonical
        if not is_target_host(hostname, target):
            return None

        # 提取 Content-Type
        content_type = (
            data.get("content_type")
            or data.get("response", {}).get("headers", {}).get("content_type")
            or data.get("response", {}).get("headers", {}).get("Content-Type")
        )

        is_js = cls.is_js_asset(path, content_type)
        record = AssetRecord(
            url=url,
            hostname=hostname,
            path=path,
            is_javascript=is_js,
            content_type=content_type,
        )
        return record, True

    @classmethod
    def normalize_stream(cls, stream: Iterable[str], target: str) -> NormalizedAssets:
        """从可迭代行流中完成解构归一化"""
        urls_map: dict[str, AssetRecord] = {}
        js_map: dict[str, AssetRecord] = {}
        total = 0
        out_of_scope = 0

        for line in stream:
            clean = line.strip()
            if not clean:
                continue
            total += 1

            parsed = cls.parse_line(clean, target)
            if not parsed:
                out_of_scope += 1
                continue

            record, _ = parsed
            # 所有合规记录进入全量 URLs
            urls_map[record.url] = record

            # JS 资产单独归入专用清单
            if record.is_javascript:
                js_map[record.url] = record

        # 确定性排序 (按 URL 字母序)
        sorted_urls = [urls_map[k] for k in sorted(urls_map.keys())]
        sorted_js = [js_map[k] for k in sorted(js_map.keys())]

        return NormalizedAssets(
            target=target,
            urls=sorted_urls,
            javascript_assets=sorted_js,
            total_raw_records=total,
            filtered_out_of_scope=out_of_scope,
        )

    @classmethod
    def normalize_file(cls, input_file: Path | str, target: str) -> NormalizedAssets:
        """从物理 Katana JSONL 文件解构资产"""
        p = Path(input_file)
        if not p.is_file():
            raise FileNotFoundError(f"Katana output file not found: {p}")

        with p.open("r", encoding="utf-8", errors="ignore") as f:
            return cls.normalize_stream(f, target)

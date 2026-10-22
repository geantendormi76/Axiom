# -*- coding: utf-8 -*-
"""
Axiom 原生确定性爬取器 (Native Bounded Crawler, Katana-equivalent)

职责：
    从已确认存活的主机出发，做**有界**广度优先爬取，产出与
    `KatanaNormalizer` 完全兼容的资产视图（URL 资产 / JavaScript 资产），
    并保留逐次请求的原始事实层（`CrawlRecord`）。

替代外部 `katana` 的理由（ADR 0005 / 0012）：
    外部爬虫的 frontier 不可预知，无法在每次 socket 前逐跳过 RoE 门禁；
    一旦接入即成第二物理出口并可能静默跨主机。原生实现把"发现"收敛为
    "先判定范围内、再入队、再由网关逐请求校验"，授权边界始终单一来源。

硬约束：
    1. 只 GET；不跟随重定向（3xx 的 in-scope Location 作为新 URL 入队，仍逐跳过门禁）；
    2. 深度、页面数、物理请求数三重上限；超限即停并如实标记 `budget_exhausted`；
    3. 跨主机 / 越界 URL 一律不入队，计入 `filtered_out_of_scope`；
    4. 确定性：BFS FIFO、按发现顺序去重、产物排序稳定；
    5. 节流：由调用方注入 sleeper（或使用全局 `RateLimiter`），本模块不自行造网络。
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from collections import deque
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Tuple
from html import unescape as _html_unescape
from urllib.parse import urldefrag, urljoin, urlsplit

from axiom.brain.scope import ResearchScope, _normalize_host
from axiom.recon.katana import AssetRecord, KatanaNormalizer, NormalizedAssets
from axiom.recon.forms import extract_forms

# HTML 中承载导航/子资源的属性（大小写不敏感，覆盖 href/src/action/data-src）。
_LINK_ATTR_RE = re.compile(
    r"""(?:href|src|action|data-src|data-href)\s*=\s*["']([^"']+)["']""",
    re.IGNORECASE,
)
_JS_SCHEME_PREFIXES = ("javascript:", "mailto:", "tel:", "data:", "blob:", "about:")


@dataclass(frozen=True)
class CrawlConfig:
    """爬取边界与资源上限（全部为硬上限，不是建议值）。"""

    max_depth: int = 2
    max_requests: int = 200
    max_pages: int = 100
    timeout: int = 8
    follow_in_scope_redirects: bool = True
    request_headers: Tuple[Tuple[str, str], ...] = (("Accept", "text/html,application/xhtml+xml"),)


@dataclass(frozen=True)
class CrawlRecord:
    """单次物理请求的确定性事实（含失败事实，绝不隐身）。"""

    url: str
    depth: int
    status_code: int = 0
    content_type: str = ""
    content_hash: str = ""
    content_length: int = 0
    is_html: bool = False
    links_found: int = 0
    redirect_target: str = ""
    error: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class CrawlResult:
    """爬取产物：原始事实 + 与 Katana 兼容的归一化资产视图。"""

    target: str
    records: List[CrawlRecord] = field(default_factory=list)
    assets: Optional[NormalizedAssets] = None
    requests: int = 0
    pages_fetched: int = 0
    filtered_out_of_scope: int = 0
    budget_exhausted: bool = False
    forms: List[Dict[str, object]] = field(default_factory=list)

    def to_summary(self) -> dict:
        asset_count = len(self.assets.urls) if self.assets else 0
        js_count = len(self.assets.javascript_assets) if self.assets else 0
        return {
            "target": self.target,
            "requests": self.requests,
            "pages_fetched": self.pages_fetched,
            "url_assets": asset_count,
            "javascript_assets": js_count,
            "filtered_out_of_scope": self.filtered_out_of_scope,
            "budget_exhausted": self.budget_exhausted,
            "forms": len(self.forms),
        }


def extract_links(html: str, base_url: str) -> List[str]:
    """
    从 HTML 抽取候选链接（纯函数，确定性，保持文档顺序去重）。

    - 相对路径按 `base_url` 解析；
    - 丢弃 `javascript:` / `mailto:` / `tel:` / `data:` / `blob:` 等非 HTTP 方案；
    - 丢弃 fragment（`#...`），保留 query。
    """
    if not html:
        return []
    seen: set[str] = set()
    links: List[str] = []
    for match in _LINK_ATTR_RE.finditer(html):
        # HTML 属性里的 `&amp;` 必须先还原：否则 `/a?id=1&amp;Itemid=2` 会被
        # 建模成参数 `amp;Itemid`，把同一路由拆成两个假参数、白白吃掉预算。
        raw = _html_unescape(match.group(1)).strip()
        if not raw or raw.startswith("#"):
            continue
        lowered = raw.lower()
        if lowered.startswith(_JS_SCHEME_PREFIXES):
            continue
        absolute, _fragment = urldefrag(urljoin(base_url, raw))
        if not absolute.lower().startswith(("http://", "https://")):
            continue
        if absolute in seen:
            continue
        seen.add(absolute)
        links.append(absolute)
    return links


def _is_html_content_type(content_type: str, body: str) -> bool:
    if "html" in (content_type or "").lower():
        return True
    head = (body or "")[:512].lstrip().lower()
    return head.startswith("<!doctype html") or head.startswith("<html")


class Crawler:
    """有界 BFS 爬取器（单一物理出口 + 逐跳授权校验）。"""

    def __init__(
        self,
        transport,
        scope: ResearchScope,
        target: str,
        config: Optional[CrawlConfig] = None,
        sleeper: Optional[Callable[[float], None]] = None,
        delay_seconds: float = 0.0,
    ) -> None:
        self.transport = transport
        self.scope = scope
        self.target = target
        self.config = config or CrawlConfig()
        self.sleeper = sleeper or time.sleep
        self.delay_seconds = delay_seconds
        self._allowed_hosts = {_normalize_host(target)}
        for sub in scope.included_subdomains or []:
            try:
                self._allowed_hosts.add(_normalize_host(sub))
            except ValueError:
                continue

    def _in_scope(self, url: str) -> bool:
        """精确主机匹配（ADR 0011）：不做后缀自动授权。"""
        try:
            host = urlsplit(url).hostname or ""
            return _normalize_host(host) in self._allowed_hosts
        except ValueError:
            return False

    def _canonical(self, url: str) -> Optional[str]:
        canonical = KatanaNormalizer.canonicalize_url(url)
        return canonical[0] if canonical else None

    def crawl(self, seeds: Sequence[str]) -> CrawlResult:
        queue: deque[Tuple[str, int]] = deque()
        queued: set[str] = set()
        records: List[CrawlRecord] = []
        url_assets: Dict[str, AssetRecord] = {}
        js_assets: Dict[str, AssetRecord] = {}
        filtered = 0
        requests = 0
        pages = 0
        budget_exhausted = False
        forms: List[Dict[str, object]] = []

        def _enqueue(url: str, depth: int) -> None:
            nonlocal filtered
            canonical = self._canonical(url)
            if canonical is None:
                filtered += 1
                return
            if not self._in_scope(canonical):
                filtered += 1
                return
            if canonical in queued:
                return
            if depth > self.config.max_depth:
                return
            queued.add(canonical)
            queue.append((canonical, depth))

        def _register_asset(url: str) -> None:
            canonical = self._canonical(url)
            if canonical is None or not self._in_scope(canonical):
                return
            if canonical in url_assets:
                return
            parsed = KatanaNormalizer.canonicalize_url(canonical)
            if parsed is None:
                return
            canonical_url, hostname, path = parsed
            record = AssetRecord(
                url=canonical_url,
                hostname=hostname,
                path=path,
                is_javascript=KatanaNormalizer.is_js_asset(path),
            )
            url_assets[canonical_url] = record
            if record.is_javascript:
                js_assets[canonical_url] = record

        for seed in seeds:
            _enqueue(seed, 0)

        while queue:
            if requests >= self.config.max_requests or pages >= self.config.max_pages:
                budget_exhausted = True
                break
            url, depth = queue.popleft()
            if self.delay_seconds and requests:
                self.sleeper(self.delay_seconds)

            headers = dict(self.config.request_headers)
            try:
                response = self.transport.request(
                    "GET", url, headers=headers, timeout=self.config.timeout
                )
            except Exception as exc:  # 网络层失败是事实，不是流程出口
                records.append(
                    CrawlRecord(url=url, depth=depth, error=f"{type(exc).__name__}: {exc}")
                )
                requests += 1
                continue

            requests += 1
            status = int(response.status_code or 0)
            resp_headers = {str(k).lower(): str(v) for k, v in (response.headers or {}).items()}
            body = response.text or ""
            raw = response.raw_bytes or b""
            content_type = resp_headers.get("content-type", "")
            is_html = _is_html_content_type(content_type, body)
            redirect_target = resp_headers.get("location", "")

            links: List[str] = []
            if is_html and status and 200 <= status < 300:
                links = extract_links(body, url)
                forms.extend(extract_forms(body, url))
                pages += 1

            records.append(
                CrawlRecord(
                    url=url,
                    depth=depth,
                    status_code=status,
                    content_type=content_type,
                    content_hash=hashlib.sha256(raw).hexdigest() if raw else "",
                    content_length=len(raw),
                    is_html=is_html,
                    links_found=len(links),
                    redirect_target=redirect_target,
                    error="" if status else "NO_STATUS",
                )
            )

            _register_asset(url)
            if status and 300 <= status < 400 and redirect_target:
                if self.config.follow_in_scope_redirects:
                    _enqueue(urljoin(url, redirect_target), depth)
                continue
            for link in links:
                _register_asset(link)
                _enqueue(link, depth + 1)

        sorted_urls = [url_assets[k] for k in sorted(url_assets)]
        sorted_js = [js_assets[k] for k in sorted(js_assets)]
        assets = NormalizedAssets(
            target=self.target,
            urls=sorted_urls,
            javascript_assets=sorted_js,
            total_raw_records=len(records),
            filtered_out_of_scope=filtered,
        )
        return CrawlResult(
            target=self.target,
            records=records,
            assets=assets,
            requests=requests,
            pages_fetched=pages,
            filtered_out_of_scope=filtered,
            budget_exhausted=budget_exhausted,
            forms=forms,
        )


def _atomic_write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(content, encoding="utf-8")
    tmp.replace(path)


def write_crawl_artifacts(result: CrawlResult, out_dir: Path | str) -> Dict[str, Path]:
    """
    落盘爬取产物：

    - `crawl.jsonl`      : 原始事实层（每次请求一行，含失败）
    - `urls.jsonl`       : 归一化 URL 资产
    - `javascript.jsonl` : JS 资产（供 download_javascript CLI 直接消费）
    - `crawl-summary.json`: 统计汇总
    """
    directory = Path(out_dir)
    directory.mkdir(parents=True, exist_ok=True)
    assets = result.assets or NormalizedAssets(target=result.target)

    def _lines(items: Iterable[dict]) -> str:
        rendered = [json.dumps(item, ensure_ascii=False, sort_keys=True) for item in items]
        return "\n".join(rendered) + ("\n" if rendered else "")

    paths = {
        "crawl": directory / "crawl.jsonl",
        "urls": directory / "urls.jsonl",
        "javascript": directory / "javascript.jsonl",
        "forms": directory / "forms.jsonl",
        "summary": directory / "crawl-summary.json",
    }
    _atomic_write(paths["crawl"], _lines(r.to_dict() for r in result.records))
    _atomic_write(paths["urls"], _lines(a.to_dict() for a in assets.urls))
    _atomic_write(
        paths["javascript"], _lines(a.to_dict() for a in assets.javascript_assets)
    )
    _atomic_write(paths["forms"], _lines(result.forms))
    _atomic_write(
        paths["summary"],
        json.dumps(result.to_summary(), ensure_ascii=False, indent=2) + "\n",
    )
    return paths


def load_seed_urls(path: Path | str, default_scheme: str = "https") -> List[str]:
    """读取种子清单（每行一个 URL 或裸主机名），去重保序。"""
    p = Path(path)
    if not p.is_file():
        raise FileNotFoundError(f"Seed list not found: {p}")
    seeds: List[str] = []
    seen: set[str] = set()
    for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
        text = line.strip()
        if not text or text.startswith("#"):
            continue
        url = text if "://" in text else f"{default_scheme}://{text}/"
        if url in seen:
            continue
        seen.add(url)
        seeds.append(url)
    return seeds

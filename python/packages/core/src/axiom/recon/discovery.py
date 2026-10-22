# -*- coding: utf-8 -*-
"""
Axiom 原生内容发现 (Native Content Discovery)

借社区成熟做法（SecLists 词表约定 + 备份/source-map/配置探针清单 + 404 基线差分），
在 Axiom 内用 `HttpTransport` 逐请求执行——不接 ffuf/gobuster 二进制，不产生第二物理出口。

职责：
    已探测存活的目标 -> 隐藏路径/备份文件/source map/配置暴露/受保护端点。

判定（确定性，全部基于物理观测）：
    1. 先取一个随机不存在路径作为**软 404 基线**（状态/长度/SHA-256/Location）；
    2. 候选命中条件：
       - 200/201/204/206：与基线不完全相同（长度或 SHA-256 不同）；
       - 3xx：Location 与基线不同；
       - 401/403：视为"受保护端点"（命中，标记 protected）；
    3. 429/406 计入 WAF 信号；达到 `stop_on_waf` 即停（403 不算 WAF，避免把正常鉴权当拦截）；
    4. 预算耗尽即停，产物显式标记 `budget_exhausted`。

只发 GET；不跟随重定向；不猜测漏洞，只记录"这个路径真实存在且不是软 404"。
"""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Iterable, List, Optional, Sequence, Tuple
from urllib.parse import urlsplit, urlunsplit

from axiom.brain.scope import ResearchScope
from axiom.recon.probe import extract_title

# 高价值快速路径（社区 checklist 常见项），在词表之前执行，避免预算被长词表吃掉。
QUICK_PATHS: Tuple[str, ...] = (
    "robots.txt",
    "sitemap.xml",
    ".git/config",
    ".git/HEAD",
    ".env",
    ".DS_Store",
    "web.config",
    "swagger-ui.html",
    "swagger-ui/index.html",
    "v2/api-docs",
    "v3/api-docs",
    "openapi.json",
    "actuator/health",
    "actuator/env",
    "api",
    "admin",
    "login",
    "ftp",
    "backup.zip",
    "www.zip",
)

# 根级配置/备份/文档探针（社区 checklist 的常见项；只读 GET）。
ROOT_PROBES: Tuple[str, ...] = (
    "robots.txt",
    "sitemap.xml",
    ".git/config",
    ".git/HEAD",
    ".svn/entries",
    ".env",
    ".DS_Store",
    "web.config",
    "WEB-INF/web.xml",
    "backup.zip",
    "www.zip",
    "swagger-ui.html",
    "swagger-ui/index.html",
    "v2/api-docs",
    "v3/api-docs",
    "openapi.json",
    "actuator/health",
    "actuator/env",
)

# 动态脚本的备份后缀（编辑器/部署残留）。
SCRIPT_SUFFIXES: Tuple[str, ...] = ("~", ".bak", ".old", ".orig", ".save", ".swp")
SCRIPT_EXTENSIONS = (".php", ".asp", ".aspx", ".jsp", ".do", ".action", ".cgi", ".py", ".rb")

WAF_STATUS_CODES = frozenset({406, 429})
HIT_STATUS_CODES = frozenset({200, 201, 204, 206, 301, 302, 307, 308, 401, 403, 500})


@dataclass(frozen=True)
class DiscoveryConfig:
    max_requests: int = 300
    timeout: int = 8
    include_variants: bool = True
    max_variants: int = 160
    stop_on_waf: int = 5
    label: str = "content-discovery"


@dataclass(frozen=True)
class DiscoveryAttempt:
    url: str
    source: str
    rule: str
    status_code: int = 0
    content_type: str = ""
    content_length: int = 0
    content_hash: str = ""
    title: str = ""
    location: str = ""
    is_hit: bool = False
    protected: bool = False
    reason: str = ""
    error: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class DiscoveryBaseline:
    url: str
    status_code: int = 0
    content_length: int = 0
    content_hash: str = ""
    location: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class DiscoveryResult:
    base_url: str
    baseline: Optional[DiscoveryBaseline] = None
    attempts: List[DiscoveryAttempt] = field(default_factory=list)
    requests: int = 0
    waf_hits: int = 0
    transport_errors: int = 0
    budget_exhausted: bool = False

    @property
    def hits(self) -> List[DiscoveryAttempt]:
        return [a for a in self.attempts if a.is_hit]

    def to_summary(self) -> dict:
        return {
            "base_url": self.base_url,
            "requests": self.requests,
            "candidates": len(self.attempts),
            "hits": len(self.hits),
            "protected_hits": sum(1 for a in self.hits if a.protected),
            "waf_hits": self.waf_hits,
            "transport_errors": self.transport_errors,
            "budget_exhausted": self.budget_exhausted,
            "baseline": self.baseline.to_dict() if self.baseline else None,
        }


def _origin(url: str) -> Tuple[str, str, int]:
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    port = parts.port or (443 if scheme == "https" else 80)
    return scheme, host, port


def _same_origin(a: str, b: str) -> bool:
    try:
        return _origin(a) == _origin(b)
    except ValueError:
        return False


def candidates_from_wordlist(
    base_url: str, lines: Iterable[str]
) -> List[Tuple[str, str, str]]:
    """词表 -> (url, source, rule)；只保留同源、非空、非注释路径。"""
    root = base_url.rstrip("/") + "/"
    seen: set[str] = set()
    out: List[Tuple[str, str, str]] = []
    for raw in lines:
        text = (raw or "").strip()
        if not text or text.startswith("#"):
            continue
        path = text.split()[0]
        if "://" in path:
            if not _same_origin(path, base_url):
                continue
            candidate = path
        else:
            if ".." in path or path.startswith("/"):
                path = path.lstrip("/")
            candidate = root + path
        candidate = candidate.split("#", 1)[0]
        if candidate in seen:
            continue
        seen.add(candidate)
        out.append((candidate, "wordlist", path))
    return out


def candidates_from_variants(
    base_url: str,
    seed_urls: Sequence[str],
    max_variants: int = 160,
) -> List[Tuple[str, str, str]]:
    """
    从已发现 URL 派生备份/source-map/目录残留候选，并追加根级探针。

    规则（社区常见残留模式，不做"猜漏洞"）：
      - `.js` -> `.js.map`；
      - 动态脚本 -> `~` / `.bak` / `.old` / `.orig` / `.save` / `.swp`；
      - 目录 -> `index.php.bak` / `backup.zip`；
      - 每个 origin 一次根级探针（robots、.git、swagger、actuator...）。
    """
    root = base_url.rstrip("/") + "/"
    seen: set[str] = set()
    out: List[Tuple[str, str, str]] = []

    def _add(url: str, rule: str) -> None:
        if len(out) >= max_variants:
            return
        if not _same_origin(url, base_url):
            return
        clean = url.split("#", 1)[0]
        if clean in seen:
            return
        seen.add(clean)
        out.append((clean, "variant", rule))

    for seed in sorted({u for u in seed_urls if u}):
        if not _same_origin(seed, base_url):
            continue
        parsed = urlsplit(seed)
        path = parsed.path or "/"
        lower = path.lower()
        if lower.endswith((".js", ".mjs", ".cjs")):
            _add(urlunsplit((parsed.scheme, parsed.netloc, path + ".map", "", "")), "js-sourcemap")
        if lower.endswith(SCRIPT_EXTENSIONS):
            for suffix in SCRIPT_SUFFIXES:
                _add(
                    urlunsplit((parsed.scheme, parsed.netloc, path + suffix, "", "")),
                    f"backup-suffix:{suffix}",
                )
        if path.endswith("/"):
            for name in ("index.php.bak", "index.html~", "backup.zip"):
                _add(
                    urlunsplit((parsed.scheme, parsed.netloc, path + name, "", "")),
                    "dir-residue",
                )

    for probe in ROOT_PROBES:
        _add(root + probe, "root-probe")
    return out


def _load_wordlist(path: Path | str, limit: int = 0) -> List[str]:
    p = Path(path)
    if not p.is_file():
        raise FileNotFoundError(f"Wordlist not found: {p}")
    lines: List[str] = []
    for raw in p.read_text(encoding="utf-8", errors="ignore").splitlines():
        lines.append(raw)
        if limit and len(lines) >= limit:
            break
    return lines


class ContentDiscovery:
    """词表 + 变体驱动的只读内容发现（单一物理出口）。"""

    def __init__(
        self,
        transport,
        scope: ResearchScope,
        config: Optional[DiscoveryConfig] = None,
    ) -> None:
        self.transport = transport
        self.scope = scope
        self.config = config or DiscoveryConfig()
        self._requests = 0
        self._waf_hits = 0
        self._transport_errors = 0
        self._budget_exhausted = False

    def _get(self, url: str):
        if self._requests >= self.config.max_requests:
            self._budget_exhausted = True
            return None
        self._requests += 1
        try:
            return self.transport.request("GET", url, timeout=self.config.timeout)
        except Exception as exc:
            self._transport_errors += 1
            raise RuntimeError(f"{type(exc).__name__}: {exc}") from exc

    @staticmethod
    def _fingerprint(response) -> Tuple[int, int, str, str, str]:
        raw = getattr(response, "raw_bytes", b"") or b""
        headers = {str(k).lower(): str(v) for k, v in (getattr(response, "headers", {}) or {}).items()}
        return (
            int(getattr(response, "status_code", 0) or 0),
            len(raw),
            hashlib.sha256(raw).hexdigest() if raw else "",
            headers.get("location", ""),
            headers.get("content-type", ""),
        )

    def _baseline(self, base_url: str) -> DiscoveryBaseline:
        token = uuid.uuid4().hex[:12]
        url = base_url.rstrip("/") + f"/__axiom_discovery_baseline_{token}"
        response = self._get(url)
        if response is None:
            return DiscoveryBaseline(url=url)
        status, length, digest, location, _ctype = self._fingerprint(response)
        return DiscoveryBaseline(
            url=url,
            status_code=status,
            content_length=length,
            content_hash=digest,
            location=location,
        )

    def _classify(
        self, url: str, source: str, rule: str, response, baseline: DiscoveryBaseline
    ) -> DiscoveryAttempt:
        status, length, digest, location, content_type = self._fingerprint(response)
        if status in WAF_STATUS_CODES:
            self._waf_hits += 1
        body = getattr(response, "text", "") or ""
        title = extract_title(body) if "html" in content_type.lower() else ""

        is_hit = False
        protected = False
        reason = ""
        if status in HIT_STATUS_CODES:
            if status in (401, 403):
                is_hit, protected, reason = True, True, "protected-endpoint"
            elif 300 <= status < 400:
                if not (baseline.status_code == status and location == baseline.location):
                    is_hit, reason = True, "redirect-differs-from-baseline"
                else:
                    reason = "soft-redirect"
            elif status == 500:
                # 500 说明该路径被应用真实处理（非软 404），但不等同漏洞。
                is_hit, reason = True, "server-error"
            else:
                same = (
                    baseline.status_code == status
                    and baseline.content_length == length
                    and baseline.content_hash == digest
                )
                if not same:
                    is_hit, reason = True, "content-differs-from-baseline"
                else:
                    reason = "soft-404-baseline-match"
        else:
            reason = f"status-{status}" if status else "no-status"

        return DiscoveryAttempt(
            url=url,
            source=source,
            rule=rule,
            status_code=status,
            content_type=content_type,
            content_length=length,
            content_hash=digest,
            title=title,
            location=location,
            is_hit=is_hit,
            protected=protected,
            reason=reason,
        )

    def run(
        self,
        base_url: str,
        wordlist_path: Optional[Path | str] = None,
        seed_urls: Sequence[str] = (),
        wordlist_limit: int = 0,
    ) -> DiscoveryResult:
        candidates: List[Tuple[str, str, str]] = []
        root = base_url.rstrip("/") + "/"
        candidates.extend((root + p, "quick", p) for p in QUICK_PATHS)
        if wordlist_path:
            candidates.extend(
                candidates_from_wordlist(
                    base_url, _load_wordlist(wordlist_path, limit=wordlist_limit)
                )
            )
        if self.config.include_variants:
            candidates.extend(
                candidates_from_variants(base_url, seed_urls, max_variants=self.config.max_variants)
            )
        # 去重（词表与变体可能重叠），保持先词表后变体的确定性顺序。
        deduped: List[Tuple[str, str, str]] = []
        seen: set[str] = set()
        for item in candidates:
            if item[0] in seen:
                continue
            seen.add(item[0])
            deduped.append(item)

        baseline = self._baseline(base_url)
        attempts: List[DiscoveryAttempt] = []
        for url, source, rule in deduped:
            if self._budget_exhausted or (
                self.config.stop_on_waf and self._waf_hits >= self.config.stop_on_waf
            ):
                break
            try:
                response = self._get(url)
            except RuntimeError as exc:
                attempts.append(
                    DiscoveryAttempt(
                        url=url,
                        source=source,
                        rule=rule,
                        error=str(exc),
                        reason="transport-error",
                    )
                )
                continue
            if response is None:
                break
            if str(getattr(response, "status", "") or "") in ("TIMEOUT", "FAILED"):
                self._transport_errors += 1
            attempts.append(self._classify(url, source, rule, response, baseline))

        return DiscoveryResult(
            base_url=base_url,
            baseline=baseline,
            attempts=attempts,
            requests=self._requests,
            waf_hits=self._waf_hits,
            transport_errors=self._transport_errors,
            budget_exhausted=self._budget_exhausted,
        )


def _atomic_lines(path: Path, items: Iterable[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    rendered = [json.dumps(item, ensure_ascii=False, sort_keys=True) for item in items]
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text("\n".join(rendered) + ("\n" if rendered else ""), encoding="utf-8")
    tmp.replace(path)


def write_discovery_artifacts(
    result: DiscoveryResult, out_dir: Path | str
) -> dict[str, Path]:
    """
    落盘：

    - `discovery.jsonl`       : 全部候选的物理观测（含未命中/软 404）
    - `discovery-hits.jsonl`  : 命中（存在性/受保护）
    - `discovery-summary.json`: 汇总
    """
    directory = Path(out_dir)
    directory.mkdir(parents=True, exist_ok=True)
    paths = {
        "all": directory / "discovery.jsonl",
        "hits": directory / "discovery-hits.jsonl",
        "summary": directory / "discovery-summary.json",
    }
    _atomic_lines(paths["all"], (a.to_dict() for a in result.attempts))
    _atomic_lines(paths["hits"], (a.to_dict() for a in result.hits))
    tmp = paths["summary"].with_suffix(".json.tmp")
    tmp.write_text(
        json.dumps(result.to_summary(), ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    tmp.replace(paths["summary"])
    return paths

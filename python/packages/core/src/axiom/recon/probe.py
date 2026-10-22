# -*- coding: utf-8 -*-
"""
Axiom 原生主机存活探针 (Native Host Liveness Probe)

职责：
    把「候选主机清单」确定性收敛为「可研究的 Web 存活资产 + 基础画像」，
    作为 Katana 等价爬取与端点提取的前置层（替代外部 ProjectDiscovery httpx）。

架构立场（ADR 0005 五铁律）：
    1. **不引入第二物理出口**：所有发包 100% 经 `HttpTransport` → `CurlToolAdapter`；
    2. **RoE 前置门禁**：每个主机构造独立 `ResearchScope`（精确主机匹配），
       物理发包前由网关一票否决；未授权主机记录为 `blocked`，绝不静默跳过；
    3. **不跟随重定向**：只记录 `Location` 观测事实，跨主机跳转一律不追（
       跟随会击穿授权边界，且 curl -L 无法逐跳过门禁）；
    4. **物理原始物证**：每条记录携带响应体 SHA-256（源自网关 raw_bytes）；
    5. **确定性**：主机顺序、协议尝试顺序、字段顺序、输出排序全部固定。

安全默认：
    - 仅 `GET /`（READ_ONLY_CANARY 兼容）；不发送任何载荷、不写入任何状态；
    - 默认 `delay_seconds` 节流，避免对目标形成突发负载。
"""

from __future__ import annotations

import hashlib
import html
import json
import re
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Callable, Iterable, List, Optional, Sequence
from urllib.parse import urlsplit

from axiom.brain.scope import (
    AuthorizationPrerequisiteError,
    CanaryAuthorizationRecord,
    OutOfScopeError,
    ResearchScope,
    RoEBoundaryViolationError,
    _normalize_host,
)
from axiom.tools.capability import canonical_capability_context
from axiom.tools.transport import HttpTransport

# 默认协议尝试顺序：优先 TLS；失败再降级明文（只读 GET，不涉及凭据）。
DEFAULT_SCHEME_ORDER: tuple[str, ...] = ("https", "http")

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_TITLE_MAX = 200


class ProbeBlockedError(RuntimeError):
    """主机不在授权范围 / 缺失授权记录：探针必须记录阻断，绝不伪造存活。"""


@dataclass(frozen=True)
class ProbeRecord:
    """单次物理探测的确定性事实记录。"""

    host: str
    scheme: str
    url: str
    is_live: bool
    status_code: int = 0
    content_type: str = ""
    server: str = ""
    powered_by: str = ""
    title: str = ""
    content_length: int = 0
    content_hash: str = ""
    location: str = ""
    error: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class HostProbeResult:
    """单主机跨协议探测聚合结果（保留所有尝试，供审计复核）。"""

    host: str
    is_live: bool
    live_record: Optional[ProbeRecord] = None
    attempts: List[ProbeRecord] = field(default_factory=list)
    blocked_reason: str = ""

    def to_dict(self) -> dict:
        return {
            "host": self.host,
            "is_live": self.is_live,
            "blocked_reason": self.blocked_reason,
            "live_record": self.live_record.to_dict() if self.live_record else None,
            "attempts": [a.to_dict() for a in self.attempts],
        }


def normalize_host_entry(raw: str) -> str:
    """
    解析主机清单单行 -> 规范化主机名。

    接受：`example.com`、`https://example.com/path`、`example.com:8443`、`EXAMPLE.com.`
    拒绝（Fail-Closed）：空行之外的非法值、通配符 `*`、URL 路径中的多主机。
    """
    text = (raw or "").strip()
    if not text or text.startswith("#"):
        raise ValueError("empty or comment line")
    if "://" in text:
        text = urlsplit(text).hostname or ""
    else:
        # 去掉可能的 :port 与尾随点
        text = text.split("/", 1)[0]
        if ":" in text and text.count(":") == 1:
            text = text.split(":", 1)[0]
    return _normalize_host(text)


def extract_title(body_text: str) -> str:
    """从响应体提取 <title>，按字符截断；不解析 JS，不做任何推断。"""
    if not body_text:
        return ""
    match = _TITLE_RE.search(body_text)
    if not match:
        return ""
    cleaned = html.unescape(match.group(1))
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return cleaned[:_TITLE_MAX]


def build_host_scope(
    host: str,
    authorization_record: Optional[CanaryAuthorizationRecord],
    allowed_methods: Sequence[str] = ("GET", "HEAD"),
) -> ResearchScope:
    """
    为单主机构造精确授权范围（ADR 0011：不做后缀自动授权）。

    运行时范围只含该主机本身；授权覆盖由 `RoEEnforcementGate` 用授权记录
    精确匹配判定——未列名的主机在物理发包前即被拒绝。
    """
    return ResearchScope(
        target_domain=host,
        included_subdomains=[],
        allowed_methods=list(allowed_methods),
        allow_destructive=False,
        authorization_record=authorization_record,
    )


class HostProbeEngine:
    """确定性主机存活探针（单主机一次构造 transport，避免跨范围复用）。"""

    def __init__(
        self,
        authorization_record: Optional[CanaryAuthorizationRecord] = None,
        timeout_seconds: int = 8,
        delay_seconds: float = 1.0,
        scheme_order: Sequence[str] = DEFAULT_SCHEME_ORDER,
        transport_factory: Optional[Callable[[ResearchScope], HttpTransport]] = None,
        sleeper: Callable[[float], None] = time.sleep,
    ) -> None:
        self.authorization_record = authorization_record
        self.timeout_seconds = timeout_seconds
        self.delay_seconds = delay_seconds
        self.scheme_order = tuple(scheme_order)
        self.sleeper = sleeper
        self._capability = canonical_capability_context("curl")
        self._transport_factory = transport_factory or self._default_transport
        self.request_count = 0

    def _default_transport(self, scope: ResearchScope) -> HttpTransport:
        return HttpTransport(
            scope=scope,
            default_timeout=self.timeout_seconds,
            skill_context=self._capability,
        )

    def _probe_once(
        self, transport: HttpTransport, host: str, scheme: str, port: Optional[int] = None
    ) -> ProbeRecord:
        authority = f"{host}:{port}" if port else host
        url = f"{scheme}://{authority}/"
        try:
            response = transport.request("GET", url, timeout=self.timeout_seconds)
        except (OutOfScopeError, RoEBoundaryViolationError, AuthorizationPrerequisiteError):
            # 门禁在物理发包前拒绝：不产生物理请求，也不计入请求数。
            raise
        except Exception as exc:  # 网络层失败 = 事实，不是异常出口
            self.request_count += 1
            return ProbeRecord(
                host=host,
                scheme=scheme,
                url=url,
                is_live=False,
                error=f"{type(exc).__name__}: {exc}",
            )

        status = int(response.status_code or 0)
        self.request_count += 1
        transport_status = str(getattr(response, "status", "") or "")
        transport_error = str(getattr(response, "error_message", "") or "")
        headers = {str(k).lower(): str(v) for k, v in (response.headers or {}).items()}
        body = response.text or ""
        raw = response.raw_bytes or b""
        digest = hashlib.sha256(raw).hexdigest() if raw else ""
        return ProbeRecord(
            host=host,
            scheme=scheme,
            url=url,
            is_live=status > 0,
            status_code=status,
            content_type=headers.get("content-type", ""),
            server=headers.get("server", ""),
            powered_by=headers.get("x-powered-by", ""),
            title=extract_title(body),
            content_length=len(raw),
            content_hash=digest,
            # 重定向只做观测记录，绝不跟随（跨主机跳转会击穿授权边界）。
            location=headers.get("location", ""),
            error=(
                ""
                if status
                else (transport_error or f"TRANSPORT_{transport_status or 'NO_STATUS'}")
            ),
        )

    def probe_host(self, host: str, port: Optional[int] = None) -> HostProbeResult:
        """
        探测单主机：按协议顺序尝试，首个拿到 HTTP 状态码即收敛。

        `port` 为非标准端口（可选）；授权范围始终按**裸主机名**做精确匹配，
        端口不参与授权判定（端口仅影响物理可达性，不扩大主机边界）。
        """
        scope = build_host_scope(host, self.authorization_record)
        transport = self._transport_factory(scope)
        attempts: List[ProbeRecord] = []
        for index, scheme in enumerate(self.scheme_order):
            try:
                record = self._probe_once(transport, host, scheme, port)
            except (OutOfScopeError, RoEBoundaryViolationError) as exc:
                return HostProbeResult(
                    host=host,
                    is_live=False,
                    attempts=attempts,
                    blocked_reason=f"{type(exc).__name__}: {exc}",
                )
            except AuthorizationPrerequisiteError as exc:
                return HostProbeResult(
                    host=host,
                    is_live=False,
                    attempts=attempts,
                    blocked_reason=f"{type(exc).__name__}: {exc}",
                )
            attempts.append(record)
            if record.is_live:
                return HostProbeResult(
                    host=host, is_live=True, live_record=record, attempts=attempts
                )
            if index + 1 < len(self.scheme_order) and self.delay_seconds:
                self.sleeper(self.delay_seconds)
        return HostProbeResult(host=host, is_live=False, attempts=attempts)

    def probe_hosts(self, hosts: Iterable[str]) -> List[HostProbeResult]:
        """
        批量探测（确定性顺序 + 主机间节流）。

        重复主机按首次出现去重，保持输入顺序；输出顺序与输入一致。
        """
        seen: set[str] = set()
        ordered: List[str] = []
        for raw in hosts:
            host = raw.strip()
            if not host or host in seen:
                continue
            seen.add(host)
            ordered.append(host)

        results: List[HostProbeResult] = []
        for index, host in enumerate(ordered):
            results.append(self.probe_host(host))
            if index + 1 < len(ordered) and self.delay_seconds:
                self.sleeper(self.delay_seconds)
        return results


def load_hosts_file(path: Path | str) -> List[str]:
    """读取主机清单（每行一个），规范化并去重，保留输入顺序。"""
    p = Path(path)
    if not p.is_file():
        raise FileNotFoundError(f"Host list not found: {p}")
    hosts: List[str] = []
    seen: set[str] = set()
    for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
        if not line.strip() or line.strip().startswith("#"):
            continue
        try:
            host = normalize_host_entry(line)
        except ValueError:
            continue
        if host in seen:
            continue
        seen.add(host)
        hosts.append(host)
    return hosts


def _atomic_write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(content, encoding="utf-8")
    tmp.replace(path)


def write_probe_artifacts(
    results: Sequence[HostProbeResult], out_dir: Path | str
) -> dict[str, Path]:
    """
    落盘探针产物：

    - `probe.jsonl`      : 全量事实（每次协议尝试 + 阻断原因）
    - `live_hosts.jsonl` : 存活主机（仅 status>0），供后续爬取/下载消费
    - `probe-summary.json`: 统计汇总（确定性排序）
    """
    directory = Path(out_dir)
    directory.mkdir(parents=True, exist_ok=True)

    probe_lines = [
        json.dumps(r.to_dict(), ensure_ascii=False, sort_keys=True) for r in results
    ]
    live_lines = [
        json.dumps(
            {
                "host": r.host,
                "url": r.live_record.url,
                "scheme": r.live_record.scheme,
                "status_code": r.live_record.status_code,
                "title": r.live_record.title,
                "server": r.live_record.server,
                "content_hash": r.live_record.content_hash,
            },
            ensure_ascii=False,
            sort_keys=True,
        )
        for r in results
        if r.is_live and r.live_record is not None
    ]

    summary = {
        "total_hosts": len(results),
        "live_hosts": sum(1 for r in results if r.is_live),
        "blocked_hosts": sum(1 for r in results if r.blocked_reason),
        "dead_hosts": sum(1 for r in results if not r.is_live and not r.blocked_reason),
        "hosts": [
            {
                "host": r.host,
                "is_live": r.is_live,
                "status_code": r.live_record.status_code if r.live_record else 0,
                "blocked_reason": r.blocked_reason,
            }
            for r in results
        ],
    }

    probe_path = directory / "probe.jsonl"
    live_path = directory / "live_hosts.jsonl"
    summary_path = directory / "probe-summary.json"
    _atomic_write(probe_path, "\n".join(probe_lines) + ("\n" if probe_lines else ""))
    _atomic_write(live_path, "\n".join(live_lines) + ("\n" if live_lines else ""))
    _atomic_write(summary_path, json.dumps(summary, ensure_ascii=False, indent=2) + "\n")
    return {
        "probe": probe_path,
        "live_hosts": live_path,
        "summary": summary_path,
    }

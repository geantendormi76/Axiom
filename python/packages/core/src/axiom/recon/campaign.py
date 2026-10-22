# -*- coding: utf-8 -*-
"""
Axiom Campaign 编排支撑 (Campaign Support)

职责：
    多主机批处理的确定性支撑件：主机条目解析、跨运行去重底账、执行指标读取、
    WAF/传输失败停机判定、汇总渲染。**本模块不发起任何网络请求**。

设计：
    - 去重底账按 `fingerprint` 记录历史发现，跨运行传递 `known_fingerprints`；
    - 停机判定只看物理观测（403/406/429 计数、无响应占比），不做主观推断；
    - 汇总是纯函数：同一 records 永远产出同一 Markdown。
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import urlsplit

from axiom.brain.scope import _normalize_host

WAF_STATUS_CODES = frozenset({403, 406, 429})
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})


def parse_host_entry(raw: str) -> Tuple[str, Optional[int]]:
    """
    解析主机清单单行 -> `(host, port|None)`。

    接受：`example.com`、`example.com:8443`、`https://example.com:8443/path`。
    拒绝（Fail-Closed）：空行/注释、非法主机名、非数字端口、IPv6 字面量。
    """
    text = (raw or "").strip()
    if not text or text.startswith("#"):
        raise ValueError("empty or comment line")

    port: Optional[int] = None
    if "://" in text:
        parts = urlsplit(text)
        host = parts.hostname or ""
        port = parts.port
    else:
        authority = text.split("/", 1)[0]
        if authority.startswith("["):
            raise ValueError(f"IPv6 literal not supported: {raw!r}")
        if ":" in authority:
            host_part, port_part = authority.rsplit(":", 1)
            if not port_part.isdigit():
                raise ValueError(f"invalid port in host entry: {raw!r}")
            host, port = host_part, int(port_part)
        else:
            host = authority

    normalized = _normalize_host(host)
    if port is not None and not (1 <= port <= 65535):
        raise ValueError(f"port out of range: {port}")
    return normalized, port


def is_loopback(host: str) -> bool:
    return host in LOOPBACK_HOSTS or host.startswith("127.")


def load_host_entries(path: Path | str) -> List[Tuple[str, Optional[int]]]:
    """读取主机清单（去重保序）。"""
    p = Path(path)
    if not p.is_file():
        raise FileNotFoundError(f"Host list not found: {p}")
    entries: List[Tuple[str, Optional[int]]] = []
    seen: set[Tuple[str, Optional[int]]] = set()
    for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
        try:
            entry = parse_host_entry(line)
        except ValueError:
            continue
        if entry in seen:
            continue
        seen.add(entry)
        entries.append(entry)
    return entries


@dataclass
class CampaignLedger:
    """跨运行去重底账（fingerprint -> 最近一次记录）。"""

    path: Path
    fingerprints: Dict[str, Dict[str, Any]] = field(default_factory=dict)

    @classmethod
    def load(cls, path: Path | str) -> "CampaignLedger":
        target = Path(path)
        if not target.is_file():
            return cls(path=target)
        try:
            data = json.loads(target.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise ValueError(f"Campaign ledger is not valid JSON: {target}: {exc}") from exc
        entries = data.get("fingerprints") if isinstance(data, dict) else None
        if not isinstance(entries, dict):
            raise ValueError(f"Campaign ledger has invalid shape: {target}")
        return cls(path=target, fingerprints=dict(entries))

    def known_fingerprints(self) -> List[str]:
        return sorted(self.fingerprints)

    def record(self, finding: Dict[str, Any], host: str, run_id: str) -> None:
        fingerprint = str(finding.get("fingerprint") or "").strip()
        if not fingerprint:
            return
        self.fingerprints[fingerprint] = {
            "host": host,
            "title": str(finding.get("title") or ""),
            "verdict": str(finding.get("verdict") or ""),
            "severity": str(finding.get("severity") or ""),
            "run_id": run_id,
            "recorded_at": datetime.now(timezone.utc).isoformat(),
        }

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "version": 1,
            "updated_at": datetime.now(timezone.utc).isoformat(),
            "fingerprints": dict(sorted(self.fingerprints.items())),
        }
        tmp = self.path.with_suffix(self.path.suffix + ".tmp")
        tmp.write_text(
            json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
        tmp.replace(self.path)


def read_execution_metrics(path: Path | str) -> Dict[str, Any]:
    """
    从 `execution.jsonl`（每行一个已落盘 task）提取客观执行指标。

    缺失文件返回零值指标（不伪造成功）。
    """
    metrics: Dict[str, Any] = {
        "tasks": 0,
        "probes": 0,
        "status_codes": {},
        "waf_hits": 0,
        "transport_errors": 0,
    }
    target = Path(path)
    if not target.is_file():
        return metrics

    status_counts: Dict[str, int] = {}
    for line in target.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue
        metrics["tasks"] += 1
        responses = record.get("responses") or {}
        codes = responses.get("status_codes") or []
        if isinstance(codes, list):
            for code in codes:
                try:
                    value = int(code)
                except (TypeError, ValueError):
                    continue
                metrics["probes"] += 1
                status_counts[str(value)] = status_counts.get(str(value), 0) + 1
                if value in WAF_STATUS_CODES:
                    metrics["waf_hits"] += 1
        final_code = responses.get("final_status_code")
        runner_status = str((record.get("execution") or {}).get("runner_status") or "")
        try:
            final_value = int(final_code) if final_code is not None else 0
        except (TypeError, ValueError):
            final_value = 0
        # 传输失败只认两种客观事实：
        #   1) runner 明确未 completed；
        #   2) 有请求发出（codes 非空）但最终无状态码。
        # detector-only 任务的 research loop 本来不发请求（codes 为空、final=0），
        # 不得计为传输失败（检测阶段指标由 detection-metrics.json 提供）。
        attempted = bool(codes)
        runner_failed = runner_status not in ("completed", "")
        if runner_failed or (final_value == 0 and attempted):
            metrics["transport_errors"] += 1

    metrics["status_codes"] = dict(sorted(status_counts.items()))
    return metrics


def read_detection_metrics(path: Path | str) -> Dict[str, Any]:
    """
    读取 `detection-metrics.json`（检测阶段物理观测）。

    缺失或损坏时返回零值；绝不把"没有文件"当成"没有 WAF"以外的任何结论。
    """
    zero: Dict[str, Any] = {
        "probes": 0,
        "waf_hits": 0,
        "transport_errors": 0,
        "status_codes": {},
    }
    target = Path(path)
    if not target.is_file():
        return zero
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return zero
    if not isinstance(data, dict):
        return zero
    return {
        "probes": int(data.get("probes", 0) or 0),
        "waf_hits": int(data.get("waf_hits", 0) or 0),
        "transport_errors": int(data.get("transport_errors", 0) or 0),
        "status_codes": dict(data.get("status_codes") or {}),
    }


def merge_metrics(base: Dict[str, Any], extra: Dict[str, Any]) -> Dict[str, Any]:
    """把检测阶段指标并入执行指标（返回新字典）。"""
    merged = {
        "tasks": int(base.get("tasks", 0) or 0),
        "probes": int(base.get("probes", 0) or 0) + int(extra.get("probes", 0) or 0),
        "waf_hits": int(base.get("waf_hits", 0) or 0) + int(extra.get("waf_hits", 0) or 0),
        "transport_errors": int(base.get("transport_errors", 0) or 0)
        + int(extra.get("transport_errors", 0) or 0),
        "status_codes": dict(base.get("status_codes") or {}),
    }
    for code, count in (extra.get("status_codes") or {}).items():
        merged["status_codes"][str(code)] = (
            merged["status_codes"].get(str(code), 0) + int(count)
        )
    merged["status_codes"] = dict(sorted(merged["status_codes"].items()))
    return merged


def stop_reason(
    metrics: Dict[str, Any],
    stop_on_waf: int,
    min_probes: int = 10,
    max_transport_error_ratio: float = 0.5,
) -> Optional[str]:
    """返回停机原因码；`None` 表示继续。"""
    if stop_on_waf and metrics.get("waf_hits", 0) >= stop_on_waf:
        return "WAF_OR_RATE_LIMIT"
    probes = int(metrics.get("probes", 0) or 0)
    errors = int(metrics.get("transport_errors", 0) or 0)
    if probes >= min_probes and probes > 0 and errors / probes >= max_transport_error_ratio:
        return "TRANSPORT_FAILURE_RATE"
    return None


def _fmt(value: Any) -> str:
    return str(value) if value not in (None, "") else "-"


def render_summary(
    records: Sequence[Dict[str, Any]],
    ledger: CampaignLedger,
    authorization_id: str = "",
    stopped_reason: str = "",
    generated_at: Optional[str] = None,
) -> str:
    """渲染 campaign 汇总（除生成时间外，同一输入产出同一 Markdown）。"""
    stamp = generated_at or datetime.now(timezone.utc).isoformat()
    lines = [
        "# Axiom Campaign Summary",
        "",
        f"- Generated: `{stamp}`",
        f"- Authorization: `{authorization_id or 'unset'}`",
        f"- Hosts requested: `{len(records)}`",
    ]
    if stopped_reason:
        lines.append(f"- Campaign stopped early: **{stopped_reason}**")
    lines.extend(
        [
            "",
            "## Per-host results",
            "",
            "| Host | Status | Live URL | URLs | JS | Tasks | Probes | 403/429 | Transport err | Confirmed | Needs validation |",
            "|---|---|---|---|---|---|---|---|---|---|---|",
        ]
    )
    for record in records:
        metrics = record.get("metrics") or {}
        lines.append(
            "| {host} | {status} | {url} | {urls} | {js} | {tasks} | {probes} | {waf} | {err} | {confirmed} | {needs} |".format(
                host=record.get("host", "-"),
                status=record.get("status", "-"),
                url=record.get("live_url", "-") or "-",
                urls=record.get("url_assets", 0),
                js=record.get("js_assets", 0),
                tasks=record.get("task_count", 0),
                probes=metrics.get("probes", 0),
                waf=metrics.get("waf_hits", 0),
                err=metrics.get("transport_errors", 0),
                confirmed=record.get("confirmed", 0),
                needs=record.get("needs_validation", 0),
            )
        )

    confirmed_rows: List[str] = []
    for record in records:
        for finding in record.get("findings", []):
            if str(finding.get("verdict")) != "confirmed":
                continue
            confirmed_rows.append(
                "| {host} | {severity} | {title} | `{fp}` |".format(
                    host=record.get("host", "-"),
                    severity=_fmt(finding.get("severity")),
                    title=str(finding.get("title") or "-").replace("|", "\\|"),
                    fp=str(finding.get("fingerprint") or "-"),
                )
            )
    lines.extend(["", "## Confirmed findings", ""])
    if confirmed_rows:
        lines.extend(
            [
                "| Host | Severity | Title | Fingerprint |",
                "|---|---|---|---|",
                *confirmed_rows,
            ]
        )
    else:
        lines.append("_No confirmed findings in this campaign._")

    lines.extend(
        [
            "",
            "## Notes",
            "",
            f"- Dedup ledger entries: `{len(ledger.fingerprints)}` (`{ledger.path.name}`)",
            "- Per-host artifacts: `recon/`, `tasks.json`, `js/`, `js-manifest.jsonl`, `audit/`.",
            "- Submission flow is manual: review `audit/BOUNTY-SUBMISSION.md` per host, "
            "complete the checklist, then submit on the platform.",
        ]
    )
    for record in records:
        if record.get("reason"):
            lines.append(f"- `{record.get('host')}`: {record.get('reason')}")
    return "\n".join(lines) + "\n"


def write_summary(path: Path | str, content: str) -> Path:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_suffix(target.suffix + ".tmp")
    tmp.write_text(content, encoding="utf-8")
    tmp.replace(target)
    return target


def collect_findings(findings_json: Path | str) -> List[Dict[str, Any]]:
    """读取 `findings.json` 的 findings 列表（缺失时返回空）。"""
    target = Path(findings_json)
    if not target.is_file():
        return []
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return []
    findings = data.get("findings") if isinstance(data, dict) else data
    return [f for f in (findings or []) if isinstance(f, dict)]


def iter_finding_summaries(findings: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """提取汇总所需的 findings 精简字段（保序）。"""
    return [
        {
            "title": item.get("title"),
            "severity": item.get("severity"),
            "verdict": item.get("verdict"),
            "fingerprint": item.get("fingerprint"),
        }
        for item in findings
    ]

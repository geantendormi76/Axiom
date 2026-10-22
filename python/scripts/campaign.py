#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Axiom Campaign 编排器 (Multi-host Recon → Detect → Dossier)

一条命令完成单主机到多主机的固定管线：

    hosts.txt
      → 存活探针 (recon_probe 内核)
      → 有界爬取 (recon_crawl 内核)
      → JS 存证下载 (JavaScriptDownloader)
      → 任务构造 (URL query + AST)
      → 检测审计 (run_targeted_audit.run_pipeline)
      → 汇总 (campaign-summary.md) + 跨运行去重底账

铁律：
    - 每个主机独立 `ResearchScope`（精确匹配，ADR 0011）；
    - 未覆盖主机在**任何物理请求之前**标记 skipped，不制造噪声；
    - 全局速率/并发约束作用于全部出网；
    - WAF/传输失败达到阈值即停机，剩余主机标记 stopped；
    - 不自动提交：每个 host 产出 `audit/BOUNTY-SUBMISSION.md` 供人工补证上传。

退出码：0 完成（至少一个 host 处理）；1 参数/环境错误；2 全部被阻断；3 触发停机。
"""

from __future__ import annotations

import argparse
import json
import sys
import traceback
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

REPO_ROOT = Path(__file__).resolve().parents[2]
SRC_DIR = REPO_ROOT / "python" / "packages" / "core" / "src"
SCRIPTS_DIR = Path(__file__).resolve().parent
for candidate in (str(SRC_DIR), str(SCRIPTS_DIR)):
    if candidate not in sys.path:
        sys.path.insert(0, candidate)

from axiom.brain.scope import load_authorization_record  # noqa: E402
from axiom.recon.campaign import (  # noqa: E402
    CampaignLedger,
    collect_findings,
    merge_metrics,
    is_loopback,
    iter_finding_summaries,
    load_host_entries,
    read_detection_metrics,
    read_execution_metrics,
    render_summary,
    stop_reason,
    write_summary,
)
from axiom.recon.crawl import CrawlConfig, Crawler, write_crawl_artifacts  # noqa: E402
from axiom.recon.discovery import (  # noqa: E402
    ContentDiscovery,
    DiscoveryConfig,
    write_discovery_artifacts,
)
from axiom.recon.download import JavaScriptDownloader  # noqa: E402
from axiom.recon.mining import load_param_wordlist, mine_task_parameters  # noqa: E402
from axiom.recon.graphql import (  # noqa: E402
    fetch_introspection,
    graphql_fields,
    load_graphql_schema,
)
from axiom.recon.openapi import (  # noqa: E402
    discover_openapi,
    load_openapi,
    openapi_operations,
)
from axiom.recon.probe import (  # noqa: E402
    HostProbeEngine,
    build_host_scope,
    write_probe_artifacts,
)
from axiom.recon.tasks import (  # noqa: E402
    is_static_asset,
    merge_tasks,
    prioritize_tasks,
    tasks_from_forms,
    tasks_from_graphql,
    tasks_from_js_files,
    tasks_from_openapi,
    tasks_from_urls,
    write_tasks,
)
from axiom.tools.capability import canonical_capability_context  # noqa: E402
from axiom.tools.ratelimit import (  # noqa: E402
    configure_global_concurrency,
    configure_global_rate_limit,
    reset_global_concurrency,
    reset_global_rate_limit,
)
from axiom.tools.transport import HttpTransport  # noqa: E402
from run_targeted_audit import run_pipeline  # noqa: E402


def parse_args(args: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Axiom 多主机 Campaign（侦察 → 检测 → 提交草稿）"
    )
    parser.add_argument("--hosts", type=Path, required=True, help="主机清单（每行 host / host:port / URL）")
    parser.add_argument("--out-root", type=Path, required=True, help="Campaign 输出根目录")
    parser.add_argument("--authorization-record", type=Path, default=None, help="法定授权凭证 JSON")
    parser.add_argument("--max-hosts", type=int, default=0, help="最多处理主机数（0=不限）")
    parser.add_argument("--timeout", type=int, default=8, help="单请求超时秒数（默认 8）")
    parser.add_argument("--rate-limit", type=float, default=1.0, help="全局最小请求间隔秒数（0=关闭）")
    parser.add_argument("--max-concurrency", type=int, default=4, help="全局同时在飞请求上限（0=不限制）")
    parser.add_argument("--max-probes", type=int, default=300, help="每端点检测请求总预算")
    parser.add_argument("--probes-per-param", type=int, default=0, help="每参数独立预算（0=共享总预算）")
    parser.add_argument("--detector-families", type=str, default="", help="限定检测族（逗号分隔）")
    parser.add_argument("--max-depth", type=int, default=2, help="爬取深度（默认 2）")
    parser.add_argument("--max-requests", type=int, default=200, help="每主机爬取请求上限")
    parser.add_argument("--max-pages", type=int, default=100, help="每主机 HTML 页面上限")
    parser.add_argument("--max-tasks-per-host", type=int, default=40, help="每主机送入审计的任务上限")
    parser.add_argument("--workers", type=int, default=4, help="JS 下载并发线程数")
    parser.add_argument("--discover", action="store_true", help="启用内容发现（词表 + 备份/source-map/配置探针）")
    parser.add_argument("--wordlist", type=Path, default=None, help="内容发现词表（SecLists 格式）")
    parser.add_argument("--discovery-max-requests", type=int, default=200, help="每主机内容发现请求上限")
    parser.add_argument("--mine-params", action="store_true", help="对无参任务做有界参数挖掘（SecLists）")
    parser.add_argument("--param-wordlist", type=Path, default=None, help="参数挖掘词表（默认 third_party SecLists）")
    parser.add_argument("--mine-limit", type=int, default=8, help="每任务最多补多少个候选参数")
    parser.add_argument("--openapi", type=Path, action="append", default=None, help="本地 OpenAPI/Swagger JSON/YAML（可重复）")
    parser.add_argument("--openapi-auto", action="store_true", help="通过统一出口探测常见 OpenAPI 路径")
    parser.add_argument("--graphql", type=Path, action="append", default=None, help="本地 GraphQL SDL/introspection JSON（可重复）")
    parser.add_argument("--graphql-endpoint", type=str, default="/graphql", help="GraphQL 端点路径")
    parser.add_argument("--graphql-auto", action="store_true", help="执行 GraphQL introspection（需 POST 授权）")
    parser.add_argument("--with-mutation", action="store_true", help="同时运行 F1-F9 变换族探测")
    parser.add_argument("--stop-on-waf", type=int, default=5, help="累计 403/406/429 达到该值即停机（0=不停）")
    return parser.parse_args(args)


_TASKABLE_CONTENT_TYPES = ("text/html", "application/json", "text/json", "application/xml", "text/xml", "text/plain")


def _taskable_discovery_url(hit: Any) -> bool:
    """内容发现命中是否值得进入检测：排除静态二进制/媒体，只保留文档/数据响应。"""
    if is_static_asset(hit.url):
        return False
    ctype = str(getattr(hit, "content_type", "") or "").lower()
    return any(token in ctype for token in _TASKABLE_CONTENT_TYPES)


def _audit_args(
    ns: argparse.Namespace,
    host: str,
    base_url: str,
    tasks_path: Path,
    audit_dir: Path,
    task_count: int,
    known: Sequence[str],
) -> argparse.Namespace:
    return argparse.Namespace(
        tasks=tasks_path,
        source_js=None,
        base_url=base_url,
        output_dir=audit_dir,
        target_domain=host,
        max_tasks=task_count,
        timeout=ns.timeout,
        authorization_record=ns.authorization_record,
        detectors=True,
        detector_families=ns.detector_families,
        max_probes=ns.max_probes,
        probes_per_param=ns.probes_per_param,
        skip_mutation=not ns.with_mutation,
        rate_limit=ns.rate_limit,
        max_concurrency=ns.max_concurrency,
        known_fingerprints=list(known),
    )


def run_host(
    ns: argparse.Namespace,
    host: str,
    port: Optional[int],
    auth_record: Any,
    ledger: CampaignLedger,
) -> Dict[str, Any]:
    """处理单主机；任何异常都收敛为 record.error，不中断 campaign。"""
    host_dir = ns.out_root / host
    recon_dir = host_dir / "recon"
    audit_dir = host_dir / "audit"
    record: Dict[str, Any] = {"host": host, "port": port, "status": "pending"}

    if auth_record is not None and not auth_record.is_valid_for(host) and not is_loopback(host):
        record.update(
            status="skipped_not_covered",
            reason="HOST_NOT_COVERED_BY_AUTHORIZATION_RECORD",
        )
        return record

    try:
        # 1) 存活探针
        engine = HostProbeEngine(
            authorization_record=auth_record,
            timeout_seconds=ns.timeout,
            delay_seconds=0.0,
        )
        probe_result = engine.probe_host(host, port=port)
        write_probe_artifacts([probe_result], recon_dir)

        if probe_result.blocked_reason:
            record.update(status="blocked", reason=probe_result.blocked_reason)
            return record
        if not probe_result.is_live or probe_result.live_record is None:
            record.update(status="no_live_host", reason="NO_HTTP_RESPONSE")
            return record

        live_url = probe_result.live_record.url.rstrip("/")
        # 边缘拦截预检：主页即返回 403/405/406/429 时，后续扫描只会拿到拦截页，
        # 直接把该主机标记为 edge_blocked，绝不把拦截页当资产。
        edge_status = int(probe_result.live_record.status_code or 0)
        if edge_status in (403, 405, 406, 429):
            record.update(
                status="edge_blocked",
                live_url=live_url,
                reason=f"EDGE_BLOCKED:{edge_status}",
            )
            return record
        record.update(status="live", live_url=live_url)

        scope = build_host_scope(host, auth_record)
        transport = HttpTransport(
            scope=scope,
            default_timeout=ns.timeout,
            skill_context=canonical_capability_context("curl"),
        )

        # 2) 有界爬取
        crawler = Crawler(
            transport=transport,
            scope=scope,
            target=host,
            config=CrawlConfig(
                max_depth=ns.max_depth,
                max_requests=ns.max_requests,
                max_pages=ns.max_pages,
                timeout=ns.timeout,
            ),
        )
        crawl_result = crawler.crawl([probe_result.live_record.url])
        write_crawl_artifacts(crawl_result, recon_dir)
        assets = crawl_result.assets
        url_assets = list(assets.urls) if assets else []
        js_assets = list(assets.javascript_assets) if assets else []
        record.update(
            url_assets=len(url_assets),
            js_assets=len(js_assets),
            crawl_requests=crawl_result.requests,
            budget_exhausted=crawl_result.budget_exhausted,
        )

        # 3) JS 存证下载
        js_dir = host_dir / "js"
        js_paths: List[Path] = []
        if js_assets:
            downloader = JavaScriptDownloader(
                output_dir=js_dir,
                target=host,
                scope=scope,
                timeout=float(max(ns.timeout, 15)),
                verify_tls=True,
            )
            manifest = downloader.download_batch(
                [asset.url for asset in js_assets],
                max_workers=max(1, ns.workers),
            )
            JavaScriptDownloader.save_manifest(manifest, host_dir / "js-manifest.jsonl")
            record.update(
                js_downloaded=manifest.total_success,
                js_skipped=manifest.total_skipped,
                js_failed=manifest.total_failed,
            )
            js_paths = sorted(
                p for p in js_dir.rglob("*.js") if p.is_file()
            )

        # 3.5) 内容发现（可选）：词表 + 备份/source-map/配置探针
        discovered_urls: List[str] = []
        if ns.discover:
            seeds = [a.url for a in url_assets] or [probe_result.live_record.url]
            discovery = ContentDiscovery(
                transport=transport,
                scope=scope,
                config=DiscoveryConfig(
                    max_requests=ns.discovery_max_requests,
                    timeout=ns.timeout,
                    stop_on_waf=ns.stop_on_waf,
                ),
            )
            discovery_result = discovery.run(
                base_url=live_url, wordlist_path=ns.wordlist, seed_urls=seeds
            )
            write_discovery_artifacts(discovery_result, recon_dir / "discovery")
            discovered_urls = [
                hit.url for hit in discovery_result.hits if _taskable_discovery_url(hit)
            ]
            record["discovery"] = discovery_result.to_summary()

        # 4) 任务构造（URL query + AST + 内容发现），合并去重后截断
        url_tasks = tasks_from_urls(
            [asset.url for asset in url_assets if not asset.is_javascript] + discovered_urls,
            host,
        )
        js_tasks = tasks_from_js_files(js_paths, target_host=host)
        form_tasks = tasks_from_forms(crawl_result.forms, host)
        openapi_tasks: List[Dict[str, object]] = []
        for spec_path in (ns.openapi or []):
            try:
                spec = load_openapi(spec_path)
                openapi_tasks.extend(
                    tasks_from_openapi(
                        openapi_operations(spec),
                        host,
                        source_file=str(spec_path),
                    )
                )
            except Exception as exc:
                record.setdefault("openapi_errors", []).append(
                    f"{spec_path}: {type(exc).__name__}: {exc}"
                )
        openapi_auto_used = False
        if ns.openapi_auto:
            discovered = discover_openapi(transport, live_url, timeout=ns.timeout)
            if discovered is not None:
                spec, spec_url = discovered
                openapi_tasks.extend(
                    tasks_from_openapi(
                        openapi_operations(spec),
                        host,
                        source_file=spec_url,
                    )
                )
                openapi_auto_used = True

        graphql_tasks: List[Dict[str, object]] = []
        if ns.graphql_auto:
            try:
                document = fetch_introspection(
                    transport,
                    f"{live_url}{ns.graphql_endpoint}",
                    timeout=ns.timeout,
                )
                graphql_tasks.extend(
                    tasks_from_graphql(
                        graphql_fields(document),
                        host,
                        endpoint=ns.graphql_endpoint,
                        source_file="graphql:introspection",
                    )
                )
            except Exception as exc:
                record["graphql_auto_error"] = f"{type(exc).__name__}: {exc}"
        for schema_path in (ns.graphql or []):
            try:
                document = load_graphql_schema(schema_path)
                graphql_tasks.extend(
                    tasks_from_graphql(
                        graphql_fields(document),
                        host,
                        endpoint=ns.graphql_endpoint,
                        source_file=str(schema_path),
                    )
                )
            except Exception as exc:
                record.setdefault("graphql_errors", []).append(
                    f"{schema_path}: {type(exc).__name__}: {exc}"
                )
        merged_tasks = merge_tasks(
            url_tasks, js_tasks, form_tasks, openapi_tasks, graphql_tasks
        )
        mined_tasks = 0
        if ns.mine_params:
            wordlist = load_param_wordlist(ns.param_wordlist)
            for task in merged_tasks:
                if task.get("extracted_params"):
                    continue
                if mine_task_parameters(task, wordlist, limit=ns.mine_limit):
                    mined_tasks += 1
        tasks = prioritize_tasks(merged_tasks)
        if ns.max_tasks_per_host and ns.max_tasks_per_host > 0:
            tasks = tasks[: ns.max_tasks_per_host]
        record.update(
            task_count=len(tasks),
            url_tasks=len(url_tasks),
            js_tasks=len(js_tasks),
            form_tasks=len(form_tasks),
            openapi_tasks=len(openapi_tasks),
            openapi_auto=openapi_auto_used,
            graphql_tasks=len(graphql_tasks),
            mined_tasks=mined_tasks,
        )
        if not tasks:
            record.update(status="no_tasks", reason="NO_ENDPOINTS_DERIVED")
            return record

        tasks_path = write_tasks(host_dir / "tasks.json", tasks)

        # 5) 检测审计（单物理出口 + 全局节流）
        rc = run_pipeline(
            _audit_args(
                ns,
                host,
                live_url,
                tasks_path,
                audit_dir,
                len(tasks),
                ledger.known_fingerprints(),
            )
        )
        record["audit_exit_code"] = rc

        # 6) 指标 / 发现 / 底账
        metrics = merge_metrics(
            read_execution_metrics(audit_dir / "execution.jsonl"),
            read_detection_metrics(audit_dir / "detection-metrics.json"),
        )
        findings = collect_findings(audit_dir / "findings.json")
        for finding in findings:
            ledger.record(finding, host, run_id=f"campaign:{host}")
        ledger.save()

        confirmed = [f for f in findings if str(f.get("verdict")) == "confirmed"]
        needs = [f for f in findings if str(f.get("verdict")) == "needs_validation"]
        record.update(
            status="processed",
            metrics=metrics,
            confirmed=len(confirmed),
            needs_validation=len(needs),
            findings=iter_finding_summaries(findings),
        )
        return record

    except Exception as exc:  # 单主机失败不得拖垮 campaign
        record.update(
            status="error",
            reason=f"{type(exc).__name__}: {exc}",
            trace=traceback.format_exc(limit=3),
        )
        return record


def main(args: Optional[List[str]] = None) -> int:
    ns = parse_args(args)
    entries = load_host_entries(ns.hosts)
    if not entries:
        print("❌ 主机清单为空或全部非法，未发出任何请求。")
        return 1
    if ns.max_hosts and ns.max_hosts > 0:
        entries = entries[: ns.max_hosts]

    ns.out_root.mkdir(parents=True, exist_ok=True)
    auth_record = load_authorization_record(ns.authorization_record)
    if auth_record is None:
        print("⚠️  无有效授权记录：外部主机将在物理发包前被阻断（回环除外）。")

    ledger = CampaignLedger.load(ns.out_root / "campaign-ledger.json")
    print(f"[*] 主机 {len(entries)} 个；已知指纹 {len(ledger.fingerprints)} 条")

    configure_global_rate_limit(ns.rate_limit)
    configure_global_concurrency(ns.max_concurrency)

    records: List[Dict[str, Any]] = []
    stopped = ""
    try:
        for index, (host, port) in enumerate(entries):
            if stopped:
                records.append(
                    {
                        "host": host,
                        "port": port,
                        "status": "stopped",
                        "reason": f"STOPPED_BY_CAMPAIGN:{stopped}",
                    }
                )
                continue
            record = run_host(ns, host, port, auth_record, ledger)
            records.append(record)
            metrics = record.get("metrics") or {}
            print(
                f"[{index + 1}/{len(entries)}] {host}"
                f"{':' + str(port) if port else ''} -> {record.get('status')}"
                f" tasks={record.get('task_count', 0)}"
                f" probes={metrics.get('probes', 0)}"
                f" confirmed={record.get('confirmed', 0)}"
                + (f" reason={record.get('reason')}" if record.get("reason") else "")
            )
            reason = stop_reason(metrics, ns.stop_on_waf)
            if reason:
                stopped = reason
                ledger.save()
    finally:
        reset_global_rate_limit()
        reset_global_concurrency()

    ledger.save()
    summary = render_summary(
        records,
        ledger,
        authorization_id=getattr(auth_record, "authorization_id", "") if auth_record else "",
        stopped_reason=stopped,
    )
    summary_path = write_summary(ns.out_root / "campaign-summary.md", summary)
    state_path = ns.out_root / "campaign-state.json"
    state_path.write_text(
        json.dumps({"records": records, "stopped_reason": stopped}, ensure_ascii=False, indent=2)
        + "\n",
        encoding="utf-8",
    )

    processed = sum(1 for r in records if r.get("status") == "processed")
    blocked = sum(
        1
        for r in records
        if r.get("status") in ("blocked", "skipped_not_covered", "edge_blocked")
    )
    print(f"[+] processed={processed} blocked={blocked} stopped={stopped or 'no'}")
    print(f"[+] 汇总: {summary_path}")
    print(f"[+] 底账: {ledger.path}")

    if stopped:
        return 3
    if processed == 0 and blocked == len(records):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

# -*- coding: utf-8 -*-
"""
Axiom 任务面构造（Recon → ResearchTask）

职责：
    把侦察产物（URL 资产 / 已下载 JavaScript）确定性地收敛为 `run_targeted_audit.py`
    直接消费的 task 字典列表，让"爬取 → 检测"不再需要人工拼接。

规则：
    - 只接受目标主机的**精确匹配** URL（ADR 0011）；
    - 参数名来自 URL query（保序去重）或 AST 提取结果；
    - 同 `(method, path)` 的任务合并参数；保留排序后首个 URL 的 query 串，
      使无参数检测（unauth / CORS）仍能命中带查询的真实端点；
    - 输出按 `(method, path)` 稳定排序，task_id / coverage_id 确定性生成。
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import unquote_plus, urlsplit

from axiom.ast.extractor import JSEndpointExtractor
from axiom.brain.scope import _normalize_host
from axiom.recon.katana import KatanaNormalizer
from axiom.recon.surface import (
    build_task_surface,
    is_valid_ast_path,
    merge_surfaces,
    rekey_surface,
)

DEFAULT_ATTACK_CLASS = "detector_sweep"

# 静态资源：不是"输入面"，不应消耗检测预算（JS 由 AST 单独处理）。
_STATIC_EXTENSIONS: frozenset[str] = frozenset({
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".bmp", ".avif",
    ".css", ".woff", ".woff2", ".ttf", ".otf", ".eot",
    ".mp4", ".webm", ".mp3", ".wav",
    ".pdf", ".zip", ".gz", ".tar", ".rar", ".7z", ".exe", ".dmg", ".apk",
    ".js", ".mjs", ".cjs", ".map",
})

# 缓存击穿参数：常见但非业务输入，不应视为"有待测参数"。
_CACHE_BUSTER_PARAMS: frozenset[str] = frozenset({
    "v", "ver", "version", "t", "ts", "time", "timestamp", "_", "cb", "cache",
    "r", "rand", "random", "aa", "from", "spm",
})


def is_static_asset(path: str) -> bool:
    """路径末段扩展名属于静态资源（含 JS/map）→ 不作为输入面任务。"""
    base = (path or "/").split("?", 1)[0].lower()
    return any(base.endswith(ext) for ext in _STATIC_EXTENSIONS)


def filter_meaningful_params(params: Sequence[str]) -> List[str]:
    """
    去掉缓存击穿参数与爬取伪影（如 HTML 实体残留 `amp;id`）。

    若全部都是噪声参数，返回空列表（不制造假输入面）。
    """
    meaningful: List[str] = []
    for name in params:
        lowered = name.lower()
        if lowered in _CACHE_BUSTER_PARAMS:
            continue
        if lowered.startswith("amp;") or lowered.startswith("#"):
            continue
        meaningful.append(name)
    return meaningful


def _query_param_names(query: str) -> List[str]:
    names: List[str] = []
    for segment in (query or "").split("&"):
        if not segment:
            continue
        name = unquote_plus(segment.split("=", 1)[0])
        if name and name not in names:
            names.append(name)
    return names


def _task(
    index: int,
    surface: Dict[str, object],
    attack_class: str,
    tags: Sequence[str],
) -> Dict[str, object]:
    """Build a deterministic task from a Phase 1 surface."""
    method = str(surface.get("method", "GET")).upper()
    path = str(surface.get("path", "/"))
    endpoint_id = f"{method}:{path}"
    data = dict(surface)
    data.update(
        {
            "task_id": f"T-{index:03d}",
            "coverage_id": f"cov-{index:03d}",
            "attack_class": attack_class,
            "endpoint_id": endpoint_id,
            "tags": list(tags),
        }
    )
    return data


def tasks_from_urls(
    urls: Iterable[str],
    target_host: str,
    attack_class: str = DEFAULT_ATTACK_CLASS,
) -> List[Dict[str, object]]:
    """URL 资产 -> 任务（参数名取自 query，保留 query 串）。"""
    target = _normalize_host(target_host)
    merged: Dict[str, Dict[str, object]] = {}

    for url in sorted({u.strip() for u in urls if u and u.strip()}):
        parts = urlsplit(url)
        if parts.scheme.lower() not in ("http", "https"):
            continue
        try:
            host = _normalize_host(parts.hostname or "")
        except ValueError:
            continue
        if host != target:
            continue
        canonical = KatanaNormalizer.canonicalize_url(url)
        if canonical is None:
            continue
        clean_url, _hostname, path = canonical
        if is_static_asset(path):
            continue
        raw_query = urlsplit(clean_url).query
        params = filter_meaningful_params(_query_param_names(raw_query)) if raw_query else []
        # 只有缓存击穿参数的 URL：丢弃 query，避免把 `?v=4` 当成输入面。
        query = raw_query if params else ""
        display_path = f"{path}?{query}" if query else path
        surface = build_task_surface(
            host=target,
            method="GET",
            path=display_path,
            params=params,
            source_file="recon/urls.jsonl",
            source="recon",
        )
        key = str(surface["route_id"])
        existing = merged.get(key)
        if existing is None:
            merged[key] = surface
        else:
            merge_surfaces(existing, surface)

    tasks: List[Dict[str, object]] = []
    for index, key in enumerate(sorted(merged), start=1):
        tasks.append(_task(index, merged[key], attack_class, ("recon",)))
    return tasks


def _js_endpoint_params(endpoint: object) -> List[str]:
    """AST 参数 -> 可测试参数名。

    D12: 模板字符串里的 query 值变量（如 `?q=${t}` 的 `t`）不是参数名；
    真实 query key（`q`）必须补入。路径模板参数（`/users/{userId}`）和
    GET 配置参数（`{params: {tenant_id}}`）保留。
    """
    path = str(getattr(endpoint, "path", "") or "")
    raw_params = [
        p for p in (getattr(endpoint, "extracted_params", None) or [])
        if isinstance(p, str) and p
    ]
    path_only, _, query = path.partition("?")
    path_params = set(re.findall(r"\{([^{}]+)\}", path_only))
    query_keys = set(_query_param_names(query))
    query_value_vars = set(
        re.findall(r"(?:^|&)[^=&]+=\{([^{}]+)\}", query)
    )

    params: List[str] = []
    for name in raw_params:
        if name in query_value_vars and name not in path_params and name not in query_keys:
            continue
        # 未解析的成员基址（如 host.server）不是参数名
        if "." in name and name not in path_params and name not in query_keys:
            continue
        if name not in params:
            params.append(name)
    for key in sorted(query_keys):
        if key not in params:
            params.append(key)
    return filter_meaningful_params(params)


def tasks_from_js_files(
    js_paths: Iterable[Path | str],
    extractor: Optional[JSEndpointExtractor] = None,
    attack_class: str = DEFAULT_ATTACK_CLASS,
    target_host: str = "",
) -> List[Dict[str, object]]:
    """已下载 JS 文件 -> 任务（方法/路径/参数取自 AST 提取结果）。"""
    active = extractor or JSEndpointExtractor()
    merged: Dict[str, Dict[str, object]] = {}

    for raw_path in sorted({str(p) for p in js_paths}):
        path_obj = Path(raw_path)
        if not path_obj.is_file():
            continue
        try:
            endpoints = active.parse_file(path_obj)
        except Exception:
            continue
        for endpoint in endpoints:
            method = (endpoint.method or "GET").upper()
            path = endpoint.path or "/"
            if is_static_asset(path) or not is_valid_ast_path(path):
                continue
            params = _js_endpoint_params(endpoint)
            surface = build_task_surface(
                host=target_host,
                method=method,
                path=path,
                params=params,
                source_file=path_obj.name,
                source="ast",
                line=int(getattr(endpoint, "line", 1) or 1),
                header_params=getattr(endpoint, "header_params", []) or [],
                cookie_params=getattr(endpoint, "cookie_params", []) or [],
            )
            key = str(surface["route_id"])
            existing = merged.get(key)
            if existing is None:
                merged[key] = surface
            else:
                merge_surfaces(existing, surface)

    tasks: List[Dict[str, object]] = []
    for index, key in enumerate(sorted(merged), start=1):
        tasks.append(_task(index, merged[key], attack_class, ("ast",)))
    return tasks


def tasks_from_forms(
    forms: Iterable[Dict[str, object]],
    target_host: str,
    attack_class: str = DEFAULT_ATTACK_CLASS,
) -> List[Dict[str, object]]:
    """HTML form descriptors -> tasks (GET query / POST form fields)."""
    target = _normalize_host(target_host)
    merged: Dict[str, Dict[str, object]] = {}
    for form in forms:
        action = str(form.get("action", ""))
        parts = urlsplit(action)
        if parts.scheme.lower() not in ("http", "https"):
            continue
        try:
            host = _normalize_host(parts.hostname or "")
        except ValueError:
            continue
        if host != target:
            continue
        method = str(form.get("method", "GET")).upper()
        if method not in {"GET", "POST"}:
            method = "GET"
        fields = [
            str(f.get("name"))
            for f in (form.get("fields") or [])
            if isinstance(f, dict) and f.get("name")
        ]
        if not fields:
            continue
        path = parts.path or "/"
        if parts.query:
            path = f"{path}?{parts.query}"
        location = "query" if method == "GET" else "form"
        surface = build_task_surface(
            host=target,
            method=method,
            path=path,
            params=fields,
            source_file=str(form.get("source_url", "form")),
            source="form",
            param_locations={name: location for name in fields},
        )
        key = str(surface["route_id"])
        existing = merged.get(key)
        if existing is None:
            merged[key] = surface
        else:
            merge_surfaces(existing, surface)
    tasks: List[Dict[str, object]] = []
    for index, key in enumerate(sorted(merged), start=1):
        tasks.append(_task(index, merged[key], attack_class, ("form",)))
    return tasks


def tasks_from_openapi(
    operations: Iterable[Dict[str, object]],
    target_host: str,
    attack_class: str = DEFAULT_ATTACK_CLASS,
    source_file: str = "openapi",
) -> List[Dict[str, object]]:
    """OpenAPI/Swagger operations -> tasks with explicit parameter locations."""
    target = _normalize_host(target_host)
    merged: Dict[str, Dict[str, object]] = {}
    for op in operations:
        method = str(op.get("method", "GET")).upper()
        path = str(op.get("path", "/"))
        if not path.startswith("/"):
            path = f"/{path}"
        params = [str(p) for p in (op.get("params") or [])]
        surface = build_task_surface(
            host=target,
            method=method,
            path=path,
            params=params,
            source_file=source_file,
            source="openapi",
            header_params=[str(h) for h in (op.get("header_params") or [])],
            cookie_params=[str(c) for c in (op.get("cookie_params") or [])],
            param_locations={
                str(k): str(v) for k, v in (op.get("param_locations") or {}).items()
            },
        )
        key = str(surface["route_id"])
        existing = merged.get(key)
        if existing is None:
            merged[key] = surface
        else:
            merge_surfaces(existing, surface)
    tasks: List[Dict[str, object]] = []
    for index, key in enumerate(sorted(merged), start=1):
        tasks.append(_task(index, merged[key], attack_class, ("openapi",)))
    return tasks


def tasks_from_graphql(
    fields: Iterable[str],
    target_host: str,
    endpoint: str = "/graphql",
    attack_class: str = DEFAULT_ATTACK_CLASS,
    source_file: str = "graphql",
) -> List[Dict[str, object]]:
    """Model the GraphQL endpoint and discovered fields; execution is Phase 3."""
    field_names = [str(f) for f in fields if f]
    if not field_names:
        return []
    surface = build_task_surface(
        host=_normalize_host(target_host),
        method="POST",
        path=endpoint,
        params=["query", "variables", "operationName"],
        source_file=source_file,
        source="graphql",
        param_locations={
            "query": "body",
            "variables": "body",
            "operationName": "body",
        },
    )
    task = _task(1, surface, attack_class, ("graphql",))
    task["graphql_fields"] = field_names
    return [task]


def _surface_from_task(task: Dict[str, object]) -> Dict[str, object]:
    """Reuse Phase 1 surface fields, or build one for legacy task dicts."""
    if task.get("route_id") and task.get("path_template"):
        return {
            "method": str(task.get("method", "GET")).upper(),
            "path": str(task.get("path", "/")),
            "path_template": str(task.get("path_template")),
            "route_id": str(task.get("route_id")),
            "route_key_params": dict(task.get("route_key_params") or {}),
            "parameters": list(task.get("parameters") or []),
            "parameter_ids": list(task.get("parameter_ids") or []),
            "sample_values": dict(task.get("sample_values") or {}),
            "extracted_params": list(task.get("extracted_params") or []),
            "header_params": list(task.get("header_params") or []),
            "cookie_params": list(task.get("cookie_params") or []),
            "source_file": str(task.get("source_file", "recon")),
            "line": int(task.get("line", 1) or 1),
            "source": str(task.get("source", "merged")),
            "graphql_fields": list(task.get("graphql_fields") or []),
        }
    return build_task_surface(
        host="",
        method=str(task.get("method", "GET")).upper(),
        path=str(task.get("path", "/")),
        params=[str(p) for p in (task.get("extracted_params") or [])],
        source_file=str(task.get("source_file", "recon")),
        source="merged",
        line=int(task.get("line", 1) or 1),
    )


def merge_tasks(*task_lists: Sequence[Dict[str, object]]) -> List[Dict[str, object]]:
    """按稳定 `route_id` 合并多来源任务；参数取并集并重新编号。"""
    merged: Dict[str, Dict[str, object]] = {}
    meta: Dict[str, Dict[str, object]] = {}
    for tasks in task_lists:
        for task in tasks:
            surface = _surface_from_task(task)
            key = str(surface["route_id"])
            if not task.get("route_id"):
                # Legacy task dict without host: match an existing host-specific
                # surface by method/template/route keys before creating a new one.
                for existing_key, existing in merged.items():
                    if (
                        existing.get("method") == surface.get("method")
                        and existing.get("path_template") == surface.get("path_template")
                        and existing.get("route_key_params") == surface.get("route_key_params")
                    ):
                        key = existing_key
                        rekey_surface(surface, existing_key)
                        break
            entry = merged.get(key)
            if entry is None:
                merged[key] = surface
                meta[key] = {
                    "attack_class": str(task.get("attack_class", DEFAULT_ATTACK_CLASS)),
                    "tags": list(task.get("tags") or []),
                }
            else:
                merge_surfaces(entry, surface)
                for tag in task.get("tags") or []:
                    if tag not in meta[key]["tags"]:
                        meta[key]["tags"].append(tag)

    tasks: List[Dict[str, object]] = []
    for index, key in enumerate(sorted(merged), start=1):
        tasks.append(
            _task(
                index,
                merged[key],
                str(meta[key]["attack_class"]),
                meta[key]["tags"],
            )
        )
    return tasks


def task_priority(task: Dict[str, object]) -> Tuple[int, str, str]:
    """
    任务价值排序键（越小越优先）：

    - 有提取参数（检测算子有输入面）+3；
    - API 形态路径（`/api` 前缀或包含 `/api/`）+2；
    - 静态 HTML 页面（`.html/.htm`）-2；
    - 站点根路径 `/` -1。

    目的：每主机任务预算有限时，先测“有参数的数据端点”，而不是营销页。
    """
    path = str(task.get("path", "/"))
    base_path = path.split("?", 1)[0].lower()
    params = filter_meaningful_params(task.get("extracted_params") or [])
    score = 0
    if params:
        score += 3
    if base_path.startswith("/api") or "/api/" in base_path:
        score += 2
    if base_path.endswith((".html", ".htm")):
        score -= 2
    if base_path in ("/", ""):
        score -= 1
    return (-score, base_path, str(task.get("method", "GET")).upper())


def prioritize_tasks(
    tasks: Sequence[Dict[str, object]],
) -> List[Dict[str, object]]:
    """按价值排序并重新编号（确定性）。"""
    ordered = sorted(tasks, key=task_priority)
    renumbered: List[Dict[str, object]] = []
    for index, task in enumerate(ordered, start=1):
        updated = dict(task)
        updated["task_id"] = f"T-{index:03d}"
        updated["coverage_id"] = f"cov-{index:03d}"
        renumbered.append(updated)
    return renumbered


def write_tasks(path: Path | str, tasks: Sequence[Dict[str, object]]) -> Path:
    """原子写入 tasks.json（数组格式，`run_targeted_audit --tasks` 直接消费）。"""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_suffix(target.suffix + ".tmp")
    tmp.write_text(
        json.dumps(list(tasks), ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    tmp.replace(target)
    return target

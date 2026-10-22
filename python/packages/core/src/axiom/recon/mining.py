# -*- coding: utf-8 -*-
"""Bounded parameter mining for Phase 1 (offline data, no network)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Dict, List, Optional, Sequence

from axiom.recon.surface import ROUTE_KEY_NAMES, add_parameters

DEFAULT_PARAM_WORDLIST = (
    Path(__file__).resolve().parents[6]
    / "third_party"
    / "seclists"
    / "Discovery"
    / "Web-Content"
    / "burp-parameter-names.txt"
)

_PRIORITY_PARAMS: tuple[str, ...] = (
    "id", "uid", "user_id", "userid", "account_id", "order_id", "item_id",
    "content_id", "tenant_id", "uuid", "gwid", "q", "query", "search",
    "keyword", "url", "next", "redirect", "return", "callback", "target",
    "file", "path", "filename", "download", "template", "tpl", "page",
)

_CACHE_BUSTER = frozenset({
    "v", "ver", "version", "t", "ts", "time", "timestamp", "_", "cb",
    "cache", "r", "rand", "random", "aa", "from", "spm",
})


def load_param_wordlist(
    path: Optional[Path | str] = None,
    limit: int = 2000,
) -> List[str]:
    """Load a bounded, deterministic parameter-name list."""
    file_path = Path(path) if path is not None else DEFAULT_PARAM_WORDLIST
    if not file_path.is_file():
        return []
    names: List[str] = []
    for line in file_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        name = line.strip()
        if not name or name.startswith("#"):
            continue
        if name.lower() in _CACHE_BUSTER or name.lower() in ROUTE_KEY_NAMES:
            continue
        if not re.search(r"[A-Za-z_]", name):
            continue
        if name not in names:
            names.append(name)
        if len(names) >= limit:
            break
    return names


def mine_task_parameters(
    task: Dict[str, object],
    wordlist: Sequence[str],
    limit: int = 8,
) -> List[str]:
    """Add a bounded candidate set to a parameterless task; never changes route_id."""
    method = str(task.get("method", "GET")).upper()
    path = str(task.get("path", "/"))
    path_only = path.split("?", 1)[0]
    if method != "GET" or path_only in {"", "/"}:
        return []
    if not any(token in path_only for token in ("/api", "/rest", "/graphql", "/v1", "/v2")):
        return []
    existing = {str(p.get("name")) for p in (task.get("parameters") or [])}
    # Prefer one canonical spelling per case-insensitive name; lowercase wins.
    deduped: Dict[str, str] = {}
    for name in wordlist:
        low = name.lower()
        if low in existing or low in ROUTE_KEY_NAMES:
            continue
        if low in _PRIORITY_PARAMS:
            deduped[low] = low
        elif low not in deduped or name == low:
            deduped[low] = name
    candidates = [
        name for name in deduped.values()
        if name.lower() in _PRIORITY_PARAMS
    ]
    candidates.sort(
        key=lambda name: (
            0 if name.lower() in _PRIORITY_PARAMS else 1,
            name.lower(),
        )
    )
    candidates = candidates[: max(0, limit)]
    if not candidates:
        return []
    return add_parameters(task, candidates, location="query", source="wordlist")

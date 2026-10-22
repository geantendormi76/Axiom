# -*- coding: utf-8 -*-
"""HTML form extraction for Phase 1 surface modeling (no network)."""

from __future__ import annotations

import hashlib
from html.parser import HTMLParser
from typing import Any, Dict, List
from urllib.parse import urljoin, urlsplit

_SKIP_INPUT_TYPES = frozenset({"submit", "button", "reset", "image", "file"})


class _FormParser(HTMLParser):
    def __init__(self, base_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.forms: List[Dict[str, Any]] = []
        self.current: Dict[str, Any] | None = None

    def handle_starttag(self, tag: str, attrs: List[tuple[str, str | None]]) -> None:
        values = {k.lower(): (v or "") for k, v in attrs}
        if tag.lower() == "form":
            action = values.get("action") or self.base_url
            method = (values.get("method") or "GET").upper()
            self.current = {
                "action": urljoin(self.base_url, action),
                "method": method if method in {"GET", "POST"} else "GET",
                "fields": [],
            }
            return
        if self.current is None:
            return
        if tag.lower() in {"input", "textarea", "select"}:
            name = values.get("name", "").strip()
            if not name:
                return
            input_type = (values.get("type") or tag).lower()
            if input_type in _SKIP_INPUT_TYPES:
                return
            field = {
                "name": name,
                "type": input_type,
                "value": values.get("value", ""),
            }
            if field not in self.current["fields"]:
                self.current["fields"].append(field)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "form" and self.current is not None:
            if self.current["fields"]:
                self.forms.append(self.current)
            self.current = None


def extract_forms(html: str, base_url: str) -> List[Dict[str, Any]]:
    """Return executable form descriptions with same-document resolution."""
    if not html:
        return []
    parser = _FormParser(base_url)
    try:
        parser.feed(html)
        parser.close()
    except Exception:
        return []
    seen: set[str] = set()
    forms: List[Dict[str, Any]] = []
    for form in parser.forms:
        action = str(form["action"])
        if urlsplit(action).scheme.lower() not in ("http", "https"):
            continue
        fields = [
            f for f in form["fields"]
            if isinstance(f.get("name"), str) and f["name"]
        ]
        fingerprint = hashlib.sha256(
            f"{form['method']}|{action}|{','.join(f['name'] for f in fields)}".encode()
        ).hexdigest()[:16]
        if fingerprint in seen:
            continue
        seen.add(fingerprint)
        forms.append(
            {
                "form_id": f"form-{fingerprint}",
                "action": action,
                "method": form["method"],
                "fields": fields,
                "source_url": base_url,
            }
        )
    return forms

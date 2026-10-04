# -*- coding: utf-8 -*-
"""Axiom 物理证据与主体血统契约 (100% Invar 原装)"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import hashlib
import json
from typing import Any, Dict, Optional

from axiom.ast.models import EndpointIR


@dataclass
class AuthPrincipal:
    """一等强类型认证主体画像 (First-Class Authentication Principal)"""
    principal_id: str
    role: str = "authenticated_user"
    tenant_id: Optional[str] = None
    token: Optional[str] = None
    credential_fingerprint: str = ""
    session_metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class HTTPRequestLog:
    """HTTP 发包原始请求快照"""
    method: str
    url: str
    headers: Dict[str, str] = field(default_factory=dict)
    body: Optional[Any] = None


@dataclass
class HTTPResponseLog:
    """HTTP 响应快照"""
    status_code: int
    headers: Dict[str, str] = field(default_factory=dict)
    body_preview: str = ""


@dataclass
class EvidenceRecord:
    """Invar 标准可追溯证据链记录对象 (Evidence Object)"""
    endpoint: EndpointIR
    request: HTTPRequestLog
    response: HTTPResponseLog
    run_id: str = "RUN-LOCAL-001"
    task_id: str = "TASK-001"
    attempt_id: int = 1
    evidence_id: str = ""
    observed_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    content_hash: str = ""
    principal: Optional[AuthPrincipal] = None
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def __post_init__(self) -> None:
        if not self.content_hash:
            self.content_hash = self.compute_content_hash()
        if not self.evidence_id:
            digest = self.content_hash[:32]
            self.evidence_id = f"ev:{self.run_id}:{self.attempt_id}:{digest}"

    def compute_content_hash(self) -> str:
        headers_str = json.dumps(self.request.headers, sort_keys=True, ensure_ascii=False)
        raw = f"{self.request.method.upper()}:{self.request.url}:{headers_str}:{self.response.status_code}:{self.response.body_preview}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

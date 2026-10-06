# -*- coding: utf-8 -*-
"""
Axiom 确定性 HTTP 传输层门面 (Canonical HttpTransport Façade)
对标系统宪法 P07（不建立第二执行器）:
所有实际网络发包 100% 委托由底层 Tool Gateway (CurlToolAdapter) 驱动，
杜绝任何平行执行路径或裸 subprocess/requests 发包。
"""
from __future__ import annotations

from dataclasses import dataclass, field
import json
from typing import Any, Dict, Optional
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

from axiom.brain.scope import ResearchScope
from axiom.tools.contracts import (
    HttpSendSpec,
    ToolExecutionPolicy,
    ToolRequest,
    ToolType,
)
from axiom.tools.curl_adapter import CurlToolAdapter


@dataclass(frozen=True)
class TransportResponse:
    """
    HTTP Transport 的确定性响应快照
    承载微观 HTTP 层事实，保持不可变性
    """
    status_code: int
    text: str
    headers: Dict[str, str] = field(default_factory=dict)
    raw_bytes: bytes = b""
    content_hash: str = ""


class HttpTransport:
    """
    Axiom 确定性 HTTP Transport 门面
    将上层业务调用请求无损转译为 ToolRequest，通过 CurlToolAdapter 物理出网
    """
    JSON_METHODS = frozenset({"POST", "PUT", "PATCH"})

    def __init__(self, scope: Optional[ResearchScope] = None, default_timeout: int = 10):
        self.scope = scope
        self.default_timeout = default_timeout

    def request(
        self,
        method: str,
        url: str,
        payload: Optional[Any] = None,
        headers: Optional[Dict[str, str]] = None,
        timeout: Optional[int] = None,
    ) -> TransportResponse:
        """
        统一发包入口：
        - 动词归一化；
        - POST/PUT/PATCH: 自动将 dict 载荷序列化为 JSON 二进制字节；
        - GET/DELETE 等: 自动将 dict 载荷转换为 URL Query 查询字符串；
        - 强制调用底层 CurlToolAdapter。
        """
        normalized_method = method.upper().strip()
        eff_headers = dict(headers or {})
        eff_url = url.strip()
        payload_bytes: Optional[bytes] = None

        if payload is not None:
            if normalized_method in self.JSON_METHODS:
                if isinstance(payload, bytes):
                    payload_bytes = payload
                elif isinstance(payload, str):
                    payload_bytes = payload.encode("utf-8")
                else:
                    payload_bytes = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                if "content-type" not in {k.lower() for k in eff_headers}:
                    eff_headers["Content-Type"] = "application/json"
            else:
                if isinstance(payload, dict):
                    parsed = urlparse(eff_url)
                    existing_qs = parse_qs(parsed.query)
                    # 将新字典参数合并追加
                    for k, v in payload.items():
                        existing_qs[str(k)] = [str(v)]
                    new_query = urlencode(existing_qs, doseq=True)
                    eff_url = urlunparse((
                        parsed.scheme,
                        parsed.netloc,
                        parsed.path,
                        parsed.params,
                        new_query,
                        parsed.fragment,
                    ))

        spec = HttpSendSpec(
            method=normalized_method,
            url=eff_url,
            headers=eff_headers,
            payload_bytes=payload_bytes,
        )

        eff_timeout = timeout if timeout is not None else self.default_timeout
        policy = ToolExecutionPolicy(timeout_seconds=eff_timeout, verify_tls=True)
        tool_req = ToolRequest(tool_type=ToolType.CURL, spec=spec, policy=policy)

        result = CurlToolAdapter.execute(tool_req, scope=self.scope)

        return TransportResponse(
            status_code=result.status_code or 0,
            text=result.response_body_text or "",
            headers=result.response_headers,
            raw_bytes=result.raw_bytes,
            content_hash=result.content_hash,
        )

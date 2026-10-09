# -*- coding: utf-8 -*-
"""
Axiom 确定性 HTTP 传输层门面 (Canonical HttpTransport Façade)
对标系统宪法 P07（不建立第二执行器）:
所有实际网络发包 100% 委托由底层 Tool Gateway (CurlToolAdapter) 驱动，
杜绝任何平行执行路径或裸 subprocess/requests 发包。
"""

import json
from dataclasses import dataclass, field
from typing import Any, Dict, Optional
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

from axiom.brain.scope import ResearchScope
from axiom.tools.contracts import (
    CapabilityEnforcementGate,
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

    def __init__(
        self,
        scope: Optional[ResearchScope] = None,
        default_timeout: int = 10,
        skill_context: Optional[Any] = None,
    ):
        self.scope = scope
        self.default_timeout = default_timeout
        self.skill_context = skill_context

    def request(
        self,
        method: str,
        url: str,
        payload: Any = None,
        headers: Optional[Dict[str, str]] = None,
        timeout: Optional[int] = None,
    ) -> TransportResponse:
        """
        统一发包入口：
        - 技能能力前置门禁断言 (Capability Check)；
        - 动词归一化；
        - POST/PUT/PATCH: 自动将 dict 载荷序列化为 JSON 二进制字节；
        - GET/DELETE 等: 自动将 dict 载荷转换为 URL Query 查询字符串；
        - 强制调用底层 CurlToolAdapter。
        """
        # 0. 若绑定了技能上下文，优先执行能力准入门禁校验
        if self.skill_context is not None:
            allowed = getattr(self.skill_context, "allowed_tools", None)
            name = getattr(self.skill_context, "name", None)
            CapabilityEnforcementGate.assert_tool_allowed(
                ToolType.CURL,
                allowed_tools=allowed,
                skill_name=name,
            )

        normalized_method = method.upper().strip()
        eff_headers = dict(headers or {})
        eff_url = url.strip()
        payload_bytes: Optional[bytes] = None

        if normalized_method in self.JSON_METHODS and payload is not None:
            if isinstance(payload, bytes):
                payload_bytes = payload
            elif isinstance(payload, str):
                payload_bytes = payload.encode("utf-8")
            else:
                eff_headers.setdefault("Content-Type", "application/json")
                payload_bytes = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        elif payload is not None:
            if isinstance(payload, dict):
                parsed = urlparse(eff_url)
                existing_qs = parse_qs(parsed.query)
                for k, v in payload.items():
                    if isinstance(v, list):
                        existing_qs[k] = [str(item) for item in v]
                    else:
                        existing_qs[k] = [str(v)]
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
        tool_req = ToolRequest(
            tool_type=ToolType.CURL,
            spec=spec,
            policy=policy,
            skill_context=self.skill_context,
        )

        result = CurlToolAdapter.execute(tool_req, scope=self.scope)

        return TransportResponse(
            status_code=result.status_code or 0,
            text=result.response_body_text or "",
            headers=result.response_headers,
            raw_bytes=result.raw_bytes,
            content_hash=result.content_hash,
        )

    # -------------------------------------------------------------------------
    # 鸭子类型 (Duck Typing) 门面便捷方法，兼容检测算子标准会话调用
    # -------------------------------------------------------------------------
    def get(
        self,
        url: str,
        params: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, str]] = None,
        timeout: Optional[int] = None,
        **kwargs: Any,
    ) -> TransportResponse:
        """GET 发包快捷门面"""
        return self.request("GET", url, payload=params, headers=headers, timeout=timeout)

    def post(
        self,
        url: str,
        data: Any = None,
        json: Any = None,
        headers: Optional[Dict[str, str]] = None,
        timeout: Optional[int] = None,
        **kwargs: Any,
    ) -> TransportResponse:
        """POST 发包快捷门面"""
        payload = json if json is not None else data
        return self.request("POST", url, payload=payload, headers=headers, timeout=timeout)

    def options(
        self,
        url: str,
        headers: Optional[Dict[str, str]] = None,
        timeout: Optional[int] = None,
        **kwargs: Any,
    ) -> TransportResponse:
        """OPTIONS 预检发包快捷门面"""
        return self.request("OPTIONS", url, headers=headers, timeout=timeout)

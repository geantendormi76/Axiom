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
from urllib.parse import parse_qs, urlencode, urljoin, urlparse, urlunparse

from axiom.brain.scope import ResearchScope, RoEEnforcementGate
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
    # 物理往返耗时（毫秒），来自 ToolResult.latency_ms；时间型盲注复验依赖它。
    latency_ms: float = 0.0
    # 物理执行状态与失败原因（TIMEOUT / FAILED / PARSE_FAILURE ...），用于诊断。
    status: str = ""
    error_message: str = ""


class HttpTransport:
    """
    Axiom 确定性 HTTP Transport 门面
    将上层业务调用请求无损转译为 ToolRequest，通过 CurlToolAdapter 物理出网
    """
    JSON_METHODS = frozenset({"POST", "PUT", "PATCH"})

    # 检测算子标准会话参数（requests.Session 兼容子集）到强类型契约的显式映射表。
    # 不在表内的参数一律 TypeError Fail-Closed：绝不静默丢弃（ADR 0005 无逃生后门）。
    SUPPORTED_SESSION_KWARGS = frozenset({"allow_redirects", "verify", "cookies"})

    # 浏览器语义重定向：303 恒转 GET；301/302 对非幂等动词转 GET；307/308 保持动词。
    _REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})

    @classmethod
    def _map_session_kwargs(cls, kwargs: Dict[str, Any]) -> Dict[str, Any]:
        """
        将 requests.Session 风格的关键字参数映射为 Axiom 强类型执行参数。

        - allow_redirects -> follow_redirects（缺省 False，与 curl 安全缺省一致）
        - verify          -> verify_tls（缺省 True，ADR 安全缺省，禁止静默降级）
        - cookies         -> Cookie 请求头（dict 或 str）

        未知关键字 -> TypeError（Fail-Closed，防止参数被静默吞掉造成行为漂移）。
        """
        unknown = sorted(set(kwargs) - cls.SUPPORTED_SESSION_KWARGS)
        if unknown:
            raise TypeError(
                "Unsupported session argument(s) for HttpTransport: "
                f"{unknown}. Supported: {sorted(cls.SUPPORTED_SESSION_KWARGS)}. "
                "Unknown arguments are rejected instead of being silently dropped "
                "(ADR 0005: no escape hatches, no silent behavior drift)."
            )

        mapped: Dict[str, Any] = {}
        if "allow_redirects" in kwargs:
            mapped["follow_redirects"] = bool(kwargs["allow_redirects"])
        if "verify" in kwargs:
            mapped["verify_tls"] = bool(kwargs["verify"])
        if "cookies" in kwargs:
            raw_cookies = kwargs["cookies"]
            if isinstance(raw_cookies, dict):
                mapped["cookie_header"] = "; ".join(
                    f"{k}={v}" for k, v in raw_cookies.items()
                )
            elif raw_cookies is None:
                mapped["cookie_header"] = None
            else:
                mapped["cookie_header"] = str(raw_cookies)
        return mapped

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
        follow_redirects: bool = False,
        verify_tls: bool = True,
        max_redirects: int = 3,
        **session_kwargs: Any,
    ) -> TransportResponse:
        """
        统一发包入口（支持显式受控重定向跟随）：
        - 授权范围存在性门禁 (Fail-Closed)：缺失 scope 时在构造请求前拒绝；
        - 能力准入 (allowed_tools) **不在本层判定**，统一由物理出口按 DEC-3 冻结顺序执行
          （Scope → RoE → 能力上下文 → allowed_tools），以保证异常优先级与出口一致；
        - 动词归一化；
        - POST/PUT/PATCH: 自动将 dict 载荷序列化为 JSON 二进制字节；
        - GET/DELETE 等: 自动将 dict 载荷转换为 URL Query 查询字符串；
        - 强制调用底层 CurlToolAdapter（物理边界无条件强制全部门禁）；
        - 重定向跟随**由本门面受限实现**（不复用 curl -L）：每次跳转都重新经过
          RoE 门禁，越界主机立即 OutOfScopeError，杜绝 `-L` 静默跨域逃逸。
        """
        mapped = self._map_session_kwargs(dict(session_kwargs))
        eff_follow = bool(mapped.get("follow_redirects", follow_redirects))
        eff_verify = bool(mapped.get("verify_tls", verify_tls))
        cookie_header = mapped.get("cookie_header")
        if cookie_header:
            headers = dict(headers or {})
            headers.setdefault("Cookie", cookie_header)

        current_method = method.upper().strip()
        current_url = url.strip()
        response = self._send_once(
            method=current_method,
            url=current_url,
            payload=payload,
            headers=headers,
            timeout=timeout,
            follow_redirects=False,
            verify_tls=eff_verify,
        )

        hops = 0
        while (
            eff_follow
            and response.status_code in self._REDIRECT_STATUSES
            and hops < max_redirects
        ):
            location = response.headers.get("location") or response.headers.get("Location")
            if not location:
                break
            next_url = urljoin(current_url, location.strip())
            if current_method not in ("GET", "HEAD"):
                if response.status_code == 303 or response.status_code in (301, 302):
                    current_method = "GET"
                    payload = None
            hops += 1
            # 逐跳重走完整门禁（RoE + 能力）：跨主机重定向在此处被硬拦截。
            current_url = next_url
            response = self._send_once(
                method=current_method,
                url=current_url,
                payload=payload,
                headers=headers,
                timeout=timeout,
                follow_redirects=False,
                verify_tls=eff_verify,
            )

        return response

    def _send_once(
        self,
        method: str,
        url: str,
        payload: Any = None,
        headers: Optional[Dict[str, str]] = None,
        timeout: Optional[int] = None,
        follow_redirects: bool = False,
        verify_tls: bool = True,
    ) -> TransportResponse:
        """单跳物理发包（不跟随重定向），强制经 Tool Gateway 出网。"""
        # 0. 授权范围存在性门禁（门面层前置拒绝）：缺失 scope 绝不得进入物理执行链。
        RoEEnforcementGate.assert_scope_present(self.scope)

        # 0b. 能力判定（skill_context 存在性 + allowed_tools）已下移到物理出口：
        #     门面提前判定会使能力异常抢先于 RoE 异常，破坏 DEC-3 冻结顺序。
        #     本层不得自行授予或拒绝能力，也不得伪造任何默认授权。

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
            follow_redirects=follow_redirects,
        )

        eff_timeout = timeout if timeout is not None else self.default_timeout
        policy = ToolExecutionPolicy(timeout_seconds=eff_timeout, verify_tls=verify_tls)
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
            latency_ms=result.latency_ms,
            status=str(getattr(result.status, "value", result.status) or ""),
            error_message=result.error_message or "",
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
        """GET 发包快捷门面（allow_redirects/verify/cookies 显式映射）"""
        return self.request(
            "GET", url, payload=params, headers=headers, timeout=timeout, **kwargs
        )

    def post(
        self,
        url: str,
        data: Any = None,
        json: Any = None,
        headers: Optional[Dict[str, str]] = None,
        timeout: Optional[int] = None,
        **kwargs: Any,
    ) -> TransportResponse:
        """POST 发包快捷门面（allow_redirects/verify/cookies 显式映射）"""
        payload = json if json is not None else data
        return self.request(
            "POST", url, payload=payload, headers=headers, timeout=timeout, **kwargs
        )

    def options(
        self,
        url: str,
        headers: Optional[Dict[str, str]] = None,
        timeout: Optional[int] = None,
        **kwargs: Any,
    ) -> TransportResponse:
        """OPTIONS 预检发包快捷门面"""
        return self.request("OPTIONS", url, headers=headers, timeout=timeout, **kwargs)

# -*- coding: utf-8 -*-
"""
Invar 权威工具网关契约 (Canonical Tool Gateway Contracts)
为外部成熟工具确立统一输入规范、凭据脱敏与隔离、物理原始物证、安全策略边界与技能能力权限执行门禁。
"""

from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, Any, Optional, Tuple, Sequence
import hashlib
import json


class ToolCapabilityViolationError(ValueError):
    """当尝试在未声明或未授权的技能上下文下调用底层工具时抛出"""


class ToolType(str, Enum):
    CURL = "CURL"
    FFUF = "FFUF"
    NUCLEI = "NUCLEI"
    KATANA = "KATANA"
    HTTPX = "HTTPX"
    PLAYWRIGHT = "PLAYWRIGHT"


class CapabilityEnforcementGate:
    """
    Invar / Pi 技能工具能力权限执行门禁 (Capability Enforcement Gate)
    严格符合 Pi Agent Skills Specification (allowed-tools 预授权清单)。
    在物理发包执行前一毫秒，校验请求工具是否显式包含在当前激活技能的预授权名单中。
    """

    @staticmethod
    def assert_skill_context_present(skill_context: Any, tool_type: Any = None) -> None:
        """
        【Fail-Closed 契约】强制断言技能能力上下文 (Capability Provenance) 已显式提供。

        缺失 skill_context 意味着本次物理调用没有任何可证明的工具授权来源，
        属能力授权缺失 (而非目标授权缺失)，因此复用 ToolCapabilityViolationError，
        不借用 RoE/授权范围类异常。
        拒绝必须发生在任何物理执行副作用（临时文件、子进程 spawn、socket）之前。
        """
        if skill_context is None:
            tool_str = (
                CapabilityEnforcementGate._normalize_tool_name(tool_type)
                if tool_type is not None else "<unspecified tool>"
            )
            raise ToolCapabilityViolationError(
                f"Capability violation: physical execution of tool '{tool_str}' requires an "
                f"explicit skill capability context (allowed_tools provenance); "
                f"skill_context is None. No implicit exemption is granted."
            )

    @staticmethod
    def _normalize_tool_name(tool: Any) -> str:
        if isinstance(tool, ToolType):
            return tool.value.lower()
        if hasattr(tool, "value"):
            return str(tool.value).lower()
        return str(tool).strip().lower()

    @classmethod
    def is_tool_allowed(cls, tool_type: Any, allowed_tools: Optional[Sequence[str]]) -> bool:
        """断言工具是否获得当前技能授权（大小写归一化；空列表一票否决）"""
        if not allowed_tools:
            return False
        target = cls._normalize_tool_name(tool_type)
        allowed_set = {cls._normalize_tool_name(t) for t in allowed_tools if t}
        return target in allowed_set

    @classmethod
    def assert_tool_allowed(
        cls,
        tool_type: Any,
        allowed_tools: Optional[Sequence[str]],
        skill_name: Optional[str] = None
    ) -> None:
        """强制断言工具调用合规性，越权时抛出结构化 ToolCapabilityViolationError"""
        if not cls.is_tool_allowed(tool_type, allowed_tools):
            tool_str = cls._normalize_tool_name(tool_type)
            skill_repr = f"skill '{skill_name}'" if skill_name else "active skill"
            allowed_repr = list(allowed_tools) if allowed_tools else []
            raise ToolCapabilityViolationError(
                f"Capability violation: Tool '{tool_str}' is not permitted by {skill_repr}. "
                f"Allowed tools: {allowed_repr}"
            )


class ToolExecutionStatus(str, Enum):
    SUCCESS = "SUCCESS"
    FAILED = "FAILED"
    TIMEOUT = "TIMEOUT"
    PARSE_FAILURE = "PARSE_FAILURE"
    BLOCKED_BY_ROE = "BLOCKED_BY_ROE"


@dataclass(frozen=True)
class SecretHandle:
    """
    凭据句柄引用 (SecretHandle)
    真实 Secret 仅在 Tool Gateway 物理执行边界被解析，绝不流入认知层、图谱或审计日志
    """
    handle_id: str
    credential_ref: str
    redacted_preview: str = "<REDACTED>"


class SecretResolver:
    """
    执行期临时凭据解析器 (Execution-only Secret Resolver)
    """
    _store: Dict[str, str] = {}

    @classmethod
    def register(cls, handle_id: str, secret: str) -> SecretHandle:
        cls._store[handle_id] = secret
        return SecretHandle(handle_id=handle_id, credential_ref=handle_id)

    @classmethod
    def resolve(cls, handle_id: str) -> Optional[str]:
        return cls._store.get(handle_id)

    @classmethod
    def clear(cls) -> None:
        cls._store.clear()


@dataclass(frozen=True)
class HttpSendSpec:
    """
    HTTP 发包强类型操作规范 (封闭结构，严禁 extra_args 逃生后门)
    """
    method: str
    url: str
    headers: Dict[str, str] = field(default_factory=dict)
    payload_bytes: Optional[bytes] = None
    follow_redirects: bool = False
    proxy_url: Optional[str] = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "method", self.method.upper().strip())
        object.__setattr__(self, "url", self.url.strip())


@dataclass(frozen=True)
class ToolExecutionPolicy:
    """
    工具安全执行与资源边界策略 (默认安全铁律: TLS 校验默认开启)
    """
    timeout_seconds: int = 10
    verify_tls: bool = True
    max_response_bytes: int = 10 * 1024 * 1024  # 10 MB 硬限制
    allowed_schemes: Tuple[str, ...] = ("http", "https")


@dataclass(frozen=True)
class ToolRequest:
    """
    发往底层工具执行器的标准请求凭据与上下文载体
    """
    tool_type: ToolType
    spec: HttpSendSpec
    policy: ToolExecutionPolicy = field(default_factory=ToolExecutionPolicy)
    task_id: Optional[str] = None
    principal_id: Optional[str] = None
    skill_context: Optional[Any] = None

    def get_redacted_headers(self) -> Dict[str, str]:
        sensitive_keys = {"authorization", "cookie", "token", "x-auth-token", "api-key", "secret"}
        redacted = {}
        for k, v in self.spec.headers.items():
            k_lower = k.lower()
            if any(s in k_lower for s in sensitive_keys):
                redacted[k] = "<REDACTED>"
            else:
                redacted[k] = v
        return redacted

    def compute_request_fingerprint(self) -> str:
        h_sorted = json.dumps(self.get_redacted_headers(), sort_keys=True)
        p_hash = hashlib.sha256(self.spec.payload_bytes or b"").hexdigest()[:16]
        raw = f"{self.tool_type.value}:{self.spec.method}:{self.spec.url}:{h_sorted}:{p_hash}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


@dataclass(frozen=True)
class ToolResult:
    """
    底层工具物理执行后返回的不可变事实物证
    必须承载未经任何加工的物理原始字节 (Raw Bytes)，作为 Evidence 的单一事实源
    """
    status: ToolExecutionStatus
    raw_bytes: bytes
    content_hash: str
    status_code: Optional[int] = None
    response_headers: Dict[str, str] = field(default_factory=dict)
    response_body_text: Optional[str] = None
    is_binary: bool = False
    latency_ms: float = 0.0
    redacted_command: str = ""
    command_fingerprint: str = ""
    error_message: Optional[str] = None

    @classmethod
    def create(
        cls,
        status: ToolExecutionStatus,
        raw_bytes: bytes,
        status_code: Optional[int] = None,
        response_headers: Optional[Dict[str, str]] = None,
        latency_ms: float = 0.0,
        redacted_command: str = "",
        command_fingerprint: str = "",
        error_message: Optional[str] = None,
        is_binary: bool = False
    ) -> "ToolResult":
        content_hash = hashlib.sha256(raw_bytes).hexdigest()
        body_text = None
        detected_binary = is_binary
        if raw_bytes and not is_binary:
            try:
                body_text = raw_bytes.decode("utf-8")
            except UnicodeDecodeError:
                detected_binary = True
                body_text = None

        eff_status_code = None if status == ToolExecutionStatus.PARSE_FAILURE else status_code

        return cls(
            status=status,
            raw_bytes=raw_bytes,
            content_hash=content_hash,
            status_code=eff_status_code,
            response_headers=response_headers or {},
            response_body_text=body_text,
            is_binary=detected_binary,
            latency_ms=latency_ms,
            redacted_command=redacted_command,
            command_fingerprint=command_fingerprint,
            error_message=error_message
        )

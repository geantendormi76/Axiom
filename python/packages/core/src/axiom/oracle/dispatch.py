# -*- coding: utf-8 -*-
"""
Axiom 检测算子统一派发器 (Canonical Detector Dispatcher)

职责：
    把「已发现端点的参数面」确定性地路由到 `axiom.oracle.detectors` 中对应的
    检测算子，并把算子输出归一化为**统一研究信号** (`DetectionHit`)，
    供上层 `brain.detector_audit` 生成 Candidate 与 PoC。

架构立场：
    1. **检测算子不确认漏洞**：算子只产出研究信号（`vulnerable/confidence/evidence`），
       绝不写 CONFIRMED、绝不触碰 PromotionGate（沿用 detectors/__init__ 既有声明）；
    2. **单一物理出口**：算子注入的 `sess` 是本模块的 `BudgetedSession`，其底层
       仍是 `HttpTransport` → `CurlToolAdapter`，每个请求前置 RoE + 能力门禁；
    3. **预算硬约束**：每端点 `max_probes` 次物理请求上限，超限即停（防扫描风暴），
       超限事实写入产物，绝不静默继续；
    4. **Fail-Closed 选择**：方法不被当前 scope 允许、无参数、算子未接线时，
       一律记录 `DetectionSkip(reason)`，绝不静默跳过。

未接线族（v1 显式排除，不静默）：
    - `sqli_oob`：需要外部 OOB 回连基础设施（尚无受控监听器）；
    - `xxe`：需要 XML 请求体构造，当前端点模型无 content-type 语义；
    - `deserialization`：需要序列化格式判定（Java/PHP）与专用体；
    - `jwt`：需要凭证上下文（当前 READ_ONLY_CANARY 不带凭据）。
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field, replace
from enum import Enum
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple
from urllib.parse import quote_plus, urlsplit, urlunsplit

from axiom.ast.models import EndpointIR
from axiom.brain.scope import ResearchScope
from axiom.oracle.idor_scanner import check_unauthorized as unauth_check
from axiom.oracle.semantics import order_families, param_priority
from axiom.oracle.detectors import (
    cmdi_check,
    cors_check,
    lfi_check,
    nosqli_check,
    sqli_check,
    ssrf_check,
    ssti_check,
    xxe_check,
    xss_check,
)


class ProbeBudgetExceeded(RuntimeError):
    """单端点物理请求预算耗尽（确定性停止，不是网络错误）。"""


class DetectorFamily(str, Enum):
    """已接线的检测算子族（与 oracle.detectors 一一对应）。"""

    CORS = "cors"
    XSS = "xss"
    SQLI = "sqli"
    SSTI = "ssti"
    CMDI = "cmdi"
    LFI = "lfi"
    NOSQLI = "nosqli"
    SSRF = "ssrf"
    XXE = "xxe"
    UNAUTH = "unauth_access"


@dataclass(frozen=True)
class DetectorSpec:
    """检测算子接线规格：可调用对象 + 是否需要请求体参数。"""

    family: DetectorFamily
    check: Callable[..., Dict[str, Any]]
    needs_param: bool = True
    supports_post_body: bool = True
    # 该族自身固定使用写动词（POST 原始体）；GET 端点不得触发。
    requires_write_method: bool = False


DETECTOR_SPECS: Dict[DetectorFamily, DetectorSpec] = {
    DetectorFamily.CORS: DetectorSpec(DetectorFamily.CORS, cors_check, needs_param=False, supports_post_body=False),
    # 未授权访问：单次无凭据 GET + 差分标记（详见 _unauth_differential）。
    DetectorFamily.UNAUTH: DetectorSpec(
        DetectorFamily.UNAUTH,
        unauth_check,
        needs_param=False,
        supports_post_body=False,
    ),
    # XSS 排在最前：反射型判定最快、证据最硬（有效载荷逐字回显）。
    DetectorFamily.XSS: DetectorSpec(DetectorFamily.XSS, xss_check),
    DetectorFamily.SQLI: DetectorSpec(DetectorFamily.SQLI, sqli_check),
    DetectorFamily.SSTI: DetectorSpec(DetectorFamily.SSTI, ssti_check, supports_post_body=False),
    DetectorFamily.CMDI: DetectorSpec(DetectorFamily.CMDI, cmdi_check, supports_post_body=False),
    DetectorFamily.LFI: DetectorSpec(DetectorFamily.LFI, lfi_check, supports_post_body=False),
    DetectorFamily.NOSQLI: DetectorSpec(DetectorFamily.NOSQLI, nosqli_check, supports_post_body=False),
    DetectorFamily.SSRF: DetectorSpec(DetectorFamily.SSRF, ssrf_check, supports_post_body=False),
    # XXE：算子自带原始 XML/SVG/SOAP 请求体，固定 POST；GET 端点选择性跳过。
    DetectorFamily.XXE: DetectorSpec(
        DetectorFamily.XXE,
        xxe_check,
        needs_param=False,
        supports_post_body=False,
        requires_write_method=True,
    ),
}

# Phase 2: cheap, high-signal SQLi volume differential runs before broad
# payload families. Otherwise XSS can consume the per-param budget first and
# starve SQLi (observed on Juice Shop `q`: 122 probes, SQLi skipped).
DEFAULT_FAMILY_ORDER: Tuple[DetectorFamily, ...] = (
    DetectorFamily.SQLI,
    DetectorFamily.XSS,
    DetectorFamily.SSTI,
    DetectorFamily.CMDI,
    DetectorFamily.LFI,
    DetectorFamily.NOSQLI,
    DetectorFamily.SSRF,
    DetectorFamily.CORS,
    DetectorFamily.UNAUTH,
    DetectorFamily.XXE,
)

# Phase 2 per-family allocation: guarantee a minimum slice, then distribute
# the remaining group budget by weight. SQLi needs 2 probes for baseline+payload.
FAMILY_MIN_PROBES: Dict[DetectorFamily, int] = {
    DetectorFamily.SQLI: 2,
    # 这三个族先取基线再打载荷：基线占 1 次配额，给 1 次就等于没打载荷。
    DetectorFamily.SSTI: 2,
    DetectorFamily.CMDI: 2,
    DetectorFamily.NOSQLI: 2,
    DetectorFamily.CORS: 1,
    DetectorFamily.UNAUTH: 2,
    DetectorFamily.XXE: 1,
}
DEFAULT_FAMILY_MIN_PROBES = 1
FAMILY_BUDGET_WEIGHTS: Dict[DetectorFamily, int] = {
    DetectorFamily.SQLI: 3,
    DetectorFamily.XSS: 4,
    DetectorFamily.SSTI: 2,
    DetectorFamily.CMDI: 2,
    DetectorFamily.LFI: 2,
    DetectorFamily.NOSQLI: 2,
    DetectorFamily.SSRF: 2,
    DetectorFamily.CORS: 1,
    DetectorFamily.UNAUTH: 2,
    DetectorFamily.XXE: 1,
}

# 显式未接线族 + 原因（产物中如实声明覆盖边界，而非假装测过）。
# 已决定的工程结论，不是待办：
#   - sqli_oob：需要受控 OOB 监听器（外部基础设施）；
#   - sqli_boolean：算子不暴露 true/false 载荷对，单请求 PoC 契约无法表达差分；
#   - deserialization：需要序列化体构造 + gadget/错误签名轴；
#   - jwt：需要真实凭据材料（有效 token 样本）。
UNWIRED_FAMILIES_REASONS: Dict[str, str] = {
    "sqli_oob": "REQUIRES_CONTROLLED_OOB_LISTENER",
    "sqli_boolean": "DETECTOR_EXPOSES_NO_TRUE_FALSE_PAYLOAD_PAIR",
    "deserialization": "REQUIRES_SERIALIZED_BODY_AND_SIGNATURE_AXIS",
    "jwt": "REQUIRES_CREDENTIAL_MATERIAL",
}

# SQLi 错误签名轴（大小写不敏感子串）。
# 仅当签名在**注入响应**中出现、且在**基线响应**中缺失时，才计为可复现标记；
# 该差分必须由派发器亲自观测，绝不从算子 evidence 文本里猜测。
SQL_ERROR_SIGNATURES: Tuple[str, ...] = (
    "you have an error in your sql syntax",
    "warning: mysql",
    "mysqli error",
    "unclosed quotation mark",
    "quoted string not properly terminated",
    "pg_query()",
    "pg_exec()",
    "psql:",
    "postgresql error",
    "sqlite error",
    "sqlite3.operationalerror",
    "syntax error at or near",
    "ora-01756",
    "ora-00933",
    "microsoft ole db provider for sql server",
    "microsoft odbc sql server driver",
    "sqlstate[",
    "unterminated quoted string",
)


# 未授权访问的“业务数据”标记词表：仅用于**已观测响应体**的确定性匹配。
_BUSINESS_KEYS: frozenset[str] = frozenset({
    "user_id", "userid", "uid", "account_id", "account", "username", "email",
    "phone", "mobile", "gwid", "order_id", "tenant_id", "member_id", "real_name",
    "id_card", "address", "token", "session_id",
})
_PII_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),      # email
    re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)"),                            # 中国大陆手机号
    re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{12,32}(?![0-9a-fA-F])"),    # gwid / 设备序列
)


# SQL 闭合/注释载荷（方法借自 sqlmap 的 boundary/comment 思路，不复制代码）。
# 覆盖字符串/括号/双引号闭合 + 常见注释；用于"返回集体量差分"探测。
SQLI_CLOSURE_PAYLOADS: Tuple[str, ...] = (
    "'))-- ",
    "'))#",
    "'))-- -",
    '"))-- ',
    '"))#',
    "')-- ",
    '")-- ',
    "')#",
    "')-- -",
    "'-- ",
    '"-- ',
    "'#",
    "\\",
)


def _volume(body: str) -> Tuple[int, int]:
    """
    返回 (条目数, 字节数)。

    条目数优先从 JSON 的 data/items/results/rows/list 数组取；否则顶层数组；
    解析失败时条目数为 0，仅用字节数比较。
    """
    try:
        data = json.loads(body)
    except Exception:
        return 0, len(body or "")
    if isinstance(data, dict):
        for key in ("data", "items", "results", "rows", "list", "records"):
            value = data.get(key)
            if isinstance(value, list):
                return len(value), len(body)
        return len(data), len(body)
    if isinstance(data, list):
        return len(data), len(body)
    return 0, len(body)


def _diff_marker(injected: str, baseline: str) -> str:
    """
    从注入响应中提取一个**基线不存在**的稳定字符串作为复验标记。

    约束：长度 8–80、非纯数字、非 URL；优先 JSON 字符串值，其次 HTML 文本。
    """
    for match in re.finditer(r'"([^"\\]{8,80})"', injected):
        value = match.group(1).strip()
        if value and value not in baseline and not value.isdigit() and not value.startswith(("http://", "https://")):
            return value
    for match in re.finditer(r">([^<>{}]{8,80})<", injected):
        value = match.group(1).strip()
        if value and value not in baseline and not value.isdigit():
            return value
    return ""


def extract_unauth_markers(body: str) -> Tuple[str, ...]:
    """
    从**已观测**的未授权响应体中提取确定性标记（空元组 = 证据不足）。

    规则（保守）：
      - 至少命中一个 PII 值模式（邮箱 / 手机号 / 设备 ID），或
      - 至少命中两个业务字段名（`"user_id"` / `"gwid"` …）。
    只做字符串匹配，不做类型推断，不解析 JSON 语义。
    """
    if not body or len(body) < 8:
        return ()
    markers: List[str] = []
    for pattern in _PII_PATTERNS:
        match = pattern.search(body)
        if match:
            markers.append(match.group(0))
            break
    ordered_keys: List[str] = []
    for match in re.finditer(r'"([A-Za-z0-9_]{3,32})"\s*:', body):
        key = match.group(1).lower()
        if key in _BUSINESS_KEYS and key not in ordered_keys:
            ordered_keys.append(key)
    for key in ordered_keys[:2]:
        markers.append(f'"{key}"')
    has_pii = any(pattern.search(body) for pattern in _PII_PATTERNS)
    if not markers:
        return ()
    if not has_pii and len(ordered_keys) < 2:
        return ()
    # 去重保序，最多 3 个
    return tuple(dict.fromkeys(markers))[:3]


def inject_query_param(url: str, param: str, value: str) -> str:
    """把参数值注入 URL query（确定性覆盖同名键，保留其余键）。"""
    parts = urlsplit(url)
    pairs = [
        segment
        for segment in parts.query.split("&")
        if segment and segment.split("=", 1)[0] != param
    ]
    pairs.append(f"{quote_plus(param)}={quote_plus(value)}")
    return urlunsplit((parts.scheme, parts.netloc, parts.path, "&".join(pairs), parts.fragment))


@dataclass(frozen=True)
class DetectionHit:
    """一条归一化研究信号（**不是**漏洞确认）。"""

    family: str
    param: str
    vulnerable: bool
    confidence: str = "low"
    confidence_score: float = 0.0
    vector: str = ""
    evidence: Tuple[str, ...] = ()
    detector_type: str = ""
    request_method: str = "GET"
    request_url: str = ""
    # 可选：由派发器亲自观测得到的确定性复现标记（如 SQLi 错误签名差分结果）。
    proof_markers: Tuple[str, ...] = ()
    # 可选：派发器用该 vector 实际观测到的状态码（0=未观测）。
    # 复验必须复现同一状态码，避免把 200 反射与 500 报错混为一谈。
    response_status: int = 0
    # 时间型盲注：复验必须达到的最小往返耗时（毫秒，0=不适用）。
    proof_min_latency_ms: float = 0.0
    # 原始请求体（XXE 等自带 XML/SVG 体的族）；复验必须逐字节重放同一体。
    request_body: str = ""
    request_headers: Tuple[Tuple[str, str], ...] = ()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "family": self.family,
            "param": self.param,
            "vulnerable": self.vulnerable,
            "confidence": self.confidence,
            "confidence_score": self.confidence_score,
            "vector": self.vector,
            "evidence": list(self.evidence),
            "detector_type": self.detector_type,
            "request_method": self.request_method,
            "request_url": self.request_url,
            "proof_markers": list(self.proof_markers),
            "response_status": self.response_status,
            "proof_min_latency_ms": self.proof_min_latency_ms,
            "request_body": self.request_body,
            "request_headers": [list(item) for item in self.request_headers],
        }


@dataclass(frozen=True)
class DetectionSkip:
    """一条确定性跳过事实（附原因，便于覆盖账本复核）。"""

    family: str
    param: str
    reason: str

    def to_dict(self) -> Dict[str, Any]:
        return {"family": self.family, "param": self.param, "reason": self.reason}


@dataclass(frozen=True)
class DetectionBatch:
    """单端点检测批次的确定性汇总。"""

    endpoint_id: str
    target_url: str
    method: str
    hits: List[DetectionHit] = field(default_factory=list)
    evaluated: List[DetectionHit] = field(default_factory=list)
    skips: List[DetectionSkip] = field(default_factory=list)
    probes_used: int = 0
    budget_exhausted: bool = False
    status_codes: Dict[str, int] = field(default_factory=dict)
    transport_errors: int = 0
    # 每个参数（或 "*"=共享预算模式）的用量/预算/是否耗尽。
    param_usage: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    family_usage: List[Dict[str, Any]] = field(default_factory=list)
    unwired_families: Dict[str, str] = field(
        default_factory=lambda: dict(UNWIRED_FAMILIES_REASONS)
    )

    @property
    def waf_hits(self) -> int:
        """403 / 405 / 406 / 429 计数（WAF/限流/方法级拦截的客观信号）。"""
        return sum(self.status_codes.get(str(code), 0) for code in (403, 405, 406, 429))

    @property
    def vulnerable_hits(self) -> List[DetectionHit]:
        return [h for h in self.hits if h.vulnerable]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "endpoint_id": self.endpoint_id,
            "target_url": self.target_url,
            "method": self.method,
            "probes_used": self.probes_used,
            "budget_exhausted": self.budget_exhausted,
            "status_codes": dict(self.status_codes),
            "waf_hits": self.waf_hits,
            "transport_errors": self.transport_errors,
            "param_usage": dict(self.param_usage),
            "family_usage": [dict(item) for item in self.family_usage],
            "hits": [h.to_dict() for h in self.hits],
            "evaluated": [h.to_dict() for h in self.evaluated],
            "skips": [s.to_dict() for s in self.skips],
            "unwired_families": dict(self.unwired_families),
        }


class BudgetedSession:
    """
    带物理请求预算的会话包装器（鸭子类型兼容检测算子的 sess 契约）。

    每发起一次物理请求计数 +1；达到 `max_probes` 后再调用立即抛
    `ProbeBudgetExceeded`，**不再产生任何物理副作用**。
    """

    def __init__(
        self, transport: Any, max_probes: int, *, form_mode: bool = False
    ) -> None:
        self.transport = transport
        self.max_probes = max(0, int(max_probes))
        self.used = 0
        self.form_mode = form_mode
        # 物理观测统计：供 campaign 的 WAF/失败率停机判定使用。
        self.status_counts: Dict[str, int] = {}
        self.transport_errors = 0

    @property
    def exceeded(self) -> bool:
        return self.used >= self.max_probes

    def _charge(self) -> None:
        if self.used >= self.max_probes:
            raise ProbeBudgetExceeded(
                f"Probe budget exhausted: {self.used}/{self.max_probes} physical requests; "
                "refusing further egress"
            )
        self.used += 1

    def _invoke(self, call: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
        self._charge()
        try:
            response = call(*args, **kwargs)
        except ProbeBudgetExceeded:
            raise
        except Exception:
            self.transport_errors += 1
            raise
        code = int(getattr(response, "status_code", 0) or 0)
        self.status_counts[str(code)] = self.status_counts.get(str(code), 0) + 1
        return response

    def get(self, url: str, **kwargs: Any) -> Any:
        return self._invoke(self.transport.get, url, **kwargs)

    def post(self, url: str, data: Any = None, headers: Any = None, **kwargs: Any) -> Any:
        if self.form_mode and isinstance(data, dict):
            from urllib.parse import urlencode

            body = urlencode(data).encode("utf-8")
            form_headers = dict(headers or {})
            form_headers.setdefault(
                "Content-Type", "application/x-www-form-urlencoded"
            )
            return self._invoke(
                self.transport.request,
                "POST",
                url,
                payload=body,
                headers=form_headers,
                **kwargs,
            )
        return self._invoke(
            self.transport.post, url, data=data, headers=headers, **kwargs
        )

    def options(self, url: str, **kwargs: Any) -> Any:
        return self._invoke(self.transport.options, url, **kwargs)

    def request(self, method: str, url: str, **kwargs: Any) -> Any:
        return self._invoke(self.transport.request, method, url, **kwargs)


def _normalize_result(
    family: DetectorFamily,
    param: str,
    result: Optional[Dict[str, Any]],
    method: str,
    url: str,
) -> DetectionHit:
    """把算子返回字典归一化为统一研究信号（字段缺失按保守默认处理）。"""
    data = result if isinstance(result, dict) else {}
    evidence_raw = data.get("evidence")
    if isinstance(evidence_raw, str):
        evidence: Tuple[str, ...] = (evidence_raw,)
    elif isinstance(evidence_raw, (list, tuple)):
        evidence = tuple(str(e) for e in evidence_raw)
    else:
        evidence = ()

    # CORS 算子用 findings/sensitive_headers_exposed 表达证据。
    findings = data.get("findings")
    if isinstance(findings, list) and findings:
        evidence = evidence + tuple(str(f) for f in findings)

    score_raw = data.get("confidence_score")
    try:
        score = float(score_raw) if score_raw is not None else 0.0
    except (TypeError, ValueError):
        score = 0.0

    vector = data.get("vector") or data.get("payload") or ""

    request_body = ""
    request_headers: Tuple[Tuple[str, str], ...] = ()
    proof_markers: Tuple[str, ...] = ()
    if family is DetectorFamily.XXE:
        # XXE 算子自带原始 XML/SVG/SOAP 体，证据里是响应体片段（/etc/passwd 回显）。
        raw_findings = data.get("findings") or []
        if raw_findings and isinstance(raw_findings[0], dict):
            request_body = str(raw_findings[0].get("payload") or "")
        # 只把**确定性 passwd 行**当标记：`root:x:0:0:` 形态，避免 "root:" 泛匹配。
        joined = " ".join(evidence)
        proof_markers = tuple(
            dict.fromkeys(re.findall(r"root:[^:\s]*:0:0:", joined))
        )[:2]
        if request_body:
            request_headers = (("Content-Type", "application/xml"),)

    return DetectionHit(
        family=family.value,
        param=param,
        vulnerable=bool(data.get("vulnerable")),
        confidence=str(data.get("confidence") or "low"),
        confidence_score=score,
        vector=str(vector),
        evidence=evidence,
        detector_type=str(data.get("type") or ""),
        request_method=method,
        request_url=url,
        proof_markers=proof_markers,
        request_body=request_body,
        request_headers=request_headers,
    )


class DetectorDispatcher:
    """端点 -> 检测算子族的确定性派发器。"""

    def __init__(
        self,
        transport: Any,
        scope: Optional[ResearchScope] = None,
        timeout: float = 8.0,
        max_probes: int = 300,
        families: Optional[Sequence[DetectorFamily]] = None,
        probes_per_param: int = 0,
    ) -> None:
        self.transport = transport
        self.scope = scope
        self.timeout = timeout
        self.max_probes = max_probes
        # >0 时每个参数独立预算（上限仍由 max_probes 总封顶）；0 保持历史共享预算。
        self.probes_per_param = max(0, int(probes_per_param))
        ordered = tuple(families) if families else DEFAULT_FAMILY_ORDER
        # 保持确定性：去重并按 DEFAULT_FAMILY_ORDER 的位置排序。
        self.families = tuple(
            f for f in DEFAULT_FAMILY_ORDER if f in set(ordered)
        )

    # -- 选择层 -------------------------------------------------------------
    def _method_allowed(self, method: str) -> bool:
        if self.scope is None:
            return True
        return self.scope.is_method_allowed(method)

    def select(
        self, endpoint: EndpointIR
    ) -> Tuple[List[Tuple[DetectorSpec, str, bool]], List[DetectionSkip]]:
        """
        计算 (算子规格, 参数名, 是否走请求体) 三元组序列与跳过原因。

        参数面来源：`EndpointIR.extracted_params`（AST 提取结果）。
        """
        method = (endpoint.method or "GET").upper()
        writes_body = method in ("POST", "PUT", "PATCH")
        selected: List[Tuple[DetectorSpec, str, bool]] = []
        skips: List[DetectionSkip] = []

        if not self._method_allowed(method):
            for family in self.families:
                skips.append(
                    DetectionSkip(
                        family=family.value,
                        param="*",
                        reason=f"METHOD_NOT_ALLOWED_BY_SCOPE:{method}",
                    )
                )
            return selected, skips

        params = [p for p in (endpoint.extracted_params or []) if isinstance(p, str) and p]
        for family in self.families:
            spec = DETECTOR_SPECS[family]
            if spec.requires_write_method and (
                not writes_body or not self._method_allowed("POST")
            ):
                skips.append(
                    DetectionSkip(
                        family=family.value,
                        param="",
                        reason="REQUIRES_WRITE_METHOD:POST",
                    )
                )
                continue
            if not spec.needs_param:
                selected.append((spec, "", False))
                continue
            if not params:
                skips.append(
                    DetectionSkip(
                        family=family.value, param="", reason="NO_EXTRACTED_PARAMS"
                    )
                )
                continue
            use_body = writes_body and spec.supports_post_body
            for param in params:
                location = (
                    endpoint.param_locations.get(param, "query")
                    if getattr(endpoint, "param_locations", None)
                    else "query"
                )
                if location in {"header", "cookie"}:
                    skips.append(
                        DetectionSkip(
                            family=spec.family.value,
                            param=param,
                            reason=f"LOCATION_NOT_EXECUTABLE:{location}",
                        )
                    )
                    continue
                selected.append((spec, param, use_body))
        return selected, skips

    # -- 执行层 -------------------------------------------------------------
    def _allocate_family_budgets(
        self,
        items: Sequence[Tuple[DetectorSpec, str, bool]],
        budget: int,
    ) -> List[int]:
        """Min-slice + weighted remainder; deterministic and never exceeds budget."""
        if budget <= 0 or not items:
            return [0 for _ in items]
        mins = [
            min(FAMILY_MIN_PROBES.get(spec.family, DEFAULT_FAMILY_MIN_PROBES), budget)
            for spec, _param, _body in items
        ]
        if budget <= sum(mins):
            caps: List[int] = []
            remaining = budget
            for minimum in mins:
                cap = min(minimum, remaining)
                caps.append(cap)
                remaining -= cap
            return caps

        caps = list(mins)
        extra = budget - sum(caps)
        weights = [FAMILY_BUDGET_WEIGHTS.get(spec.family, 1) for spec, _p, _b in items]
        total_weight = sum(weights) or 1
        allocated = 0
        for index, weight in enumerate(weights):
            add = extra * weight // total_weight
            caps[index] += add
            allocated += add
        caps[weights.index(max(weights))] += extra - allocated
        return caps

    def _order_items(
        self,
        group_key: str,
        items: Sequence[Tuple[DetectorSpec, str, bool]],
    ) -> Tuple[List[Tuple[DetectorSpec, str, bool]], str]:
        """
        组内按参数语义重排族（Phase 2 工作项 1）。

        只重排、不增删：结果集与输入一致。每参数模式按组参数取语义顺序；
        共享预算模式（`*`）按每个 item 自己的参数取顺序，无参族回落到默认序。
        返回 `(重排后的 items, family_order)`，`family_order` 写入 `param_usage`。
        """
        if not items:
            return [], "default"
        present = {spec.family.value for spec, _p, _b in items}
        default_values = [f.value for f in DEFAULT_FAMILY_ORDER if f.value in present]
        tables: Dict[str, Dict[str, int]] = {}
        sources: Dict[str, str] = {}
        for _spec, param, _use_body in items:
            key = param
            if key in tables:
                continue
            ordered, source = order_families(default_values, key)
            tables[key] = {value: index for index, value in enumerate(ordered)}
            sources[key] = source

        def sort_key(pair: Tuple[int, Tuple[DetectorSpec, str, bool]]) -> Tuple[int, int]:
            index, (spec, param, _use_body) = pair
            table = tables.get(param) or {}
            return table.get(spec.family.value, len(default_values)), index

        reordered = [item for _index, item in sorted(enumerate(items), key=sort_key)]
        distinct = {source for source in sources.values()}
        if distinct == {"default"}:
            family_order = "default"
        elif len(distinct) == 1:
            family_order = next(iter(distinct))
        else:
            family_order = "semantic:mixed"
        return reordered, family_order

    def dispatch(self, endpoint: EndpointIR, base_url: str) -> DetectionBatch:
        """
        执行单端点检测批次。

        预算模型：
          - 默认（probes_per_param=0）：所有参数共享 `max_probes`（历史行为）；
          - `probes_per_param > 0`：**每个参数独立预算**，上限
            `min(probes_per_param, 剩余总预算)`；总预算仍由 `max_probes` 封顶。
        每个参数的用量/是否耗尽写入 `param_usage`，避免"多参数页面把预算吃光"。
        """
        method = (endpoint.method or "GET").upper()
        url = f"{base_url.rstrip('/')}{endpoint.path}"
        selected, skips = self.select(endpoint)

        groups: Dict[str, List[Tuple[DetectorSpec, str, bool]]] = {}
        if self.probes_per_param > 0:
            for spec, param, use_body in selected:
                groups.setdefault(param, []).append((spec, param, use_body))
        elif selected:
            groups["*"] = list(selected)

        hits: List[DetectionHit] = []
        evaluated: List[DetectionHit] = []
        param_usage: Dict[str, Dict[str, Any]] = {}
        status_codes: Dict[str, int] = {}
        transport_errors = 0
        family_usage: List[Dict[str, Any]] = []
        total_used = 0
        budget_exhausted = False

        # Phase 2 budget isolation: parameter groups run first; a small reserve
        # is held for no-parameter families (CORS/UNAUTH) so neither can starve
        # the other. Shared-budget mode keeps historical "*" behavior.
        # Phase 2 工作项 1：高信号参数（id/q/file/template）先拿预算，
        # `option`/`view` 这类低信号开关排到最后；同优先级保持原始顺序（稳定）。
        param_keys = [k for k in groups if k != ""]
        param_keys.sort(key=param_priority)
        group_keys = param_keys + ([""] if "" in groups else [])
        no_param_reserve = (
            min(5, self.max_probes)
            if "" in groups and any(k != "" for k in groups)
            else 0
        )
        param_credit = 0
        for group_key in group_keys:
            items, family_order = self._order_items(group_key, groups[group_key])
            remaining = self.max_probes - total_used
            if remaining <= 0:
                budget_exhausted = True
                for spec, param, _use_body in items:
                    skips.append(
                        DetectionSkip(
                            family=spec.family.value,
                            param=param,
                            reason="PROBE_BUDGET_EXHAUSTED_GLOBAL",
                        )
                    )
                continue
            if self.probes_per_param > 0:
                if group_key == "" and no_param_reserve:
                    budget = min(no_param_reserve, remaining)
                else:
                    available = max(0, remaining - no_param_reserve)
                    budget = min(self.probes_per_param + param_credit, available)
            else:
                budget = remaining
            group_used = 0
            group_exhausted = False
            remaining_group_budget = budget
            for index, (spec, param, use_body) in enumerate(items):
                # Recompute the fair split over the remaining families and the
                # remaining budget. Unused probes from earlier families are
                # therefore redistributed, not handed to a single successor.
                remaining_items = items[index:]
                family_budget = self._allocate_family_budgets(
                    remaining_items, remaining_group_budget
                )[0]
                if family_budget <= 0:
                    group_exhausted = True
                    skips.append(
                        DetectionSkip(
                            family=spec.family.value,
                            param=param,
                            reason="PROBE_BUDGET_EXHAUSTED_FAMILY",
                        )
                    )
                    continue
                form_mode = any(
                    getattr(endpoint, "param_locations", {}).get(p) == "form"
                    for _spec, p, _body in items
                )
                family_session = BudgetedSession(
                    self.transport, family_budget, form_mode=form_mode
                )
                hit, skip = self._run_item(
                    spec, param, use_body, family_session, method, url
                )
                if skip is not None:
                    skips.append(skip)
                if hit is not None:
                    evaluated.append(hit)
                    if hit.vulnerable:
                        hits.append(hit)
                group_used += family_session.used
                remaining_group_budget = max(
                    0, remaining_group_budget - family_session.used
                )
                group_exhausted = group_exhausted or family_session.exceeded
                for code, count in family_session.status_counts.items():
                    status_codes[code] = status_codes.get(code, 0) + count
                transport_errors += family_session.transport_errors
                family_usage.append(
                    {
                        "group": group_key,
                        "family": spec.family.value,
                        "param": param,
                        "budget": family_budget,
                        "used": family_session.used,
                        "exhausted": family_session.exceeded,
                    }
                )

            total_used += group_used
            param_usage[group_key] = {
                "used": group_used,
                "budget": budget,
                "exhausted": group_exhausted or group_used >= budget,
                "family_order": family_order,
            }
            if group_key != "" and self.probes_per_param > 0:
                # Unused per-param budget is carried to the next parameter,
                # bounded by the global remaining budget.
                param_credit = max(0, budget - group_used)
            else:
                param_credit = 0
            if group_used >= budget:
                budget_exhausted = True

        return DetectionBatch(
            endpoint_id=endpoint.endpoint_id,
            target_url=url,
            method=method,
            hits=hits,
            evaluated=evaluated,
            skips=skips,
            probes_used=total_used,
            budget_exhausted=budget_exhausted,
            status_codes=status_codes,
            transport_errors=transport_errors,
            param_usage=param_usage,
            family_usage=family_usage,
        )

    def _run_item(
        self,
        spec: DetectorSpec,
        param: str,
        use_body: bool,
        session: "BudgetedSession",
        method: str,
        url: str,
    ) -> Tuple[Optional[DetectionHit], Optional[DetectionSkip]]:
        """执行单条 (族, 参数) 检测；返回 (归一化结果, 跳过原因)。"""
        # SQLi：先跑轻量体量差分（~2–14 请求），命中即跳过重型算子。
        if spec.family is DetectorFamily.SQLI and not session.exceeded:
            try:
                volume = self._sqli_volume_axis(session, url, param, use_body)
            except ProbeBudgetExceeded:
                return None, DetectionSkip(
                    family=spec.family.value,
                    param=param,
                    reason="PROBE_BUDGET_EXHAUSTED",
                )
            if volume:
                markers, observed_status, payload = volume
                hit = DetectionHit(
                    family=DetectorFamily.SQLI.value,
                    param=param,
                    vulnerable=True,
                    confidence="medium",
                    confidence_score=0.7,
                    vector=payload,
                    evidence=(
                        f"volume differential: payload={payload!r} "
                        "injected response grew vs baseline",
                    ),
                    detector_type="volume_diff",
                    request_method=method,
                    request_url=url,
                    proof_markers=markers,
                    response_status=observed_status,
                )
                return hit, None

        kwargs: Dict[str, Any] = {"sess": session, "timeout": self.timeout}
        if spec.needs_param:
            kwargs["param"] = param
        if use_body:
            kwargs["post_body"] = True
            kwargs["post_data"] = {param: "1"}
        try:
            result = spec.check(url, **kwargs)
        except ProbeBudgetExceeded:
            return None, DetectionSkip(
                family=spec.family.value,
                param=param,
                reason="PROBE_BUDGET_EXHAUSTED",
            )
        except Exception as exc:
            return None, DetectionSkip(
                family=spec.family.value,
                param=param,
                reason=f"DETECTOR_ERROR:{type(exc).__name__}",
            )

        # 预算在算子内部耗尽：结果不可信，记为跳过而不是"已测且干净"。
        if session.exceeded and not (isinstance(result, dict) and result.get("vulnerable")):
            return None, DetectionSkip(
                family=spec.family.value,
                param=param,
                reason="PROBE_BUDGET_EXHAUSTED_DURING_DETECTOR",
            )

        hit = _normalize_result(spec.family, param, result, method, url)

        # 未授权访问：无凭据响应 + PII/业务字段 + 控制路径 404 才成立。
        if spec.family is DetectorFamily.UNAUTH and hit.vulnerable:
            if session.exceeded:
                return replace(hit, vulnerable=False), DetectionSkip(
                    family=spec.family.value,
                    param="",
                    reason="UNAUTH_PROBE_BUDGET_EXHAUSTED",
                )
            try:
                markers, observed_status, reason = self._unauth_differential(session, url)
            except ProbeBudgetExceeded:
                return replace(hit, vulnerable=False), DetectionSkip(
                    family=spec.family.value,
                    param="",
                    reason="UNAUTH_PROBE_BUDGET_EXHAUSTED",
                )
            if markers:
                hit = replace(
                    hit,
                    proof_markers=markers,
                    response_status=observed_status,
                    confidence="medium",
                    confidence_score=0.6,
                    evidence=hit.evidence
                    + (
                        "unauth differential: control path is 4xx and contains no data markers",
                    ),
                )
            else:
                return replace(hit, vulnerable=False), DetectionSkip(
                    family=spec.family.value,
                    param="",
                    reason=f"UNAUTH_{reason}",
                )

        # SQLi 错误型：基线差分取可复现签名；时间型：实测耗时下限。
        if (
            hit.vulnerable
            and spec.family is DetectorFamily.SQLI
            and hit.vector
            and not session.exceeded
        ):
            try:
                markers, observed_status = self._sqli_proof_markers(
                    session, url, param, hit.vector, use_body
                )
            except ProbeBudgetExceeded:
                markers, observed_status = (), 0
            if markers:
                hit = replace(
                    hit,
                    proof_markers=markers,
                    response_status=observed_status,
                    confidence="medium",
                    confidence_score=0.6,
                    evidence=hit.evidence
                    + (
                        "sqli differential: error signature present in injected "
                        "response and absent in baseline",
                    ),
                )
            elif hit.detector_type == "time" and not session.exceeded:
                try:
                    min_latency_ms, observed_status = self._sqli_time_axis(
                        session, url, param, hit.vector, use_body
                    )
                except ProbeBudgetExceeded:
                    min_latency_ms = 0.0
                if min_latency_ms > 0:
                    hit = replace(
                        hit,
                        proof_min_latency_ms=min_latency_ms,
                        response_status=observed_status,
                    )

        return hit, None

    # -- 未授权访问差分轴 -----------------------------------------------------
    @staticmethod
    def _control_url(url: str) -> str:
        """
        构造同主机、确定性的“不存在路径”控制 URL。

        用 URL 的 SHA-256 前缀生成路径，保证同一端点多次运行得到同一控制路径；
        控制响应必须是 4xx 且不含同样的数据标记，否则视为 catch-all / 公共页。
        """
        parts = urlsplit(url)
        token = hashlib.sha256(url.encode("utf-8")).hexdigest()[:10]
        return urlunsplit(
            (parts.scheme, parts.netloc, f"/__axiom_unauth_control_{token}", "", "")
        )

    def _unauth_differential(
        self, session: "BudgetedSession", url: str
    ) -> Tuple[Tuple[str, ...], int, str]:
        """
        无凭据访问差分：返回 (标记, 观测状态码)。

        成立条件（全部满足）：
          1) 目标 URL 无凭据返回 2xx；
          2) 响应体命中 PII 值或 ≥2 个业务字段名；
          3) 同主机控制路径返回 4xx，且控制响应不含同样标记。
        任何一步失败或预算耗尽 -> 空标记（宁可不确认）。
        """
        try:
            response = session.get(url, timeout=self.timeout)
            body = getattr(response, "text", "") or ""
            status = int(getattr(response, "status_code", 0) or 0)
            headers = {
                str(k).lower(): str(v) for k, v in (getattr(response, "headers", {}) or {}).items()
            }
            content_type = headers.get("content-type", "")
            if not (200 <= status < 300):
                return (), status, "NOT_2XX"

            # 关键防误报：公开 HTML 页面（首页/关于我们/新闻）天然 200 且可能含邮箱/电话，
            # 不能作为"未授权访问受保护资源"的证据。本检测器只适用于**结构化数据端点**。
            head = body.lstrip()[:256].lower()
            is_html = "html" in content_type.lower() or head.startswith(
                ("<!doctype html", "<html")
            )
            if is_html:
                return (), status, "HTML_PUBLIC_PAGE"
            is_structured = (
                "json" in content_type.lower()
                or "xml" in content_type.lower()
                or head.startswith(("{", "["))
            )
            if not is_structured:
                return (), status, "NOT_STRUCTURED_DATA"

            markers = extract_unauth_markers(body)
            if not markers:
                return (), status, "NO_DATA_MARKER"

            control = session.get(self._control_url(url), timeout=self.timeout)
            control_status = int(getattr(control, "status_code", 0) or 0)
            control_body = getattr(control, "text", "") or ""
            if control_status < 400:
                # 任意路径都 200：catch-all / SPA 兜底，无法证明该端点真实存在。
                return (), status, "CONTROL_IS_CATCH_ALL"
            if extract_unauth_markers(control_body):
                return (), status, "CONTROL_CONTAINS_MARKERS"
            return markers, status, "OK"
        except ProbeBudgetExceeded:
            raise
        except Exception:
            return (), 0, "TRANSPORT_ERROR"

    # -- SQLi 体量差分轴 -----------------------------------------------------
    def _sqli_volume_axis(
        self,
        session: "BudgetedSession",
        url: str,
        param: str,
        use_body: bool,
    ) -> Optional[Tuple[Tuple[str, ...], int, str]]:
        """
        闭合/注释载荷 -> 返回集体量差分（基线 vs 注入）。

        成立条件（全部满足）：
          1) 基线与注入均为 2xx；
          2) 注入的条目数 >= 基线+2（且 >=3），或字节数 >= max(基线*1.5, 基线+800)；
          3) 能从注入响应中提取"基线不存在"的稳定标记（供 Fresh 复验逐字比对）。

        任一步失败返回 None；预算耗尽向上抛。
        """
        try:
            baseline_body, baseline_status, _ = self._fetch_body(session, url, param, "1", use_body)
        except ProbeBudgetExceeded:
            raise
        except Exception:
            return None
        if not (200 <= baseline_status < 300):
            return None
        base_items, base_len = _volume(baseline_body)

        for payload in SQLI_CLOSURE_PAYLOADS:
            if session.exceeded:
                return None
            try:
                body, status, _ = self._fetch_body(session, url, param, payload, use_body)
            except ProbeBudgetExceeded:
                raise
            except Exception:
                continue
            if not (200 <= status < 300) or not body or body == baseline_body:
                continue
            items, length = _volume(body)
            grew_items = items >= base_items + 2 and items >= 3
            grew_bytes = length >= max(int(base_len * 1.5), base_len + 800)
            if not (grew_items or grew_bytes):
                continue
            marker = _diff_marker(body, baseline_body)
            if not marker:
                continue
            return (marker,), status, payload
        return None

    # -- SQLi 标记轴 ---------------------------------------------------------
    def _fetch_body(
        self,
        session: "BudgetedSession",
        url: str,
        param: str,
        value: str,
        use_body: bool,
    ) -> Tuple[str, int, float]:
        if use_body:
            response = session.post(url, data={param: value}, timeout=self.timeout)
        else:
            response = session.get(
                inject_query_param(url, param, value), timeout=self.timeout
            )
        return (
            getattr(response, "text", "") or "",
            int(getattr(response, "status_code", 0) or 0),
            float(getattr(response, "latency_ms", 0.0) or 0.0),
        )

    def _sqli_time_axis(
        self,
        session: "BudgetedSession",
        url: str,
        param: str,
        vector: str,
        use_body: bool,
    ) -> Tuple[float, int]:
        """
        时间型盲注轴：基线 vs 注入的往返耗时差分。

        阈值（保守、可复验）：
          - 基线 >= 1500ms 视为环境噪声过大，直接放弃（0）；
          - 注入耗时 >= max(2500ms, 基线 + 2000ms) 才成立；
          - 复验阈值 = 基线 + 1500ms（低于观测差，但远高于正常抖动）。
        """
        try:
            _, _, base_ms = self._fetch_body(session, url, param, "1", use_body)
            _, status, inj_ms = self._fetch_body(session, url, param, vector, use_body)
        except ProbeBudgetExceeded:
            raise
        except Exception:
            return 0.0, 0
        if base_ms >= 1500.0 or inj_ms <= 0.0:
            return 0.0, status
        if inj_ms >= max(2500.0, base_ms + 2000.0):
            return base_ms + 1500.0, status
        return 0.0, status

    def _sqli_proof_markers(
        self,
        session: "BudgetedSession",
        url: str,
        param: str,
        vector: str,
        use_body: bool,
    ) -> Tuple[Tuple[str, ...], int]:
        """
        基线差分：返回「注入后出现且基线不存在」的 SQL 错误签名 + 注入响应状态码。

        基线用中性值 `1`（不改变参数类型族）；任何一步失败或预算耗尽都返回空，
        宁可不确认，也不把通用错误页当成注入证据。
        """
        try:
            baseline, _, _ = self._fetch_body(session, url, param, "1", use_body)
            injected, status, _ = self._fetch_body(session, url, param, vector, use_body)
        except ProbeBudgetExceeded:
            raise
        except Exception:
            return (), 0
        if not injected:
            return (), status
        # 存**响应中的原始大小写子串**作为标记：Fresh 复验按逐字串比对，
        # 规范化成小写会导致复验侧大小写不匹配（假阴性）。
        markers: List[str] = []
        for signature in SQL_ERROR_SIGNATURES:
            match = re.search(re.escape(signature), injected, re.IGNORECASE)
            if match is None:
                continue
            if re.search(re.escape(signature), baseline, re.IGNORECASE):
                continue  # 基线里本来就有 -> 通用错误页，不是注入证据
            marker = match.group(0)
            if marker not in markers:
                markers.append(marker)
        return tuple(markers), status

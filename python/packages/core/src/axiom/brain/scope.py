# -*- coding: utf-8 -*-
"""
Axiom 法定授权测试范围与交战规则 (Rules of Engagement, RoE) 门禁
对标 AD-07 (D7) 规范：支持显式外部授权凭证核验、只读优先策略与高危破坏性动作物理硬拦截。
"""

from __future__ import annotations

import datetime as _datetime
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional, Union
from urllib.parse import urlparse


class OutOfScopeError(ValueError):
    """当尝试向授权测试范围外的目标主机/网络资产发包时抛出"""


class RoEBoundaryViolationError(ValueError):
    """当发包请求违反法定测试交战规则 (如命中排除黑名单路径、非授权危险动词) 时抛出"""


class AuthorizationPrerequisiteError(ValueError):
    """当尝试向外部生产目标发起实弹请求但缺失法定书面授权记录时抛出"""


class DestructiveActionBlockedError(RoEBoundaryViolationError):
    """当尝试在未授权破坏性动作的交战范围下调用 DELETE/DROP 等动作时抛出"""


# 单标签主机名正则：首尾字母或数字，中间可含连字符；整体由点分隔的若干标签组成。
# 用于规范化与校验主机名，拒绝空格、非法字符与通配符。
_HOSTNAME_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$"
)


def _normalize_host(host: object) -> str:
    """
    规范化并校验主机名：小写、去首尾空白、去除尾随点。

    Fail-Closed 语义：
    - 非字符串 -> ValueError
    - 归一后为空 -> ValueError
    - 含通配符 '*' -> ValueError（仅接受完整主机名）
    - 不符合 RFC-1123 单标签结构（含空格、非法字符、空标签等）-> ValueError

    不做 DNS 查询，纯字符串运算。
    """
    if not isinstance(host, str):
        raise ValueError(f"Hostname must be a string, got {type(host).__name__}")
    normalized = host.strip().lower().rstrip(".")
    if not normalized:
        raise ValueError("Hostname must not be empty")
    if "*" in normalized:
        raise ValueError(f"Wildcard character is not allowed in hostname: {host!r}")
    if not _HOSTNAME_RE.match(normalized):
        raise ValueError(f"Invalid hostname: {host!r}")
    return normalized


@dataclass(frozen=True)
class CanaryAuthorizationRecord:
    """
    法定外部资产交战授权记录凭证 (Canary Authorization Record)
    对标 AD-07 (D7): 外部真实目标的物理发包必须具备明确的授权审计底账

    精确主机授权语义（主机授权范围硬化）：
    - target_domain 为授权的根主机，默认只覆盖该主机的精确匹配。
    - authorized_subdomains 为显式授权的子域名清单（可选），缺失时默认为空集，
      不隐式授权任何子域。
    - is_valid_for(host) 仅当 host 精确等于 target_domain，或精确列入
      authorized_subdomains 时返回 True；禁止以 endswith 后缀自动授予子域。
    """
    authorization_id: str
    target_domain: str
    authorized_by: str
    authorized_at: str
    valid_until: str
    engagement_type: str = "READ_ONLY_CANARY"
    allow_destructive: bool = False
    notes: str = ""
    authorized_subdomains: frozenset[str] = field(default_factory=frozenset)
    # 正式授权契约新增字段（CANARY-AUTHORIZATION-CONTRACT.md）：
    # operator_identity / approved_by / approved_at / approval_reference / scope_statement
    # 为人工批准与范围声明物证；allowed_methods / excluded_paths 为运行时范围参数，
    # 由生产入口传递至 ResearchScope。缺失/类型错误/空值由 load_authorization_record()
    # 在物理发包前 Fail-Closed 拒绝；此处仅作归一化存储（对直接构造保持宽松）。
    operator_identity: dict = field(default_factory=dict)
    allowed_methods: List[str] = field(default_factory=list)
    excluded_paths: List[str] = field(default_factory=list)
    approved_by: str = ""
    approved_at: str = ""
    approval_reference: str = ""
    scope_statement: str = ""

    def __post_init__(self) -> None:
        # 规范化并校验授权根主机。
        root = _normalize_host(self.target_domain)
        object.__setattr__(self, "target_domain", root)

        # 归一化允许方法清单：大写、去空白；仅存储，不在此扩大/收紧（加载器与门禁分别校验）。
        if self.allowed_methods:
            normalized_methods: List[str] = [
                m.upper().strip() for m in self.allowed_methods if isinstance(m, str)
            ]
            object.__setattr__(self, "allowed_methods", normalized_methods)
        if self.excluded_paths:
            normalized_paths: List[str] = [
                p for p in self.excluded_paths if isinstance(p, str)
            ]
            object.__setattr__(self, "excluded_paths", normalized_paths)

        # 规范化并校验显式子域名清单：仅接受完整主机名，禁止通配符与根域外条目。
        raw = self.authorized_subdomains
        if isinstance(raw, (str, bytes)):
            raise ValueError(
                f"authorized_subdomains must be a list of hostnames, got {type(raw).__name__}"
            )
        if not isinstance(raw, (list, tuple, frozenset, set)):
            raise ValueError(
                f"authorized_subdomains must be a list of hostnames, got {type(raw).__name__}"
            )
        normalized: set[str] = set()
        for entry in raw:
            if not isinstance(entry, str):
                raise ValueError(
                    f"authorized_subdomains entries must be strings, "
                    f"got {type(entry).__name__}"
                )
            sub = _normalize_host(entry)
            # 必须严格归属根域下（以 ".根" 结尾且不等於根本身）。
            if not (sub.endswith("." + root) and sub != root):
                raise ValueError(
                    f"authorized_subdomain '{entry}' is not a proper subdomain "
                    f"of root '{root}'"
                )
            normalized.add(sub)
        object.__setattr__(self, "authorized_subdomains", frozenset(normalized))

    def is_valid_for(self, target: str) -> bool:
        """
        断言当前授权凭据是否合法覆盖目标主机（精确匹配语义）。

        仅当目标精确等于授权根主机，或精确列入 authorized_subdomains 时视为覆盖。
        禁止以 endswith 后缀自动授予子域；输入规范化失败（无效主机名）返回 False。
        """
        try:
            tgt = _normalize_host(target)
        except ValueError:
            return False
        return tgt == self.target_domain or tgt in self.authorized_subdomains


def _parse_authorization_timestamp(value: str, field_name: str) -> _datetime.datetime:
    """
    严格解析 ISO-8601 授权时间字段，要求具备明确 UTC 时区语义 (D7-准则6)。

    Fail-Closed 语义：
    - 非字符串 / 空串 -> ValueError
    - 格式非法 -> ValueError
    - 缺少时区信息 -> ValueError（要求显式时区）
    - 非 UTC 时区 -> ValueError（D7 要求统一 UTC 基准）

    返回以 UTC 表示的带时区 datetime。
    """
    if not isinstance(value, str) or not value.strip():
        raise ValueError(
            f"Authorization timestamp '{field_name}' must be a non-empty ISO-8601 string"
        )
    text = value.strip()
    # fromisoformat 在 3.11+ 已支持 'Z'；此处显式归一以保证跨版本稳健。
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = _datetime.datetime.fromisoformat(text)
    except ValueError:
        raise ValueError(
            f"Authorization timestamp '{field_name}' is not a valid ISO-8601 string: {value!r}"
        )
    if parsed.tzinfo is None:
        raise ValueError(
            f"Authorization timestamp '{field_name}' must carry an explicit timezone: {value!r}"
        )
    if parsed.utcoffset() != _datetime.timedelta(0):
        raise ValueError(
            f"Authorization timestamp '{field_name}' must be in UTC "
            f"(got offset {parsed.utcoffset()}): {value!r}"
        )
    return parsed.astimezone(_datetime.timezone.utc)


def _assert_authorization_in_effect_window(record: CanaryAuthorizationRecord) -> None:
    """
    校验授权记录是否处于生效窗口 [authorized_at, valid_until] (D7-准则6)。

    闭区间两端均合法；窗口自身无效（生效晚于失效）或当前 UTC 时间位于窗口外时，
    统一抛 AuthorizationPrerequisiteError Fail-Closed，不降级为通过。
    """
    now = _datetime.datetime.now(_datetime.timezone.utc)
    authorized_at = _parse_authorization_timestamp(record.authorized_at, "authorized_at")
    valid_until = _parse_authorization_timestamp(record.valid_until, "valid_until")
    if authorized_at > valid_until:
        raise AuthorizationPrerequisiteError(
            f"Authorization record '{record.authorization_id}' has invalid time window "
            f"(authorized_at {authorized_at.isoformat()} > valid_until {valid_until.isoformat()})"
        )
    if not (authorized_at <= now <= valid_until):
        raise AuthorizationPrerequisiteError(
            f"Authorization record '{record.authorization_id}' is not in effect at now "
            f"(authorized_at {authorized_at.isoformat()}, valid_until {valid_until.isoformat()}, "
            f"now {now.isoformat()})"
        )


# 默认真实授权凭证路径：configs/local/authorized_canary.json
# configs/local 为 gitignore 保护目录（不入库真实凭据）；configs/examples/*.example.json
# 为声明式模板（EXAMPLE），本 loader 默认不会读取 examples，避免把 example 当成 REAL。
def _find_repo_root(start: Path) -> Path:
    for parent in start.parents:
        if (parent / "configs").is_dir() and (parent / "python").is_dir():
            return parent
    return start.parent

_REPO_ROOT = _find_repo_root(Path(__file__).resolve())
DEFAULT_AUTHORIZATION_PATH: Path = _REPO_ROOT / "configs" / "local" / "authorized_canary.json"

# 法定授权必填字段（对齐 CANARY-AUTHORIZATION-CONTRACT.md 正式契约）。
# _AUTH_REQUIRED_FIELDS：所有契约要求必须存在的键（含非字符串类型）。
_AUTH_REQUIRED_FIELDS: tuple[str, ...] = (
    "authorization_id",
    "target_domain",
    "authorized_by",
    "approved_by",
    "approved_at",
    "authorized_at",
    "valid_until",
    "approval_reference",
    "scope_statement",
    "operator_identity",
    "allowed_methods",
)
# _AUTH_REQUIRED_STR_FIELDS：要求非空字符串的契约字段。
_AUTH_REQUIRED_STR_FIELDS: tuple[str, ...] = (
    "authorization_id",
    "target_domain",
    "authorized_by",
    "approved_by",
    "approval_reference",
    "scope_statement",
)
# _AUTH_REQUIRED_TIMESTAMP_FIELDS：要求 ISO-8601 UTC 时间戳的契约字段。
_AUTH_REQUIRED_TIMESTAMP_FIELDS: tuple[str, ...] = (
    "approved_at",
    "authorized_at",
    "valid_until",
)

# 唯一受支持的生产外部授权类型白名单 (AD-07 补充契约 ADR 0010)。
# 生产外部执行仅允许 READ_ONLY_CANARY；任何其它显式值（含 FULL_ACCESS、空串、
# 大小写/拼写错误、非字符串）均不被接受为有效外部授权。
_SUPPORTED_ENGAGEMENT_TYPES: frozenset[str] = frozenset({"READ_ONLY_CANARY"})
# engagement_type 缺失时的缺省值（仍属白名单内）。
_DEFAULT_ENGAGEMENT_TYPE: str = "READ_ONLY_CANARY"


def load_authorization_record(
    path: Optional[Union[Path, str]] = None,
) -> Optional[CanaryAuthorizationRecord]:
    """
    从本地 JSON 文件加载法定授权凭证为 CanaryAuthorizationRecord。

    - 仅接受本地 Path/字符串路径，不接受远程 URL；不产生任何网络行为。
    - path 为 None 时回退到默认真实路径 DEFAULT_AUTHORIZATION_PATH
      (configs/local/authorized_canary.json)；该默认文件缺失时返回 None，
      由 RoEEnforcementGate 在物理发包前保持 Fail-Closed，绝不生成默认授权。
    - path 显式给定时：文件缺失直接抛出 FileNotFoundError（明确报错、Fail-Closed）。
    - JSON 顶层必须为 object（dict）；必填字段缺失、类型非非空 str、或 JSON 非法时
      立即抛出 ValueError；不吞异常、不转默认、不伪造/example 记录继续执行。
    - engagement_type / allow_destructive / notes 缺失时保持 CanaryAuthorizationRecord
      默认值 (READ_ONLY_CANARY / False / "")。
    - 正式契约新增字段（approved_by / approved_at / approval_reference /
      scope_statement / operator_identity / allowed_methods）为必填：缺失、类型错误、
      空值或 READ_ONLY_CANARY 下 allowed_methods 非 GET/HEAD 子集，均抛 ValueError
      Fail-Closed；excluded_paths 可选（缺失时为空清单）。

    复用边界：与 CanaryAuthorizationRecord 同处 axiom.brain.scope，
    供 run_targeted_audit CLI 与 ResearchScope/RoEEnforcementGate 执行链统一消费。
    """
    if path is None:
        target = DEFAULT_AUTHORIZATION_PATH
        if not target.is_file():
            # 默认真实授权路径缺失 -> 返回 None，由 RoE 保持 Fail-Closed（不伪造授权）
            return None
    else:
        target = Path(path)
        if not target.is_file():
            raise FileNotFoundError(f"Authorization record not found (fail-closed): {target}")

    try:
        raw_text = target.read_text(encoding="utf-8")
        data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Authorization record JSON at '{target}' is not valid JSON: {exc}") from exc

    if not isinstance(data, dict):
        raise ValueError(
            f"Authorization record JSON at '{target}' must be a top-level object, "
            f"got {type(data).__name__}"
        )

    missing = [key for key in _AUTH_REQUIRED_FIELDS if key not in data]
    if missing:
        raise ValueError(
            f"Authorization record JSON at '{target}' missing required field(s): "
            f"{', '.join(missing)}"
        )

    # 必填字符串字段：类型与空值检查。
    wrong_type = [
        key for key in _AUTH_REQUIRED_STR_FIELDS
        if not isinstance(data[key], str) or not data[key].strip()
    ]
    if wrong_type:
        raise ValueError(
            f"Authorization record JSON at '{target}' required field(s) must be non-empty strings: "
            f"{', '.join(wrong_type)}"
        )

    # 必填时间戳字段：ISO-8601 UTC 格式校验（approved_at / authorized_at / valid_until）。
    for ts_field in _AUTH_REQUIRED_TIMESTAMP_FIELDS:
        _parse_authorization_timestamp(data[ts_field], ts_field)

    # engagement_type：缺失 -> 缺省 READ_ONLY_CANARY；显式提供但非字符串或不在
    # 生产白名单内 -> ValueError Fail-Closed（不透传、不降级）。
    engagement_type = data.get("engagement_type", _DEFAULT_ENGAGEMENT_TYPE)
    if not isinstance(engagement_type, str) or engagement_type not in _SUPPORTED_ENGAGEMENT_TYPES:
        raise ValueError(
            f"Authorization record JSON at '{target}' has unsupported engagement_type "
            f"{engagement_type!r}; the only supported production external authorization "
            f"type is {sorted(_SUPPORTED_ENGAGEMENT_TYPES)} "
            f"(ADR 0010)."
        )

    # operator_identity：人工批准身份对象，human_operator_id / role / tenant_id 非空字符串。
    operator_identity = data["operator_identity"]
    if not isinstance(operator_identity, dict):
        raise ValueError(
            "Authorization record JSON at '{target}' operator_identity must be an object "
            "with human_operator_id, role, tenant_id".format(target=target)
        )
    for op_field in ("human_operator_id", "role", "tenant_id"):
        op_value = operator_identity.get(op_field)
        if not isinstance(op_value, str) or not op_value.strip():
            raise ValueError(
                f"Authorization record JSON at '{target}' operator_identity.{op_field} "
                "must be a non-empty string"
            )

    # allowed_methods：非空字符串清单；READ_ONLY_CANARY 须为 GET/HEAD 子集 (ADR 0009)。
    allowed_methods = data["allowed_methods"]
    if not isinstance(allowed_methods, list) or not allowed_methods:
        raise ValueError(
            f"Authorization record JSON at '{target}' allowed_methods must be a "
            "non-empty list of HTTP methods"
        )
    normalized_methods: list[str] = []
    for method in allowed_methods:
        if not isinstance(method, str) or not method.strip():
            raise ValueError(
                f"Authorization record JSON at '{target}' allowed_methods entries "
                "must be non-empty strings"
            )
        normalized_methods.append(method.upper().strip())
    if engagement_type == "READ_ONLY_CANARY":
        out_of_cap = [m for m in normalized_methods if m not in ("GET", "HEAD")]
        if out_of_cap:
            raise ValueError(
                f"Authorization record JSON at '{target}' READ_ONLY_CANARY allowed_methods "
                f"must be a subset of GET/HEAD, got {normalized_methods} (ADR 0009)"
            )

    # excluded_paths：可选；若提供须为字符串清单。
    excluded_paths = data.get("excluded_paths", [])
    if excluded_paths is not None:
        if not isinstance(excluded_paths, list) or not all(
            isinstance(p, str) for p in excluded_paths
        ):
            raise ValueError(
                f"Authorization record JSON at '{target}' excluded_paths must be a "
                "list of strings"
            )

    return CanaryAuthorizationRecord(
        authorization_id=data["authorization_id"],
        target_domain=data["target_domain"],
        authorized_by=data["authorized_by"],
        approved_by=data["approved_by"],
        # 时间戳仅做格式校验（_AUTH_REQUIRED_TIMESTAMP_FIELDS 循环），存储原始字符串；
        # 生效窗口由 RoEEnforcementGate 二次解析，存储格式不影响功能。
        approved_at=data["approved_at"],
        authorized_at=data["authorized_at"],
        valid_until=data["valid_until"],
        approval_reference=data["approval_reference"],
        scope_statement=data["scope_statement"],
        operator_identity=operator_identity,
        engagement_type=engagement_type,
        allow_destructive=bool(data.get("allow_destructive", False)),
        notes=data.get("notes", ""),
        # 显式授权的子域名清单（可选）：缺失时默认为空集合，不隐式授权任何子域。
        # 其类型/格式/根域归属由 CanaryAuthorizationRecord.__post_init__ 严格校验。
        authorized_subdomains=data.get("authorized_subdomains", []),
        allowed_methods=normalized_methods,
        excluded_paths=list(excluded_paths) if excluded_paths else [],
    )


@dataclass
class ResearchScope:
    """
    法定科研与测试授权边界
    默认策略安全铁律 (AD-07): allow_destructive 默认 False (只读优先，默认排除 DELETE)
    """
    target_domain: str
    included_subdomains: List[str] = field(default_factory=list)
    excluded_paths: List[str] = field(default_factory=list)
    allowed_methods: Optional[List[str]] = None
    authorization_boundary: str = "AUTHORIZED_ENGAGEMENT_ONLY"
    allow_destructive: bool = False
    authorization_record: Optional[CanaryAuthorizationRecord] = None

    def __post_init__(self) -> None:
        if self.allowed_methods is None:
            if self.allow_destructive:
                self.allowed_methods = ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"]
            else:
                # 默认只读/非破坏性安全白名单：物理排除 DELETE
                self.allowed_methods = ["GET", "POST", "PUT", "PATCH", "HEAD", "OPTIONS"]
        else:
            self.allowed_methods = [m.upper().strip() for m in self.allowed_methods]

    def is_method_allowed(self, method: str) -> bool:
        methods = self.allowed_methods or []
        return method.upper() in [m.upper() for m in methods]

    def is_path_excluded(self, path: str) -> bool:
        clean_path = (path or "/").split("?")[0]
        for ex in self.excluded_paths:
            ex_pattern = ex.strip()
            if not ex_pattern:
                continue
            if clean_path == ex_pattern or clean_path.startswith(ex_pattern.rstrip("*")):
                return True
            if "*" in ex_pattern:
                prefix = ex_pattern.split("*")[0]
                if prefix and clean_path.startswith(prefix):
                    return True
        return False


class RoEEnforcementGate:
    """
    Invar 法定测试交战规则 (Rules of Engagement, RoE) 前置安全门禁
    对齐各大 Bug Bounty 与企业 SRC 法定授权：
    在物理网络发包前的最后一毫秒实施强制校验。凡越界资产、排除黑名单路径、非授权动词，绝对阻断！
    """

    @classmethod
    def assert_scope_present(cls, scope: Optional[ResearchScope]) -> None:
        """
        【Fail-Closed 契约】强制断言授权范围 (ResearchScope) 已显式提供。

        缺失 scope 意味着本次物理执行没有任何可证明的目标授权边界，属授权前置条件
        缺失，复用既有 AuthorizationPrerequisiteError（与“外部目标无授权记录”同类
        语义），不借用能力缺陷类异常。
        拒绝必须发生在任何物理执行副作用（临时文件、子进程 spawn、socket）之前。
        """
        if scope is None:
            raise AuthorizationPrerequisiteError(
                "Authorization prerequisite missing: physical network execution requires an "
                "explicit ResearchScope (target_domain / allowed_methods / authorization_record); "
                "scope is None. No implicit exemption is granted."
            )

    @classmethod
    def assert_allowed(
        cls,
        url: str,
        method: str,
        scope: ResearchScope,
    ) -> None:
        parsed = urlparse(url)
        host = parsed.hostname or ""

        # 1. 域名资产授权边界校验 (Host Scope Check) —— 精确匹配语义
        #    运行时范围（target_domain / included_subdomains）只做精确匹配，
        #    不以 endswith 后缀自动授予子域；规范化失败时 Fail-Closed 拒绝。
        try:
            host_norm = _normalize_host(host)
            tgt_norm = _normalize_host(scope.target_domain)
            included_norm = {_normalize_host(s) for s in scope.included_subdomains}
        except ValueError as exc:
            raise OutOfScopeError(f"Invalid host in authorization scope: {exc}")

        is_target = host_norm == tgt_norm
        is_included = host_norm in included_norm
        if not (is_target or is_included):
            raise OutOfScopeError(
                f"Host '{host}' is outside authorized engagement scope (Target: {scope.target_domain})"
            )

        # 2a. READ_ONLY_CANARY 只读方法硬上限 (AD-07 补充契约 ADR 0009)
        #     在通用 allowed_methods 成员判断放行之前执行：READ_ONLY_CANARY 仅允许
        #     GET/HEAD 进入后续校验；POST/PUT/PATCH/DELETE 等即使在白名单中也必须拒绝。
        #     硬上限仅由 engagement_type 决定，与 allow_destructive 无关。
        m_upper = method.upper()
        if (
            scope.authorization_record is not None
            and scope.authorization_record.engagement_type == "READ_ONLY_CANARY"
            and m_upper not in ("GET", "HEAD")
        ):
            if m_upper == "DELETE":
                raise DestructiveActionBlockedError(
                    f"READ_ONLY_CANARY hard method cap: HTTP Method '{m_upper}' is disallowed by "
                    f"program rules (only GET/HEAD permitted for READ_ONLY_CANARY, even if present "
                    f"in allowed_methods): {scope.allowed_methods}"
                )
            raise RoEBoundaryViolationError(
                f"READ_ONLY_CANARY hard method cap: HTTP Method '{m_upper}' is disallowed by "
                f"program rules (only GET/HEAD permitted for READ_ONLY_CANARY, even if present "
                f"in allowed_methods): {scope.allowed_methods}"
            )

        # 2. 动词白名单与破坏性动作硬校验 (Allowed Methods & Destructive Action Check)
        if not scope.is_method_allowed(m_upper):
            if m_upper == "DELETE":
                raise DestructiveActionBlockedError(
                    f"HTTP Method 'DELETE' is disallowed by program rules (allow_destructive=False): {scope.allowed_methods}"
                )
            raise RoEBoundaryViolationError(
                f"HTTP Method '{m_upper}' is disallowed by program rules: {scope.allowed_methods}"
            )

        # 3. 排除路径黑名单校验 (Excluded Paths Check)
        path = parsed.path or "/"
        if scope.is_path_excluded(path):
            raise RoEBoundaryViolationError(
                f"Path '{path}' violates excluded paths constraint: {scope.excluded_paths}"
            )

        # 4. 外部实弹目标授权凭证覆盖性断言 (Fail-Closed)
        is_local = host in {"127.0.0.1", "localhost", "::1"}
        if not is_local:
            record = scope.authorization_record
            if record is None:
                raise AuthorizationPrerequisiteError(
                    f"External target '{host}' has no authorization record; failing closed before any physical request"
                )
            # 4a. engagement_type 白名单校验 (AD-07 补充契约 ADR 0010)：
            #     即使调用方把写方法写入 allowed_methods 且时间窗口有效、域名覆盖，
            #     非白名单的 engagement_type 也必须在任何物理发包前 Fail-Closed。
            #     该校验优先于 allowed_methods 成员判断，调用方配置不得绕过。
            if record.engagement_type not in _SUPPORTED_ENGAGEMENT_TYPES:
                raise AuthorizationPrerequisiteError(
                    f"External target '{host}' uses unsupported engagement_type "
                    f"'{record.engagement_type}' (record '{record.authorization_id}'); "
                    f"only {sorted(_SUPPORTED_ENGAGEMENT_TYPES)} is authorized for "
                    f"production external execution (ADR 0010); failing closed"
                )
            if not record.is_valid_for(host):
                raise AuthorizationPrerequisiteError(
                    f"Authorization record '{record.authorization_id}' does not cover host '{host}'"
                )
            # 5. 授权有效期窗口校验 (D7-准则6)：闭区间 [authorized_at, valid_until]
            _assert_authorization_in_effect_window(record)

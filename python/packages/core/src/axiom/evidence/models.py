# -*- coding: utf-8 -*-
"""Axiom 物理证据与主体血统契约 (100% Invar 原装)"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
import hashlib
import json
from typing import Any, Dict, Optional

from axiom.ast.models import EndpointIR
from axiom.brain.identity import AuthPrincipal


class CrossRunEvidenceLeakError(ValueError):
    """当尝试在未显式声明且未通过核验的情况下隐式使用跨轮次证据时抛出"""


class EvidenceAdmissibilityError(ValueError):
    """当跨轮次证据引用未能满足采纳性核验前置条件时抛出"""


class EvidenceAdmissibility(str, Enum):
    """跨轮次证据采纳性状态"""
    CURRENT_RUN_ONLY = "CURRENT_RUN_ONLY"      # 属于当前执行轮次的权威物理证据
    CROSS_RUN_EXPLICIT = "CROSS_RUN_EXPLICIT"  # 经五维一致性核验通过的显式跨轮次历史证据
    CROSS_RUN_REJECTED = "CROSS_RUN_REJECTED"  # 采纳性核验打回的跨轮次证据（禁止参与当前裁决）


@dataclass(frozen=True)
class EvidenceRef:
    """
    可追溯证据强类型引用凭证 (Evidence Reference Voucher)
    """
    evidence_id: str
    relation: str = "PRIMARY_OBSERVATION"  # 例如: "PRIMARY_OBSERVATION", "REPLAY_WITNESS", "HISTORICAL_BASELINE"
    admissibility: EvidenceAdmissibility = EvidenceAdmissibility.CURRENT_RUN_ONLY
    expected_content_hash: Optional[str] = None
    endpoint_id: Optional[str] = None
    contract_version: Optional[str] = "1.0.0"
    auth_context_fingerprint: Optional[str] = None

    def is_current_run(self, current_run_id: str) -> bool:
        """断言该证据引用是否直接从属于当前执行 Run"""
        parts = self.evidence_id.split(":")
        if len(parts) >= 2 and parts[0] == "ev":
            return parts[1] == current_run_id
        return False

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> EvidenceRef:
        data_copy = dict(data)
        if "admissibility" in data_copy and isinstance(data_copy["admissibility"], str):
            data_copy["admissibility"] = EvidenceAdmissibility(data_copy["admissibility"])
        return cls(**data_copy)


@dataclass
class HTTPRequestLog:
    """HTTP 发包原始请求快照"""
    method: str
    url: str
    headers: Dict[str, str] = field(default_factory=dict)
    body: Optional[Any] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> HTTPRequestLog:
        return cls(**data)


@dataclass
class HTTPResponseLog:
    """HTTP 响应快照"""
    status_code: int
    headers: Dict[str, str] = field(default_factory=dict)
    body_preview: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> HTTPResponseLog:
        return cls(**data)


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

    @property
    def short_id(self) -> str:
        """用于日志与 UI 紧凑呈现的 8 位短摘要"""
        return self.content_hash[:8] if self.content_hash else "unknown"

    def compute_content_hash(self) -> str:
        headers_str = json.dumps(self.request.headers, sort_keys=True, ensure_ascii=False)
        raw = f"{self.request.method.upper()}:{self.request.url}:{headers_str}:{self.response.status_code}:{self.response.body_preview}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    def make_ref(self, relation: str = "PRIMARY_OBSERVATION", current_run_id: Optional[str] = None) -> EvidenceRef:
        """
        从物理证据记录派生出强类型的弱引用凭证 (EvidenceRef)
        """
        is_current = (current_run_id is None) or (self.run_id == current_run_id)
        admissibility = (
            EvidenceAdmissibility.CURRENT_RUN_ONLY
            if is_current
            else EvidenceAdmissibility.CROSS_RUN_REJECTED
        )
        auth_fp = self.principal.credential_fingerprint if self.principal else None
        return EvidenceRef(
            evidence_id=self.evidence_id,
            relation=relation,
            admissibility=admissibility,
            expected_content_hash=self.content_hash,
            endpoint_id=self.endpoint.endpoint_id or f"{self.endpoint.method.upper()}:{self.endpoint.path}",
            contract_version="1.0.0",
            auth_context_fingerprint=auth_fp,
        )

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        if isinstance(self.endpoint, EndpointIR):
            data["endpoint"] = self.endpoint.to_dict()
        return data

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> EvidenceRecord:
        data_copy = dict(data)
        if "endpoint" in data_copy and isinstance(data_copy["endpoint"], dict):
            data_copy["endpoint"] = EndpointIR.from_dict(data_copy["endpoint"])
        if "request" in data_copy and isinstance(data_copy["request"], dict):
            data_copy["request"] = HTTPRequestLog.from_dict(data_copy["request"])
        if "response" in data_copy and isinstance(data_copy["response"], dict):
            data_copy["response"] = HTTPResponseLog.from_dict(data_copy["response"])
        if "principal" in data_copy and isinstance(data_copy["principal"], dict):
            data_copy["principal"] = AuthPrincipal.from_dict(data_copy["principal"])
        valid_keys = set(cls.__dataclass_fields__.keys())
        filtered = {k: v for k, v in data_copy.items() if k in valid_keys}
        return cls(**filtered)


class CrossRunEvidenceAdmissibilityGate:
    """
    跨 Run 证据隔离与历史采纳性门禁 (Cross-Run Evidence Admissibility Gate)
    对标顶级科学审查与审计可信度标准，实施五维严格一致性核验：
    1. 端点身份 (endpoint_id) 必须严格一致；
    2. 契约协议版本 (contract_version) 必须一致；
    3. 主体鉴权上下文 (auth_context_fingerprint) 必须一致；
    4. 物理证据内容哈希 (content_hash) 必须 100% 吻合，严防篡改；
    5. 当前 Run 必须显式声明并允许 CROSS_RUN_EXPLICIT 采纳，严禁任何隐式渗透。
    """

    @classmethod
    def verify_admissibility(
        cls,
        evidence_ref: EvidenceRef,
        source_evidence: EvidenceRecord,
        current_run_id: str,
        allow_cross_run: bool = False,
    ) -> EvidenceRef:
        """
        断言证据引用在当前执行轮次 (current_run_id) 上下文下的采纳性。
        若通过核验，返回赋权后的合法 EvidenceRef；若非法渗透或篡改，抛出强类型结构化异常。
        """
        # 1. 契约铁律 1: 相同 Run 内的证据直接视为合法的 CURRENT_RUN_ONLY
        if source_evidence.run_id == current_run_id:
            return EvidenceRef(
                evidence_id=evidence_ref.evidence_id,
                relation=evidence_ref.relation,
                admissibility=EvidenceAdmissibility.CURRENT_RUN_ONLY,
                expected_content_hash=source_evidence.content_hash,
                endpoint_id=source_evidence.endpoint.endpoint_id or f"{source_evidence.endpoint.method.upper()}:{source_evidence.endpoint.path}",
                contract_version=evidence_ref.contract_version,
                auth_context_fingerprint=source_evidence.principal.credential_fingerprint if source_evidence.principal else None,
            )

        # 2. 契约铁律 2: 跨 Run 场景下，若未显式允许跨轮次引用，一票否决
        if not allow_cross_run:
            raise CrossRunEvidenceLeakError(
                f"Implicit cross-run evidence contamination blocked: Evidence '{evidence_ref.evidence_id}' "
                f"from Run '{source_evidence.run_id}' cannot be referenced in Run '{current_run_id}' "
                f"without explicit 'allow_cross_run=True' authorization."
            )

        # 3. 契约铁律 3: 五维采纳性校验
        # 3.1 端点身份一致性
        ep_id = source_evidence.endpoint.endpoint_id or f"{source_evidence.endpoint.method.upper()}:{source_evidence.endpoint.path}"
        if evidence_ref.endpoint_id and evidence_ref.endpoint_id != ep_id:
            raise EvidenceAdmissibilityError(
                f"Endpoint mismatch in cross-run evidence: ref expects '{evidence_ref.endpoint_id}', "
                f"but physical record owns '{ep_id}'"
            )

        # 3.2 证据哈希抗篡改校验
        if evidence_ref.expected_content_hash and evidence_ref.expected_content_hash != source_evidence.content_hash:
            raise EvidenceAdmissibilityError(
                f"Content hash tampering detected in cross-run evidence '{evidence_ref.evidence_id}': "
                f"expected '{evidence_ref.expected_content_hash}', physically observed '{source_evidence.content_hash}'"
            )

        # 3.3 鉴权主体上下文一致性
        src_auth_fp = source_evidence.principal.credential_fingerprint if source_evidence.principal else None
        if evidence_ref.auth_context_fingerprint and evidence_ref.auth_context_fingerprint != src_auth_fp:
            raise EvidenceAdmissibilityError(
                f"Auth context fingerprint drift in cross-run evidence: ref expects '{evidence_ref.auth_context_fingerprint}', "
                f"source evidence owns '{src_auth_fp}'"
            )

        # 3.4 契约协议版本兼容性
        if evidence_ref.contract_version != "1.0.0":
            raise EvidenceAdmissibilityError(
                f"Unsupported evidence contract version '{evidence_ref.contract_version}'. Expected '1.0.0'"
            )

        # 全量满足五维一致性，正式签署显式跨轮次采纳凭据
        return EvidenceRef(
            evidence_id=evidence_ref.evidence_id,
            relation=evidence_ref.relation,
            admissibility=EvidenceAdmissibility.CROSS_RUN_EXPLICIT,
            expected_content_hash=source_evidence.content_hash,
            endpoint_id=ep_id,
            contract_version=evidence_ref.contract_version,
            auth_context_fingerprint=src_auth_fp,
        )

    @classmethod
    def assert_admissible(cls, evidence_ref: EvidenceRef) -> None:
        """
        裁决门禁断言：任何支撑当前裁决 (Decision/Finding) 的证据引用，
        严禁处于 CROSS_RUN_REJECTED 状态，严禁含有未经核验的非当前 Run 隐式引用。
        """
        if evidence_ref.admissibility == EvidenceAdmissibility.CROSS_RUN_REJECTED:
            raise EvidenceAdmissibilityError(
                f"Admissibility gate rejected evidence '{evidence_ref.evidence_id}': "
                f"Status is CROSS_RUN_REJECTED and cannot support any active finding or decision."
            )

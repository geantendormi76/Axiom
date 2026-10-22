# -*- coding: utf-8 -*-
"""
Axiom 检测信号 -> 候选 -> 双盲复验 接线桥 (Detector Audit Bridge)

职责：
    把 `oracle.dispatch.DetectionHit`（研究信号）提升为可复现的 Candidate + PoC，
    并复用**既有**双盲复验与晋级链（verify_candidate_poc -> FreshSandboxVerifier ->
    IndependentVerifier -> PromotionGate），不新建第二套验证/晋级通道。

铁律：
    1. 检测算子命中 **不等于** 漏洞确认。只有 Fresh 复验物理重放确凿击穿，才允许
       经 PromotionGate 单一晋级边跃迁为 CONFIRMED；
    2. 无确定性复现轴（marker）的族，一律落 NEEDS_VALIDATION 并在
       `unresolved_blocker` 写明原因，绝不伪造 CONFIRMED、绝不伪造证据引用；
    3. 复验器缺失 / 预算阻断 / 未复现 -> NEEDS_VALIDATION + blocked 原因，不降级、不放行；
    4. 可自动复现的族（确定性最强、无 OOB 依赖）：
       - XSS 反射型：标记 = 逐字回显的有效载荷本体；
       - SQLi 错误型：标记 = 派发器亲自做基线差分得到的 DB 错误签名。
       其余族（SSTI/CMDi/LFI/NoSQLi/SSRF/CORS）需各自的标记轴，后续增量接线。
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple

from axiom.ast.models import EndpointIR
from axiom.brain.hypothesis import SecurityInvariant
from axiom.findings.models import (
    Candidate,
    CandidateFingerprint,
    CandidateStatus,
    CanonicalFactors,
    FindingRecord,
    Remediation,
    Severity,
    TraceStep,
)
from axiom.gates.verification import IndependentVerifier, PromotionGate
from axiom.oracle.dispatch import (
    DetectionBatch,
    DetectionHit,
    DetectorDispatcher,
    inject_query_param,
)
from axiom.verifier.candidate_verification import verify_candidate_poc
from axiom.verifier.fresh_verifier import (
    FreshSandboxVerifier,
    PoCSpecification,
    PoCType,
)

# 具备确定性标记轴、可进入 Fresh 双盲复现的族。
CONFIRMABLE_FAMILIES: frozenset[str] = frozenset({"xss", "sqli", "xxe", "unauth_access"})

# 反射型 XSS 的标记最小长度/结构约束：过短或纯字母数字无法证明"未转义"。
_MIN_MARKER_LEN = 8


class ProofKind(str, Enum):
    """可复现轴的类型：逐字标记 / 时间下限。"""

    MARKER = "marker"
    LATENCY = "latency"


@dataclass(frozen=True)
class ProofAxis:
    """
    一条可复现轴。

    - `injection`：复验时注入的参数值；
    - `markers`：判定击穿的逐字标记（MARKER 类型必需）；
    - `min_latency_ms`：判定击穿的往返耗时下限（LATENCY 类型必需）；
    - `request_body` / `request_headers`：需要原始体的族（XXE）逐字节重放。

    注入值与标记必须分离（SQLi 硬要求）：注入 `'` 载荷，被检的是 DB 错误签名；
    若把标记当成注入值，就变成自证循环。
    """

    kind: ProofKind
    injection: str = ""
    markers: Tuple[str, ...] = ()
    min_latency_ms: float = 0.0
    request_body: str = ""
    request_headers: Tuple[Tuple[str, str], ...] = ()


def derive_proof_axis(hit: DetectionHit) -> Optional[ProofAxis]:
    """
    推导确定性复现轴；None = 本信号无可复现轴（必须落 NEEDS_VALIDATION）。

    - XSS：注入 = 标记 = 有效载荷本体（含 HTML 元字符且够长）；
    - SQLi 错误型：注入 = 算子载荷；标记 = 派发器基线差分的错误签名；
    - SQLi 时间型：注入 = 算子载荷；标记 = 派发器实测的往返耗时下限；
    - XXE：原始请求体 + passwd 行标记（`root:x:0:0:`）。
    """
    if hit.family not in CONFIRMABLE_FAMILIES or not hit.vulnerable:
        return None

    if hit.family == "unauth_access":
        # 未授权访问：无注入值；标记 = 派发器观测到的 PII/业务字段。
        if not hit.proof_markers:
            return None
        return ProofAxis(kind=ProofKind.MARKER, markers=tuple(hit.proof_markers))

    if hit.family == "xxe":
        if not hit.request_body or not hit.proof_markers:
            return None
        return ProofAxis(
            kind=ProofKind.MARKER,
            injection="",
            markers=tuple(hit.proof_markers),
            request_body=hit.request_body,
            request_headers=tuple(hit.request_headers) or (("Content-Type", "application/xml"),),
        )

    raw_vector = hit.vector or ""
    if not raw_vector.strip():
        return None
    # 注意：不做 strip（SQL 注释 `--` 需尾随空格才生效；截断会改变注入语义）。
    vector = raw_vector
    if hit.family == "xss":
        if len(vector) < _MIN_MARKER_LEN:
            return None
        if not any(ch in vector for ch in ("<", ">", '"', "'")):
            return None
        return ProofAxis(kind=ProofKind.MARKER, injection=vector, markers=(vector,))

    # sqli
    if hit.proof_markers:
        return ProofAxis(
            kind=ProofKind.MARKER, injection=vector, markers=tuple(hit.proof_markers)
        )
    if hit.proof_min_latency_ms > 0:
        return ProofAxis(
            kind=ProofKind.LATENCY,
            injection=vector,
            min_latency_ms=float(hit.proof_min_latency_ms),
        )
    return None


def derive_markers(hit: DetectionHit) -> Tuple[str, ...]:
    """
    从检测信号中推导**确定性复现标记**（空元组 = 无可复现轴）。

    XSS（反射型）：标记 = 实际回显的有效载荷本体。要求载荷含 HTML 元字符，
    且逐字出现在复验响应体中，才证明响应侧未做实体转义。
    """
    axis = derive_proof_axis(hit)
    return axis.markers if axis else ()


def build_invariant(hit: DetectionHit, endpoint: EndpointIR) -> Optional[SecurityInvariant]:
    """为可复现族构造不变量（标记型 / 时间下限型）；无可复现轴返回 None。"""
    axis = derive_proof_axis(hit)
    if axis is None:
        return None
    if hit.family == "unauth_access":
        return SecurityInvariant(
            invariant_type="unauth_data_exposure",
            statement=(
                f"Endpoint {endpoint.endpoint_id} must require authentication before "
                f"returning business data"
            ),
            expected_markers=axis.markers,
        )
    if axis.kind is ProofKind.LATENCY:
        return SecurityInvariant(
            invariant_type="response_time_floor",
            statement=(
                f"Endpoint {endpoint.endpoint_id} parameter '{hit.param}' must not delay "
                f"responses by attacker-controlled injection"
            ),
            expected_min_latency_ms=axis.min_latency_ms,
        )
    return SecurityInvariant(
        invariant_type="response_marker",
        statement=(
            f"Endpoint {endpoint.endpoint_id} parameter '{hit.param}' must not reflect "
            f"untrusted input verbatim into the response body"
        ),
        expected_markers=axis.markers,
    )


def _inject_param(url: str, param: str, value: str) -> str:
    """兼容旧调用：复用派发器的唯一 query 注入实现。"""
    return inject_query_param(url, param, value)


def build_poc(
    hit: DetectionHit,
    endpoint: EndpointIR,
    base_url: str,
) -> Optional[PoCSpecification]:
    """
    构造最小自洽 PoC（仅请求要素，不含探测历史）。

    - 无复现标记 -> None（绝不伪造 PoC）；
    - GET/HEAD：参数注入 query；
    - POST/PUT/PATCH：参数注入 JSON 请求体。
    """
    markers = derive_markers(hit)
    axis = derive_proof_axis(hit)
    if axis is None:
        return None
    vector = axis.injection
    method = (hit.request_method or endpoint.method or "GET").upper()
    base = hit.request_url or f"{base_url.rstrip('/')}{endpoint.path}"

    if not axis.injection and not axis.request_body:
        # 未授权访问：原样 GET，不携带任何凭据，不做参数注入。
        return PoCSpecification(
            poc_type=PoCType.CURL,
            method="GET",
            target_url=base,
            headers={},
            payload_bytes=None,
            expected_status_code=hit.response_status or 200,
            expected_markers=list(markers),
            reproducible_curl=f"curl -s -i -X GET '{base}'",
        )

    if axis.request_body:
        # 原始体族（XXE）：逐字节重放同一 XML/SVG/SOAP 体，不注入 query。
        body_bytes = axis.request_body.encode("utf-8")
        return PoCSpecification(
            poc_type=PoCType.CURL,
            method="POST",
            target_url=base,
            headers=dict(axis.request_headers) or {"Content-Type": "application/xml"},
            payload_bytes=body_bytes,
            expected_status_code=hit.response_status or 200,
            expected_markers=list(markers),
            reproducible_curl=f"curl -s -i -X POST '{base}' --data-binary @payload.xml",
        )

    if method in ("GET", "HEAD"):
        target_url = _inject_param(base, hit.param, vector)
        payload_bytes = None
        headers: Dict[str, str] = {}
    else:
        target_url = base
        payload_bytes = json.dumps({hit.param: vector}, ensure_ascii=False).encode("utf-8")
        headers = {"Content-Type": "application/json"}

    return PoCSpecification(
        poc_type=PoCType.CURL,
        method=method,
        target_url=target_url,
        headers=headers,
        payload_bytes=payload_bytes,
        # 复验必须复现同一状态码：错误型 SQLi 的 500 是证据的一部分。
        expected_status_code=hit.response_status or 200,
        expected_markers=list(markers),
        reproducible_curl=f"curl -s -i -X {method} '{target_url}'",
    )


def build_candidate(hit: DetectionHit, endpoint: EndpointIR) -> Candidate:
    """把研究信号包装为携带完整血缘的 Candidate（状态 VALIDATING）。"""
    is_auth_class = hit.family in ("unauth_access", "authorization")
    param_ref = hit.param or "default"
    if hit.family == "unauth_access":
        title = f"Unauthenticated Access to {endpoint.endpoint_id}"
        description = (
            f"Endpoint returned business data without any credential at {hit.request_url}"
        )
        claimed_root_cause = "Endpoint returns business data without requiring authentication"
    else:
        suffix = f" (param={hit.param})" if hit.param else ""
        title = f"{hit.family.upper()} on {endpoint.endpoint_id}{suffix}"
        description = (
            f"Detector '{hit.family}' reported a vulnerable signal for parameter "
            f"'{param_ref}' at {hit.request_url}"
        )
        claimed_root_cause = (
            "Untrusted input reaches a response/evaluation sink without sanitization"
        )
    fingerprint = CandidateFingerprint.from_factors(
        CanonicalFactors(
            attack_class=hit.family,
            boundary="authentication" if is_auth_class else "input_handling",
            sink_component=f"{endpoint.endpoint_id}:{param_ref}",
            missing_control=(
                "missing_authentication" if is_auth_class else "missing_input_sanitization"
            ),
        )
    )
    evidence_refs = [
        f"DETECTOR:{hit.family}:{param_ref}:{hit.detector_type or 'unknown'}",
        f"CONFIDENCE:{hit.confidence}:{hit.confidence_score:.2f}",
    ]
    if hit.vector:
        evidence_refs.append(f"VECTOR:{hit.vector[:120]}")
    evidence_refs.extend(f"EVIDENCE:{item[:160]}" for item in hit.evidence[:5])

    return Candidate(
        fingerprint=fingerprint,
        title=title,
        description=description,
        claimed_root_cause=claimed_root_cause,
        endpoint_refs=[endpoint.endpoint_id],
        evidence_refs=evidence_refs,
        trace=[
            TraceStep(
                step_type="sink",
                file_path=endpoint.source_file or "app.js",
                line=endpoint.line or 1,
                scope=endpoint.call_signature or hit.param,
                description=f"{hit.family} detector signal ({hit.detector_type or 'n/a'})",
            )
        ],
        status=CandidateStatus.VALIDATING,
    )


_ROOT_CAUSE_BY_FAMILY: Dict[str, str] = {
    "unauth_access": "Endpoint returns business data without requiring authentication",
    "xss": "Untrusted input reaches the response sink without output encoding",
    "sqli": "Untrusted input reaches the SQL query without parameterization",
    "xxe": "XML parser resolves external entities from untrusted input",
    "ssti": "Untrusted input reaches a server-side template evaluation sink",
    "cmdi": "Untrusted input reaches an OS command sink without validation",
    "lfi": "Untrusted input reaches a filesystem path resolution sink",
    "ssrf": "Untrusted input reaches a server-side request sink without allow-list",
    "nosqli": "Untrusted input reaches a document query without type enforcement",
    "cors": "Cross-origin policy reflects arbitrary origins",
}


def _root_cause_for(hit: DetectionHit) -> str:
    return _ROOT_CAUSE_BY_FAMILY.get(
        hit.family, "Untrusted input reaches a sensitive sink without sanitization"
    )


def _remediation_for(hit: DetectionHit) -> Remediation:
    param = hit.param or "the affected endpoint"
    if hit.family == "unauth_access":
        return Remediation(
            summary="Require authentication and object-level authorization",
            guidance=(
                "Reject unauthenticated requests before data access and enforce per-object "
                "ownership checks; do not rely on client-side routing or hidden endpoints."
            ),
        )
    if hit.family == "sqli":
        return Remediation(
            summary=f"Use parameterized queries for '{param}'",
            guidance="Bind parameters server-side; never concatenate input into SQL text.",
        )
    if hit.family == "xxe":
        return Remediation(
            summary="Disable external entity resolution in the XML parser",
            guidance="Disable DTD/external entities; use a hardened parser configuration.",
        )
    if hit.family == "cors":
        return Remediation(
            summary="Restrict CORS to an explicit origin allow-list",
            guidance="Do not reflect arbitrary Origin; only allow credentials for trusted origins.",
        )
    return Remediation(
        summary=f"Sanitize or encode untrusted input at '{param}'",
        guidance="Apply context-aware output encoding and input validation at the sink.",
    )


@dataclass(frozen=True)
class DetectorAuditOutcome:
    """单端点检测审计的完整产出（供 CLI 直接投影与断点落盘）。"""

    batch: DetectionBatch
    findings: List[FindingRecord] = field(default_factory=list)
    fresh_results: Dict[str, Any] = field(default_factory=dict)
    notes: List[str] = field(default_factory=list)

    @property
    def has_confirmed(self) -> bool:
        return any(f.verdict.value == "confirmed" for f in self.findings)


class DetectorAuditBridge:
    """检测信号 -> Candidate -> Fresh 复验 -> 晋级/NEEds_VALIDATION 的唯一接线。"""

    def __init__(
        self,
        run_id: str,
        verifier: Optional[FreshSandboxVerifier],
        independent_verifier: Optional[IndependentVerifier] = None,
        originator_id: str = "detector-dispatcher",
    ) -> None:
        self.run_id = run_id
        self.verifier = verifier
        self.independent_verifier = independent_verifier or IndependentVerifier(
            verifier_id="independent-verifier-audit"
        )
        self.originator_id = originator_id

    def _needs_validation(
        self,
        candidate: Candidate,
        hit: DetectionHit,
        blocker: str,
        poc_code: str = "",
    ) -> FindingRecord:
        finding = candidate.to_finding_record(run_id=self.run_id, poc_code=poc_code)
        finding.unresolved_blocker = blocker
        finding.remediation = _remediation_for(hit)
        return finding

    def audit_hit(
        self, hit: DetectionHit, endpoint: EndpointIR, base_url: str
    ) -> Tuple[FindingRecord, Optional[Any]]:
        """
        处理单条命中：返回 (FindingRecord, FreshVerificationResult|None)。

        绝不在未复现的情况下返回 CONFIRMED。
        """
        candidate = build_candidate(hit, endpoint)
        invariant = build_invariant(hit, endpoint)
        poc = build_poc(hit, endpoint, base_url)

        if invariant is None or poc is None:
            finding = self._needs_validation(
                candidate,
                hit,
                blocker=(
                    f"DETECTOR_EVIDENCE_ONLY: family '{hit.family}' has no deterministic "
                    "marker axis wired; manual review required before submission"
                ),
            )
            return finding, None

        attempt = verify_candidate_poc(
            candidate=candidate,
            poc=poc,
            invariant=invariant,
            endpoint=endpoint,
            verifier=self.verifier,
        )
        if not attempt.is_reproduced:
            blocker = (
                f"{attempt.blocked_error.code}: {attempt.blocked_error.detail}"
                if attempt.blocked_error is not None
                else f"FRESH_NOT_REPRODUCED:{attempt.status.value}"
            )
            finding = self._needs_validation(
                candidate, hit, blocker=blocker, poc_code=poc.reproducible_curl
            )
            return finding, attempt.verification

        verification = attempt.verification
        independent_sign = self.independent_verifier.verify(
            finding_candidate=candidate,
            originator_id=self.originator_id,
        )
        finding = candidate.to_finding_record(
            run_id=self.run_id,
            poc_code=poc.reproducible_curl,
            verification_summary=independent_sign,
        )
        severity = Severity.HIGH
        if hit.family == "unauth_access":
            has_pii_value = any(
                not marker.startswith('"') for marker in hit.proof_markers
            )
            severity = Severity.HIGH if has_pii_value else Severity.MEDIUM
        finding = PromotionGate.promote(
            finding=finding,
            verification_result=independent_sign,
            severity=severity,
            root_cause=f"{_root_cause_for(hit)} (confirmed by fresh replay)",
        )
        finding.remediation = _remediation_for(hit)
        return finding, verification

    def audit(
        self,
        endpoint: EndpointIR,
        base_url: str,
        dispatcher: DetectorDispatcher,
    ) -> DetectorAuditOutcome:
        """执行单端点检测批次，并把全部命中收敛为 Finding 列表。"""
        batch = dispatcher.dispatch(endpoint, base_url)
        findings: List[FindingRecord] = []
        fresh: Dict[str, Any] = {}
        notes: List[str] = []

        if batch.budget_exhausted:
            notes.append(
                f"PROBE_BUDGET_EXHAUSTED after {batch.probes_used} requests; "
                "coverage for this endpoint is partial"
            )

        for hit in batch.vulnerable_hits:
            finding, verification = self.audit_hit(hit, endpoint, base_url)
            findings.append(finding)
            if verification is not None:
                fresh[finding.fingerprint] = verification

        return DetectorAuditOutcome(
            batch=batch, findings=findings, fresh_results=fresh, notes=notes
        )

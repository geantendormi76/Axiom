# -*- coding: utf-8 -*-
"""
Axiom 双盲纯净隔离复验引擎 (Fresh Independent Verifier)
对标 Anthropic Reference Harness 与 Shannon 黄金标准：
严格遵循 PoC-Only 物理穿越原则。复验环境与发现环境绝对隔离，仅凭最小 PoC 规范重新发包复验。
【Gate 2.5 新鲜度证明升级】:
- 保存 sandbox_id, principal_id, session_fingerprint, credential_epoch；
- 证明 discovery_context != verification_context。
"""

from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, Any, List, Optional
import hashlib
import json
import time

from axiom.tools.contracts import (
    ToolRequest,
    ToolType,
    HttpSendSpec,
    ToolExecutionPolicy,
    ToolExecutionStatus,
)
from axiom.tools.curl_adapter import CurlToolAdapter
from axiom.oracle.invariant import InvariantEvaluator, InvariantEvaluation
from axiom.brain.hypothesis import SecurityInvariant
from axiom.ast.models import EndpointIR
from axiom.brain.scope import ResearchScope


class PoCType(str, Enum):
    CURL = "CURL"
    PYTHON = "PYTHON"


@dataclass(frozen=True)
class PoCSpecification:
    """
    跨越隔离边界的最小自洽可复现 PoC 契约 (PoC-Only Crossing Object)
    严禁包含任何内部探测历史、上下文变量或推论提示词
    """
    poc_type: PoCType
    method: str
    target_url: str
    headers: Dict[str, str] = field(default_factory=dict)
    payload_bytes: Optional[bytes] = None
    expected_status_code: int = 200
    expected_markers: List[str] = field(default_factory=list)
    reproducible_curl: str = ""


@dataclass(frozen=True)
class FreshVerificationResult:
    """
    在隔离环境中执行双盲物理重放后的确凿裁决事实
    包含物理新鲜度全套证明字段 (Freshness Proof)
    """
    is_reproduced: bool
    status_code: Optional[int]
    raw_bytes: bytes
    content_hash: str
    invariant_evaluation: InvariantEvaluation
    latency_ms: float
    verifier_id: str
    reproduced_curl: str
    sandbox_id: str = "fresh-sandbox-001"
    principal_id: Optional[str] = None
    session_fingerprint: str = ""
    credential_epoch: int = 1
    error_message: Optional[str] = None


class FreshSandboxVerifier:
    """
    双盲纯净复验器：在无污染环境中独立驱动 cURL 重放 PoC
    """

    def __init__(
        self,
        verifier_id: str = "fresh-verifier-prime",
        scope: Optional[ResearchScope] = None,
        timeout_seconds: int = 10,
        sandbox_id: str = "fresh-sandbox-001",
        skill_context: Optional[object] = None,
    ):
        self.verifier_id = verifier_id
        self.scope = scope
        self.timeout_seconds = timeout_seconds
        self.sandbox_id = sandbox_id
        self.credential_epoch = 1
        # 能力溯源 (Capability Provenance)：复验器作为**独立物理执行方**必须自带
        # 显式能力上下文，否则物理出口 CapabilityEnforcementGate Fail-Closed。
        # 来源为仓库内 canonical 技能注册表声明（不发明、不硬编码、不隐式豁免）；
        # 无任何技能声明 curl 时保持 None —— 物理出口继续拒绝（fail-closed）。
        if skill_context is None:
            from axiom.tools.capability import canonical_capability_context

            skill_context = canonical_capability_context("curl")
        self.skill_context = skill_context

    def verify_poc(
        self,
        poc: PoCSpecification,
        invariant: SecurityInvariant,
        endpoint: EndpointIR,
        principal_id: Optional[str] = None
    ) -> FreshVerificationResult:
        """
        仅凭 PoCSpecification 在全新环境中发起物理网络请求，绝不带入历史会话
        """
        # 1. 生成纯净会话指纹 (Fresh Session Fingerprint)
        session_seed = f"{self.sandbox_id}:{poc.target_url}:{time.time_ns()}"
        session_fp = hashlib.sha256(session_seed.encode("utf-8")).hexdigest()[:16]

        spec = HttpSendSpec(
            method=poc.method.upper(),
            url=poc.target_url,
            headers=dict(poc.headers),
            payload_bytes=poc.payload_bytes
        )
        policy = ToolExecutionPolicy(
            timeout_seconds=self.timeout_seconds,
            verify_tls=True
        )
        clean_request = ToolRequest(
            tool_type=ToolType.CURL,
            spec=spec,
            policy=policy,
            task_id="FRESH-REPLAY-VERIFY",
            skill_context=self.skill_context,
        )

        # 2. 独立调用底层 Tool Gateway 物理发包
        tool_result = CurlToolAdapter.execute(clean_request, scope=self.scope)

        if tool_result.status != ToolExecutionStatus.SUCCESS or tool_result.status_code is None:
            failed_eval = InvariantEvaluation(
                invariant_type=invariant.invariant_type,
                status="inconclusive",
                rationale=f"双盲复验发包失败: {tool_result.error_message or '状态码为空'}"
            )
            return FreshVerificationResult(
                is_reproduced=False,
                status_code=tool_result.status_code,
                raw_bytes=tool_result.raw_bytes,
                content_hash=tool_result.content_hash,
                invariant_evaluation=failed_eval,
                latency_ms=tool_result.latency_ms,
                verifier_id=self.verifier_id,
                reproduced_curl=tool_result.redacted_command,
                sandbox_id=self.sandbox_id,
                principal_id=principal_id,
                session_fingerprint=session_fp,
                credential_epoch=self.credential_epoch,
                error_message=tool_result.error_message
            )

        # 3. 对全新环境中的物理物证执行不变量求值
        body_text = tool_result.response_body_text or ""
        parsed_payload: Dict[str, Any] = {}
        if poc.payload_bytes:
            try:
                parsed_payload = json.loads(poc.payload_bytes.decode("utf-8"))
            except Exception:
                pass

        eval_result = InvariantEvaluator.evaluate(
            endpoint=endpoint,
            invariant=invariant,
            headers=tool_result.response_headers,
            payload=parsed_payload,
            status_code=tool_result.status_code,
            response_text=body_text,
            latency_ms=tool_result.latency_ms,
        )

        markers_matched = True
        if poc.expected_markers:
            markers_matched = all(m in body_text for m in poc.expected_markers)

        is_reproduced = (
            tool_result.status_code == poc.expected_status_code and
            eval_result.status == "vulnerable" and
            markers_matched
        )

        return FreshVerificationResult(
            is_reproduced=is_reproduced,
            status_code=tool_result.status_code,
            raw_bytes=tool_result.raw_bytes,
            content_hash=tool_result.content_hash,
            invariant_evaluation=eval_result,
            latency_ms=tool_result.latency_ms,
            verifier_id=self.verifier_id,
            reproduced_curl=tool_result.redacted_command,
            sandbox_id=self.sandbox_id,
            principal_id=principal_id,
            session_fingerprint=session_fp,
            credential_epoch=self.credential_epoch
        )

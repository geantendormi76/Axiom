# -*- coding: utf-8 -*-
"""
Axiom AST 分析材料 → 候选漏洞装配契约测试（Task 33）

严格断言：
1. 指纹稳定性：同一输入重复运行产出稳定 fingerprint；
2. 血缘透传：evidence_refs 保留来源 evidence_id 与完整 64 位 sha256，
   endpoint_refs 指向真实 endpoint；
3. 状态不变：候选恒为 PROPOSED，不存在未经验证的晋级；
4. NEEDS_VALIDATION 收敛：to_finding_record() 结果经现有 schema validator；
5. 空输入 / 多端点去重：空 endpoints 返回空列表，重复端点遵循
   CandidateConsolidator 去重；
6. 不伪造 / 不丢失：无法形成合法 canonical factors 时不产生候选，
   且来源信息不丢失。

附带（神经信号辅助研究信号）：
7. 注入神经推演引擎时预测仅作为辅助元数据写入，不改变候选状态、
   不升级为已确认漏洞。
"""

from __future__ import annotations

from axiom.ast.models import EndpointIR
from axiom.findings.models import (
    CandidateStatus,
    FindingSchemaValidator,
    Verdict,
)
from axiom.recon.ast_evidence import NormalizedAstEvidence, candidates_from_ast_evidence


def _evidence(endpoints: list, evidence_id: str = "EV-AST-001", sha256: str = "a" * 64) -> NormalizedAstEvidence:
    return NormalizedAstEvidence(
        evidence_id=evidence_id,
        source_url="https://cloud.ikuai8.com",
        file_path="/tmp/orders.js",
        sha256=sha256,
        endpoints=endpoints,
    )


def _idor_endpoint() -> dict:
    ep = EndpointIR(method="POST", path="/api/v1/orders/cancel", extracted_params=["order_id"])
    return ep.to_dict()


def test_fingerprint_stability_on_repeated_input() -> None:
    """【契约 1】同一输入重复运行产出稳定 fingerprint。"""
    ae = _evidence([_idor_endpoint()])

    first = candidates_from_ast_evidence(ae)
    second = candidates_from_ast_evidence(ae)

    assert len(first) == 1 and len(second) == 1
    # CandidateFingerprint.value 由 canonical factors 确定性派生（无随机数
    # 据），同一输入重复运行产出稳定 fingerprint。
    assert first[0].fingerprint.value == second[0].fingerprint.value
    assert first[0].fingerprint.canonical_factors["attack_class"] == "authorization"


def test_evidence_and_endpoint_refs_traceable() -> None:
    """【契约 2】evidence_refs 保留来源 evidence_id 与完整 sha256，endpoint_refs 指向真实 endpoint。"""
    ae = _evidence([_idor_endpoint()], evidence_id="EV-AST-777", sha256="deadbeef" * 8)

    (candidate,) = candidates_from_ast_evidence(ae)

    assert candidate.evidence_refs == ["EV-AST-777", "deadbeef" * 8]
    assert candidate.endpoint_refs == ["POST:/api/v1/orders/cancel"]
    # 完整 64 位 sha256 原样透传，可追溯至原始 JS artifact。
    assert "deadbeef" * 8 in candidate.evidence_refs


def test_status_stays_proposed_without_unverified_promotion() -> None:
    """【契约 3】候选恒为 PROPOSED，不存在未经验证的晋级。"""
    ae = _evidence([_idor_endpoint(), _idor_endpoint()])

    candidates = candidates_from_ast_evidence(ae)

    assert candidates, "规则信号应至少产生一个候选"
    for candidate in candidates:
        assert candidate.status == CandidateStatus.PROPOSED
        # 不得预填 severity，也不得出现已确认 / 已支持状态。
        assert candidate.to_finding_record(run_id="RUN-1").verdict == Verdict.NEEDS_VALIDATION


def test_finding_record_passes_schema_validator() -> None:
    """【契约 4】to_finding_record() 产生 NEEDS_VALIDATION 并通过现有 schema validator。"""
    ae = _evidence([_idor_endpoint()])

    (candidate,) = candidates_from_ast_evidence(ae)

    finding = candidate.to_finding_record(run_id="RUN-VALIDATE")
    assert finding.verdict == Verdict.NEEDS_VALIDATION
    # NEEDS_VALIDATION 发现记录不得预填 severity。
    assert finding.severity is None
    # 既有约定：NEEDS_VALIDATION 发现记录携带未解决阻塞点。
    finding.unresolved_blocker = "Pending independent fresh verification of object-level authorization"

    errors = FindingSchemaValidator.validate(finding.to_dict())
    assert errors == []


def test_empty_endpoints_and_multi_endpoint_dedup() -> None:
    """【契约 5】空 endpoints 返回空列表；重复端点遵循 CandidateConsolidator 去重。"""
    # 空 endpoints -> 空候选列表。
    empty = NormalizedAstEvidence(evidence_id="EV", source_url="https://x.com", file_path="/tmp/x.js", sha256="a" * 64, endpoints=[])
    assert candidates_from_ast_evidence(empty) == []

    # 两个相同 IDOR 端点 -> 去重为单一候选，endpoint_refs 合并。
    ae = _evidence([_idor_endpoint(), _idor_endpoint()])
    candidates = candidates_from_ast_evidence(ae)

    assert len(candidates) == 1
    assert candidates[0].endpoint_refs == ["POST:/api/v1/orders/cancel"]


def test_no_fabrication_without_valid_canonical_factors() -> None:
    """【契约 6】无法形成合法 canonical factors 时不伪造候选，且不丢失来源信息。"""
    # 普通只读端点：无规则信号 -> 不产生候选（不凭空构造）。
    health = EndpointIR(method="GET", path="/api/v1/health")
    ae_no_signal = _evidence([health.to_dict()])
    assert candidates_from_ast_evidence(ae_no_signal) == []

    # 真实规则信号端点：完整保留来源血缘，无丢失。
    ae = _evidence([_idor_endpoint()], evidence_id="EV-LINEAGE", sha256="cafe" * 8)
    (candidate,) = candidates_from_ast_evidence(ae)

    assert candidate.evidence_refs == ["EV-LINEAGE", "cafe" * 8]
    # 无法形成合法 factors 的端点被静默丢弃，不污染来源信息。
    mixed = _evidence([health.to_dict(), _idor_endpoint()], evidence_id="EV-LINEAGE", sha256="cafe" * 8)
    mixed_candidates = candidates_from_ast_evidence(mixed)
    assert len(mixed_candidates) == 1
    assert mixed_candidates[0].evidence_refs == ["EV-LINEAGE", "cafe" * 8]


class _FakeNeuralEngine:
    """轻量神经推演引擎替身：仅暴露既有 predict_endpoint 接口。"""

    def predict_endpoint(self, endpoint, host=None, source_root=None):
        class _Prediction:
            def to_dict(self_):
                return {"attack_class": "idor", "confidence": 0.82}

        return _Prediction()

    def to_dict(self):
        return {"kind": "fake_neural_triage_engine"}


def test_neural_prediction_is_auxiliary_only() -> None:
    """【附带】神经预测仅作为辅助研究信号写入 metadata，不改变候选状态。"""
    ae = _evidence([_idor_endpoint()])

    candidates = candidates_from_ast_evidence(ae, neural_engine=_FakeNeuralEngine())

    assert len(candidates) == 1
    candidate = candidates[0]
    # 辅助信号写入 metadata，但不触发晋级。
    assert candidate.metadata.get("neural_prediction") == {"attack_class": "idor", "confidence": 0.82}
    assert candidate.status == CandidateStatus.PROPOSED
    assert candidate.to_finding_record(run_id="RUN-1").verdict == Verdict.NEEDS_VALIDATION

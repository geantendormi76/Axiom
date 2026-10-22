# -*- coding: utf-8 -*-
"""
Axiom 符合国际 HackerOne / Bugcrowd / SRC 法定标准的漏洞报告提交包实体与审计账本模型
(Bounty Submission Package & Coverage Ledger Models)
"""
from __future__ import annotations
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional

from axiom.ast.models import EndpointIR
from axiom.brain.identity import AuthPrincipal
from axiom.findings.models import FindingRecord, TraceStep
from axiom.reporting.narratives import (
    build_narrative,
    injection_param_from_finding,
    parse_curl_poc,
)


@dataclass
class BountySubmissionPackage:
    """
    符合国际 HackerOne / Bugcrowd / SRC 法定标准的漏洞报告提交包实体
    由实锤 FindingRecord + EndpointIR + Identity 上下文直接衍生，拒绝人工杜撰
    """
    title: str
    severity: str
    asset: str
    endpoint: str
    attack_class: str
    root_cause: str
    poc_code: str
    step_by_step_poc: List[str]
    security_impact: str
    remediation: str
    evidence_summary: str
    target_scope: str
    trace: List[TraceStep] = field(default_factory=list)
    attacker_identity: Optional[str] = None
    victim_identity: Optional[str] = None
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    # ---- 提交字段骨架（P0-2）----
    # 角色标签：未显式提供 principal 时用于渲染（避免把 XSS 写成跨租户越权）。
    attacker_label: str = "External / Cross-Tenant"
    victim_label: str = "Victim Resource Owner"
    # 以下字段由 compose_from_finding 从 PoC 中**解析**；解析失败留空待人工补。
    request_method: str = ""
    request_url: str = ""
    request_headers: Dict[str, str] = field(default_factory=dict)
    request_body: str = ""
    injection_param: str = ""
    program_id: str = ""
    screenshot_checklist: List[str] = field(default_factory=list)

    @classmethod
    def compose_from_finding(
        cls,
        finding: FindingRecord,
        endpoint: EndpointIR,
        target_scope: str,
        attacker_principal: Optional[AuthPrincipal] = None,
        victim_principal: Optional[AuthPrincipal] = None,
    ) -> "BountySubmissionPackage":
        attack_class = finding.fingerprint.split(":")[1] if ":" in finding.fingerprint else "vulnerability"
        facts = parse_curl_poc(finding.poc_code)
        narrative = build_narrative(
            attack_class=attack_class,
            endpoint=endpoint,
            finding=finding,
            facts=facts,
            attacker_id=attacker_principal.principal_id if attacker_principal else "Attacker",
        )
        steps = narrative.steps
        impact = narrative.impact
        remediation = (
            finding.remediation.guidance
            if finding.remediation and finding.remediation.guidance
            else "Implement strict tenant ownership and access control verification before resolving object identifiers."
        )
        # 证据摘要前缀按族区分：越权族沿用既有措辞；其余族只陈述"复验通过"。
        if attack_class.lower() in ("authorization", ""):
            evidence_prefix = f"Observed physical breach on {endpoint.endpoint_id} with verified PoC."
        else:
            evidence_prefix = (
                f"Fresh double-blind replay reproduced the observation on {endpoint.endpoint_id} "
                "(is_reproduced=True)."
            )
        if finding.evidence_refs:
            evidence_summary = (
                f"{evidence_prefix} Evidence references: {', '.join(finding.evidence_refs)}"
            )
        else:
            evidence_summary = f"{evidence_prefix} Evidence references: (none)"
        return cls(
            title=finding.title,
            severity=finding.severity.value if finding.severity else "HIGH",
            asset=endpoint.endpoint_id,
            endpoint=endpoint.path,
            attack_class=attack_class,
            root_cause=finding.root_cause or finding.claimed_root_cause or "Missing authorization check",
            poc_code=finding.poc_code or "",
            step_by_step_poc=steps,
            security_impact=impact,
            remediation=remediation,
            evidence_summary=evidence_summary,
            target_scope=target_scope,
            trace=list(finding.trace),
            attacker_identity=attacker_principal.principal_id if attacker_principal else None,
            victim_identity=victim_principal.principal_id if victim_principal else None,
            attacker_label=narrative.attacker_label,
            victim_label=narrative.victim_label,
            request_method=facts.method or endpoint.method,
            request_url=facts.url,
            request_headers=dict(facts.headers),
            request_body=facts.body,
            injection_param=injection_param_from_finding(finding),
            screenshot_checklist=list(narrative.checklist),
        )

    _SENSITIVE_HEADERS = ("authorization", "cookie", "token", "x-auth-token", "api-key", "secret")
    def _redacted_headers(self) -> Dict[str, str]:
        out: Dict[str, str] = {}
        for key, value in (self.request_headers or {}).items():
            if any(marker in key.lower() for marker in self._SENSITIVE_HEADERS):
                out[key] = "<REDACTED>"
            else:
                out[key] = value
        return out

    def _render_submission_fields(self) -> List[str]:
        """人工提交所需的字段骨架（不伪造：缺失值显式标注待补）。"""
        headers = self._redacted_headers()
        header_text = "\n".join(f"{k}: {v}" for k, v in headers.items()) if headers else "无"
        return [
            "## 提交字段（人工填报）",
            f"- **项目编号**：`{self.program_id or '（人工填写，例如 BUTIAN-CID-65526）'}`",
            f"- **资产（域名 / IP）**：`{self.target_scope}`",
            f"- **危害等级建议**：`{self.severity}`",
            f"- **完整漏洞 URL**：`{self.request_url or '（见 PoC）'}`",
            f"- **HTTP 方法**：`{self.request_method or '（见 PoC）'}`",
            f"- **注入 / 受影响参数**：`{self.injection_param or '（人工确认）'}`",
            "- **请求头**：",
            "```http",
            header_text,
            "```",
            "- **请求体**：",
            "```",
            self.request_body or "无",
            "```",
            "- **平台权重**：按平台规则人工选择（补天：爱站权重 ≥1 或 百度/谷歌权重 ≥3 时选"
            "“权重大于等于 1”，否则选“权重 = 0”；选错会被驳回）",
        ]

    def _render_evidence_checklist(self) -> List[str]:
        items = self.screenshot_checklist or [
            "归属证明：官网首页（含完整地址栏 URL）截图",
            "漏洞证明：PoC 执行终端截图（命令 + 响应）",
        ]
        lines = ["## 人工补证清单（提交前必须逐项完成）"]
        lines.extend(f"- [ ] {item}" for item in items)
        return lines

    def render_markdown(self) -> str:
        lines = [
            f"# Bug Bounty Vulnerability Submission: {self.title}",
            "",
            "## Vulnerability Title",
            f"**{self.title}**",
            "",
            "## Summary",
            f"Vulnerability class **{self.attack_class.upper()}** was confirmed on asset `{self.asset}` within scope `{self.target_scope}`.",
            f"Root cause: {self.root_cause}",
            "",
            "## Severity",
            f"**{self.severity}**",
            "",
            "## Affected Asset & Endpoint",
            f"- **Target Scope**: `{self.target_scope}`",
            f"- **Endpoint**: `{self.endpoint}`",
            f"- **Attacker Principal**: `{self.attacker_identity or self.attacker_label}`",
            f"- **Victim Principal**: `{self.victim_identity or self.victim_label}`",
            "",
            *self._render_submission_fields(),
            "",
            "## Step-by-Step Proof of Concept (PoC)",
            "\n".join(self.step_by_step_poc),
            "",
            "### Reproducible Command",
            "```bash",
            self.poc_code,
            "```",
            *(
                ["", "> 注：PoC 为逐字证据，未做改写；提交前请人工确认其中是否含真实凭据并自行脱敏。"]
                if "authorization:" in (self.poc_code or "").lower()
                or "cookie:" in (self.poc_code or "").lower()
                else []
            ),
            "",
            "## Security Impact",
            self.security_impact,
            "",
            "## Evidence Proof",
            self.evidence_summary,
            "",
            *self._render_evidence_checklist(),
            "",
            "## Program Trace",
            "\n".join(
                f"[{s.step_type}] {s.file_path}:{s.line} ({s.scope}) \u2014 {s.description}"
                for s in self.trace
            ) if self.trace else "Program Trace: (none)",
            "",
            "## Remediation Guidance",
            self.remediation,
            "",
            "---",
            f"_Generated by Axiom Canonical Research Engine at {self.timestamp}_"
        ]
        return "\n".join(lines)


# ==============================================================================
# 报告与审计覆盖账本投影契约 (Coverage & Run Projection Contracts)
# ==============================================================================
@dataclass
class UnresolvedFact:
    """阻塞覆盖单元验收的具体未决事实"""
    fact_id: str
    description: str
    blocking_reason: str = ""
    safe_validation_plan: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "UnresolvedFact":
        return cls(**data)


class RunStatus(str, Enum):
    INIT = "INIT"
    SCOPE_VERIFIED = "SCOPE_VERIFIED"
    CONTEXT_READY = "CONTEXT_READY"
    PLAN_READY = "PLAN_READY"
    EXECUTING = "EXECUTING"
    EVIDENCE_COLLECTED = "EVIDENCE_COLLECTED"
    EVALUATED = "EVALUATED"
    REPORT_READY = "REPORT_READY"
    BLOCKED = "BLOCKED"
    INCOMPLETE = "INCOMPLETE"
    COMPLETED = "COMPLETED"


@dataclass
class SourceRef:
    commit: Optional[str] = None
    worktree_dirty: bool = False
    raw_input_hash: Optional[str] = None
    diff_hash: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "SourceRef":
        return cls(**data)


@dataclass
class RunProfile:
    name: str = "default"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "RunProfile":
        return cls(**data)


@dataclass
class ExecutionPolicy:
    allow_dynamic_testing: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ExecutionPolicy":
        return cls(**data)


@dataclass
class ResearchRun:
    """Axiom 科研运行周期元数据契约"""
    run_id: str
    target_root: str
    scope: Any
    status: RunStatus = RunStatus.INIT
    source_ref: SourceRef = field(default_factory=SourceRef)
    profile: RunProfile = field(default_factory=RunProfile)
    execution_policy: ExecutionPolicy = field(default_factory=ExecutionPolicy)
    block_reason: Optional[str] = None
    completion_reason: Optional[str] = None
    coverage_claim: str = "unknown"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "run_id": self.run_id,
            "target_root": self.target_root,
            "scope": (
                self.scope.to_dict()
                if hasattr(self.scope, "to_dict")
                else {"target_domain": getattr(self.scope, "target_domain", str(self.scope))}
            ),
            "status": self.status.value,
            "source_ref": self.source_ref.to_dict(),
            "profile": self.profile.to_dict(),
            "execution_policy": self.execution_policy.to_dict(),
            "block_reason": self.block_reason,
            "completion_reason": self.completion_reason,
            "coverage_claim": self.coverage_claim,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ResearchRun":
        from axiom.brain.scope import ResearchScope
        raw_scope = data.get("scope", {})
        if isinstance(raw_scope, dict):
            scope = ResearchScope(target_domain=raw_scope.get("target_domain", "example.test"))
        else:
            scope = raw_scope

        return cls(
            run_id=data["run_id"],
            target_root=data.get("target_root", ""),
            scope=scope,
            status=RunStatus(data.get("status", "INIT")),
            source_ref=SourceRef.from_dict(data.get("source_ref", {})),
            profile=RunProfile.from_dict(data.get("profile", {})),
            execution_policy=ExecutionPolicy.from_dict(data.get("execution_policy", {})),
            block_reason=data.get("block_reason"),
            completion_reason=data.get("completion_reason"),
            coverage_claim=data.get("coverage_claim", "unknown"),
        )


class CoverageStatus(str, Enum):
    PLANNED = "planned"
    IN_PROGRESS = "in_progress"
    COVERED = "covered"
    CANDIDATE = "candidate"
    BLOCKED = "blocked"
    DEFERRED = "deferred"
    OUT_OF_SCOPE = "out_of_scope"


@dataclass(frozen=True)
class CoverageCheck:
    """A real, evidence-bearing coverage check (D10).

    `method` defines what the check can prove:
      - source: source/static review only; cannot prove HTTP execution
      - http: a real request/response was executed
      - manual: human review with a recorded artifact
    """

    check_id: str
    method: str
    result: str
    evidence_ref: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "check_id": self.check_id,
            "method": self.method,
            "result": self.result,
            "evidence_ref": self.evidence_ref,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "CoverageCheck":
        return cls(
            check_id=str(data.get("check_id", "")),
            method=str(data.get("method", "")),
            result=str(data.get("result", "")),
            evidence_ref=str(data.get("evidence_ref", "")),
        )


@dataclass
class CoverageUnit:
    coverage_id: str
    surface: str = "api"
    boundary: str = "user-to-admin"
    subsystem: str = "core"
    attack_class: str = "authorization"
    starting_paths: List[str] = field(default_factory=list)
    status: CoverageStatus = CoverageStatus.PLANNED
    owner_agent_id: Optional[str] = None
    reviewed_paths: List[str] = field(default_factory=list)
    check_refs: List[str] = field(default_factory=list)
    checks: List[CoverageCheck] = field(default_factory=list)
    eligible: bool = True
    modeled_parameters: int = 0
    eligible_parameters: int = 0
    executed_parameters: int = 0
    candidate_fingerprints: List[str] = field(default_factory=list)
    unresolved: List[Any] = field(default_factory=list)
    prior_refs: List[str] = field(default_factory=list)
    weight: float = 1.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "coverage_id": self.coverage_id,
            "surface": self.surface,
            "boundary": self.boundary,
            "subsystem": self.subsystem,
            "attack_class": self.attack_class,
            "starting_paths": list(self.starting_paths),
            "status": self.status.value,
            "owner_agent_id": self.owner_agent_id,
            "reviewed_paths": list(self.reviewed_paths),
            "check_refs": list(self.check_refs),
            "checks": [c.to_dict() for c in self.checks],
            "eligible": self.eligible,
            "modeled_parameters": self.modeled_parameters,
            "eligible_parameters": self.eligible_parameters,
            "executed_parameters": self.executed_parameters,
            "candidate_fingerprints": list(self.candidate_fingerprints),
            "unresolved": [
                u.to_dict() if hasattr(u, "to_dict") else u
                for u in self.unresolved
            ],
            "prior_refs": list(self.prior_refs),
            "weight": self.weight,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "CoverageUnit":
        return cls(
            coverage_id=data["coverage_id"],
            surface=data.get("surface", "api"),
            boundary=data.get("boundary", "user-to-admin"),
            subsystem=data.get("subsystem", "core"),
            attack_class=data.get("attack_class", "authorization"),
            starting_paths=data.get("starting_paths", []),
            status=CoverageStatus(data.get("status", "planned")),
            owner_agent_id=data.get("owner_agent_id"),
            reviewed_paths=data.get("reviewed_paths", []),
            check_refs=data.get("check_refs", []),
            checks=[
                CoverageCheck.from_dict(c) if isinstance(c, dict) else c
                for c in data.get("checks", [])
            ],
            eligible=bool(data.get("eligible", True)),
            modeled_parameters=int(data.get("modeled_parameters", 0) or 0),
            eligible_parameters=int(data.get("eligible_parameters", 0) or 0),
            executed_parameters=int(data.get("executed_parameters", 0) or 0),
            candidate_fingerprints=data.get("candidate_fingerprints", []),
            unresolved=[
                UnresolvedFact.from_dict(u) if isinstance(u, dict) else u
                for u in data.get("unresolved", [])
            ],
            prior_refs=data.get("prior_refs", []),
            weight=float(data.get("weight", 1.0)),
        )


@dataclass
class CoverageLedger:
    """Axiom 审计覆盖账本契约"""
    run_id: str
    units: Dict[str, CoverageUnit] = field(default_factory=dict)

    def add_unit(self, unit: CoverageUnit) -> None:
        self.units[unit.coverage_id] = unit

    def get_unit(self, coverage_id: str) -> CoverageUnit:
        return self.units[coverage_id]

    def contains(self, coverage_id: str) -> bool:
        return coverage_id in self.units

    def to_dict(self) -> Dict[str, Any]:
        return {
            "run_id": self.run_id,
            "units": {k: v.to_dict() for k, v in self.units.items()},
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "CoverageLedger":
        run_id = data.get("run_id", "")
        ledger = cls(run_id=run_id)
        raw_units = data.get("units", {})
        for k, v in raw_units.items():
            ledger.units[k] = CoverageUnit.from_dict(v)
        return ledger

    def compute_metrics(self) -> Dict[str, Any]:
        total_units = len(self.units)
        in_scope = [u for u in self.units.values() if u.status != CoverageStatus.OUT_OF_SCOPE]
        # D10: CANDIDATE is a signal, not completed coverage. COVERED requires
        # at least one real evidence-bearing check.
        covered = [
            u for u in in_scope
            if u.status == CoverageStatus.COVERED and bool(u.checks)
        ]
        candidate = [u for u in in_scope if u.status == CoverageStatus.CANDIDATE]
        blocked = [u for u in in_scope if u.status == CoverageStatus.BLOCKED]
        deferred = [u for u in in_scope if u.status == CoverageStatus.DEFERRED]
        out_of_scope = [u for u in self.units.values() if u.status == CoverageStatus.OUT_OF_SCOPE]
        checks_missing = [
            u for u in in_scope
            if u.status == CoverageStatus.COVERED and not u.checks
        ]
        executed_surfaces = [
            u for u in in_scope
            if any(
                c.method == "http" and c.result not in {"not_executed", "detector_error"}
                for c in u.checks
            )
        ]

        total_weight = sum(u.weight for u in in_scope)
        covered_weight = sum(u.weight for u in covered)
        percentage = round((covered_weight / total_weight) * 100.0, 2) if total_weight > 0 else 0.0

        if not in_scope:
            coverage_claim = "unknown"
        elif blocked or deferred or candidate or checks_missing:
            coverage_claim = "partial"
        elif all(u.status == CoverageStatus.COVERED and u.checks for u in in_scope):
            coverage_claim = "declared_scope_complete"
        else:
            coverage_claim = "partial"

        return {
            "total_units": total_units,
            "in_scope_units": len(in_scope),
            "out_of_scope_units": len(out_of_scope),
            "covered_units": len(covered),
            "candidate_units": len(candidate),
            "blocked_units": len(blocked),
            "deferred_units": len(deferred),
            "checks_missing_units": len(checks_missing),
            "modeled_surface_count": len(in_scope),
            "eligible_surface_count": len([u for u in in_scope if u.eligible]),
            "executed_surface_count": len(executed_surfaces),
            "blocked_surface_count": len(blocked),
            "modeled_parameter_count": sum(u.modeled_parameters for u in in_scope),
            "eligible_parameter_count": sum(u.eligible_parameters for u in in_scope),
            "executed_parameter_count": sum(u.executed_parameters for u in in_scope),
            "blocked_parameter_count": max(
                0,
                sum(u.modeled_parameters for u in in_scope)
                - sum(u.eligible_parameters for u in in_scope),
            ),
            "coverage_percentage": percentage,
            "coverage_claim": coverage_claim,
        }

    @classmethod
    def plan_from_endpoints(
        cls,
        run_id: str,
        endpoints: List[EndpointIR],
        scope: Optional[Any] = None,
    ) -> "CoverageLedger":
        ledger = cls(run_id=run_id)
        grouped: Dict[str, List[EndpointIR]] = {}
        for ep in endpoints:
            parts = [p for p in ep.path.strip("/").split("/") if p and not p.startswith("v")]
            subsystem = parts[1] if len(parts) > 1 and parts[0] == "api" else (parts[0] if parts else "root")
            grouped.setdefault(subsystem, []).append(ep)

        for subsystem, ep_list in sorted(grouped.items()):
            paths = sorted(list({ep.path for ep in ep_list}))
            methods = {ep.method.upper() for ep in ep_list}
            tags = {t for ep in ep_list for t in ep.tags}

            auth_unit_id = f"api-{subsystem}-authorization"
            auth_status = CoverageStatus.PLANNED
            if scope and hasattr(scope, "is_path_excluded") and not any(not scope.is_path_excluded(p) for p in paths):
                auth_status = CoverageStatus.OUT_OF_SCOPE

            unit = CoverageUnit(
                coverage_id=auth_unit_id,
                surface="api",
                boundary="user-to-admin",
                subsystem=subsystem,
                attack_class="authorization",
                starting_paths=paths,
                status=auth_status,
                weight=1.0,
            )
            ledger.add_unit(unit)

            has_destructive = "DELETE" in methods or any("destructive" in t for t in tags)
            if has_destructive:
                destruct_unit_id = f"api-{subsystem}-destructive_guard"
                destruct_paths = [ep.path for ep in ep_list if ep.method.upper() == "DELETE" or "destructive" in ep.tags]
                destruct_unit = CoverageUnit(
                    coverage_id=destruct_unit_id,
                    surface="api",
                    boundary="user-to-system",
                    subsystem=subsystem,
                    attack_class="destructive_action",
                    starting_paths=destruct_paths,
                    status=CoverageStatus.PLANNED,
                    weight=1.5,
                )
                ledger.add_unit(destruct_unit)

        return ledger

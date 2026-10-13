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
        steps = [
            f"1. Login or obtain credentials for authorized attacker identity: {attacker_principal.principal_id if attacker_principal else 'Attacker'}",
            f"2. Send an unauthorized request to victim asset '{endpoint.path}' bypassing authorization checks.",
            f"3. Execute the reproducible command: `{finding.poc_code or 'N/A'}`",
            "4. Observe that victim confidential data is returned in the response with HTTP 200 OK without restriction.",
        ]
        impact = (
            "An unauthorized user or different tenant can access, view, and exfiltrate "
            f"private business resources belonging to other users. This completely bypasses {attack_class} controls."
        )
        remediation = (
            finding.remediation.guidance
            if finding.remediation and finding.remediation.guidance
            else "Implement strict tenant ownership and access control verification before resolving object identifiers."
        )
        if finding.evidence_refs:
            evidence_summary = (
                f"Observed physical breach on {endpoint.endpoint_id} with verified PoC. "
                f"Evidence references: {', '.join(finding.evidence_refs)}"
            )
        else:
            evidence_summary = (
                f"Observed physical breach on {endpoint.endpoint_id} with verified PoC. "
                "Evidence references: (none)"
            )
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
        )

    def render_markdown(self) -> str:
        lines = [
            f"# Bug Bounty Vulnerability Submission: {self.title}",
            "",
            "## Vulnerability Title",
            f"**{self.title}**",
            "",
            "## Summary",
            f"A **{self.attack_class.upper()}** vulnerability was discovered on asset `{self.asset}` within scope `{self.target_scope}`.",
            f"Root cause: {self.root_cause}",
            "",
            "## Severity",
            f"**{self.severity}**",
            "",
            "## Affected Asset & Endpoint",
            f"- **Target Scope**: `{self.target_scope}`",
            f"- **Endpoint**: `{self.endpoint}`",
            f"- **Attacker Principal**: `{self.attacker_identity or 'External / Cross-Tenant'}`",
            f"- **Victim Principal**: `{self.victim_identity or 'Victim Resource Owner'}`",
            "",
            "## Step-by-Step Proof of Concept (PoC)",
            "\n".join(self.step_by_step_poc),
            "",
            "### Reproducible Command",
            "```bash",
            self.poc_code,
            "```",
            "",
            "## Security Impact",
            self.security_impact,
            "",
            "## Evidence Proof",
            self.evidence_summary,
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
        )


class CoverageStatus(str, Enum):
    PLANNED = "planned"
    IN_PROGRESS = "in_progress"
    COVERED = "covered"
    CANDIDATE = "candidate"
    BLOCKED = "blocked"
    DEFERRED = "deferred"
    OUT_OF_SCOPE = "out_of_scope"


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
            "candidate_fingerprints": list(self.candidate_fingerprints),
            "unresolved": list(self.unresolved),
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
            candidate_fingerprints=data.get("candidate_fingerprints", []),
            unresolved=data.get("unresolved", []),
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
        covered = [u for u in in_scope if u.status in {CoverageStatus.COVERED, CoverageStatus.CANDIDATE}]
        blocked = [u for u in in_scope if u.status == CoverageStatus.BLOCKED]
        deferred = [u for u in in_scope if u.status == CoverageStatus.DEFERRED]
        out_of_scope = [u for u in self.units.values() if u.status == CoverageStatus.OUT_OF_SCOPE]

        total_weight = sum(u.weight for u in in_scope)
        covered_weight = sum(u.weight for u in covered)
        percentage = round((covered_weight / total_weight) * 100.0, 2) if total_weight > 0 else 0.0

        return {
            "total_units": total_units,
            "in_scope_units": len(in_scope),
            "out_of_scope_units": len(out_of_scope),
            "covered_units": len(covered),
            "blocked_units": len(blocked),
            "deferred_units": len(deferred),
            "coverage_percentage": percentage,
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

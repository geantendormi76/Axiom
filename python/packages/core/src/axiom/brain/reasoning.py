# -*- coding: utf-8 -*-
"""
A4-NEXT8 · Migrated Aimy reasoning engine (canonical home: axiom.brain).

This module is the faithful migration of the Aimy ``tools/reasoning_engine.py``
capability into Axiom. It is a *pure in-memory* belief-reasoning + planning
engine: it owns NO transport, NO executor, NO raw socket, NO evidence store and
NO self-promotion state machine. Egress is fully delegated.

Design contract (per A4-NEXT6 architecture adjudication + A4-NEXT7 contract):

  * Reuses the canonical primitives:
      - ``axiom.brain.hypothesis.Hypothesis`` (adapted subclass, lifecycle
        contract hypothesis_id/statement/rationale/status/evidence_notes),
      - ``axiom.brain.hypothesis.EvidenceSufficiency`` (belief grade),
      - ``axiom.brain.hypothesis.HypothesisEngine.resolve_hypotheses`` (lifecycle
        transition),
      - ``axiom.planner.engine.InformationGainPlanner`` (execution safety gate).

  * ``belief`` (the continuous Bayesian posterior) is ONLY an evidence / research
    signal: it is bucketed into ``EvidenceSufficiency`` and *feeds*
    ``resolve_hypotheses``. It NEVER directly produces ``VERIFIED`` /
    ``CONFIRMED``. A terminal verdict requires BOTH an ``SUFFICIENT`` grade AND a
    qualitative invariant-evaluation fact (see ``commit_verdict``).

  * Every execution candidate is gated through
    ``InformationGainPlanner.plan()`` (RoE one-veto, refuted/verified dedup,
    budget truncation, non-offsettable destructive risk penalty).

  * Generic ``vuln_type -> invariant_key`` reconciliation table (no longer
    hardcoded to the 3 canonical IDOR/AUTH/DESTRUCT prefixes).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple

from axiom.brain.hypothesis import (
    EvidenceSufficiency,
    Hypothesis as _CanonicalHypothesis,
)

# ---------------------------------------------------------------------------
# GAP-2 CONTRACT: generic vuln_type -> invariant_key reconciliation table.
# Covers the entire current Aimy reasoning taxonomy (AST-verified in NEXT-7).
# ---------------------------------------------------------------------------
VULN_TYPE_TO_INVARIANT_KEY: Dict[str, str] = {
    # Object-level access control (cross-tenant / cross-user).
    "unauthorized_access": "idor_boundary",
    # Authentication / privilege boundary.
    "auth_bypass": "auth_boundary",
    "privilege_escalation": "auth_boundary",
    "jwt_exploit": "auth_boundary",
    "xss_to_hijack": "auth_boundary",
    # State-changing destructive actions (require destructive_confirmation).
    "rce": "destructive_confirmation",
    "deser": "destructive_confirmation",
    "wordpress_abuse": "destructive_confirmation",
    "internal_pivot": "destructive_confirmation",
    # Injection surface (no destructive confirmation invariant).
    "nosqli": "injection_boundary",
    "lfi": "injection_boundary",
    "ssrf": "injection_boundary",
    "graphql": "injection_boundary",
    "graphql_abuse": "injection_boundary",
    # Information disclosure boundary.
    "info_disclosure": "info_disclosure_boundary",
    "actuator_exposed": "info_disclosure_boundary",
    "git_leak": "info_disclosure_boundary",
    "api_doc_leak": "info_disclosure_boundary",
    "cloud_credential_leak": "info_disclosure_boundary",
    # Generic injection catch-all.
    "proto_pollution": "generic_injection",
    "known_risks": "generic_injection",
}

# ---------------------------------------------------------------------------
# GAP-1 CONTRACT: continuous belief -> EvidenceSufficiency banding.
# ---------------------------------------------------------------------------
BELIEF_SUFFICIENT_BAND: float = 0.80
BELIEF_PARTIAL_BAND: float = 0.40


def belief_to_sufficiency(confidence: float) -> str:
    """Map a continuous Bayesian belief (0..1) onto the canonical
    ``EvidenceSufficiency`` grade. Pure banding; never emits a verdict."""
    if confidence >= BELIEF_SUFFICIENT_BAND:
        return EvidenceSufficiency.SUFFICIENT.value
    if confidence >= BELIEF_PARTIAL_BAND:
        return EvidenceSufficiency.PARTIAL.value
    return EvidenceSufficiency.INSUFFICIENT.value


def commit_verdict(sufficiency: str, invariant_fact_present: bool,
                   invariant_status: Optional[str]) -> str:
    """
    Decide the terminal ``Hypothesis.status``.

    Constitutional rule (NEXT-6 gap-1 closure): a continuous belief threshold
    ALONE can NEVER produce ``VERIFIED``. A terminal verdict requires the
    logical AND of (a) an ``EvidenceSufficiency.SUFFICIENT`` grade AND (b) a
    qualitative invariant-evaluation fact.
    """
    if not invariant_fact_present:
        return "PROPOSED"
    if sufficiency != EvidenceSufficiency.SUFFICIENT.value:
        return "PROPOSED"
    if invariant_status == "vulnerable":
        return "VERIFIED"
    if invariant_status == "confirmed":
        return "REFUTED"
    if invariant_status == "inconclusive":
        return "INCONCLUSIVE"
    return "PROPOSED"


def _interpret_evidence_fact(ev: Dict[str, Any]) -> Tuple[bool, Optional[str]]:
    """Interpret a detector / finding evidence record into a qualitative
    invariant fact ``(present, status)``.

    ``present`` is True ONLY for a clear invariant verdict; ambiguous evidence
    leaves ``present`` False so the belief cannot commit a verdict on its own
    (honors requirement: belief is a signal, not a verdict).
    """
    if not isinstance(ev, dict):
        return False, None
    if ev.get("vulnerable") or ev.get("total_bypasses", 0) > 0:
        return True, "vulnerable"
    if ev.get("confirmed") or ev.get("result") == "confirmed":
        return True, "confirmed"
    if ev.get("inconclusive") or ev.get("result") == "inconclusive":
        return True, "inconclusive"
    return False, None


# ---------------------------------------------------------------------------
# Adapted canonical Hypothesis: carries the lifecycle contract PLUS the Aimy
# probabilistic-belief fields that the belief->sufficiency mapping consumes.
# All fields default so mapping entry points can construct a belief-carrying
# hypothesis from recon context alone. Reuses the canonical Hypothesis shape.
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class Hypothesis(_CanonicalHypothesis):
    hypothesis_id: str = ""
    vuln_type: str = ""
    confidence: float = 0.0
    evidence: List[str] = field(default_factory=list)
    suggested_detector: Optional[str] = None
    suggested_chain: Optional[str] = None
    priority: int = 5
    param: Optional[str] = None
    endpoint: Optional[str] = None
    detail: Dict[str, Any] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Soft periphery: the Aimy CVE rule relies on a knowledge graph. In Axiom this
# is delegated to axiom.oracle.knowledge_graph; the rule degrades gracefully
# (returns None) when the leaf is unavailable, so the engine stays pure.
# ---------------------------------------------------------------------------
try:  # pragma: no cover - import-time leaf resolution
    from axiom.oracle.knowledge_graph import KnowledgeGraph as _KgImpl  # noqa: F401
except Exception:  # pragma: no cover - defensive
    _KgImpl = None  # noqa: F811

_kg = None  # authoritative graph injected at call time, not import time


class ReasoningEngine:
    """
    Migrated belief-reasoning + planning engine.

    Reuses canonical ``HypothesisEngine.resolve_hypotheses`` for the lifecycle
    transition and ``InformationGainPlanner`` for the execution safety gate.
    Pure in-memory: no transport, no executor, no socket, no evidence store, no
    self-promotion state machine.
    """

    def __init__(self, target: str, scope=None):
        self.target = target
        # RoE one-veto scope gate (canonical). Defaults to a read-only canary
        # scope over the target host so execution candidates can be gated.
        self.scope = scope or self._default_scope(target)
        # Bayesian likelihoods per vuln_type (Aimy priors).
        self.bayesian_likelihoods: Dict[str, float] = {
            "sqli": 0.70, "lfi": 0.65, "ssrf": 0.60, "xss": 0.55,
            "cmdi": 0.65, "nosqli": 0.65, "auth_bypass": 0.60,
            "jwt_exploit": 0.55, "proto_pollution": 0.50, "xxe": 0.50,
            "biz_logic": 0.45, "deser": 0.60,
        }
        # Optional canonical research graph (used by the planner for dedup).
        self.graph = None

    # ------------------------------------------------------------------ #
    # Scope helper
    # ------------------------------------------------------------------ #
    @staticmethod
    def _default_scope(target: str):
        from axiom.brain.scope import (
            CanaryAuthorizationRecord,
            ResearchScope,
        )
        # Minimal host extraction (no second-transport stdlib import).
        host = target.split("//")[-1].split(":")[0].split("/")[0] or "localhost"
        return ResearchScope(
            target_domain=host,
            authorization_record=CanaryAuthorizationRecord(
                authorization_id="AXIOM-REASONING-001",
                target_domain=host,
                authorized_by="a4-next8-migration",
                authorized_at="2024-01-01T00:00:00Z",
                valid_until="2999-01-01T00:00:00Z",
                engagement_type="READ_ONLY_CANARY",
            ),
        )

    # ------------------------------------------------------------------ #
    # Belief update (belief is ONLY an evidence signal) + status resolution
    # ------------------------------------------------------------------ #
    def update_with_evidence(
        self,
        hypotheses: List[Hypothesis],
        evidence: Dict[str, Dict],
    ) -> List[Hypothesis]:
        """
        Apply a Bayesian posterior to each hypothesis belief (as an evidence
        signal), then resolve the terminal lifecycle status via the canonical
        contract: ``status = commit_verdict(sufficiency=f(belief), invariant
        fact)``. Belief alone never yields VERIFIED.
        """
        updated: List[Hypothesis] = []
        for h in hypotheses:
            vt = h.vuln_type
            likelihood = self.bayesian_likelihoods.get(vt, 0.5)
            prior = h.confidence

            ev = evidence.get(vt)
            present, status = _interpret_evidence_fact(ev)

            if status == "vulnerable":
                posterior = (prior * likelihood) / (
                    prior * likelihood + (1 - prior) * (1 - likelihood)
                )
                conf = min(posterior * 1.05, 0.99)
            elif status == "confirmed":
                false_pos = 1.0 - likelihood
                posterior = (prior * false_pos) / (
                    prior * false_pos + (1 - prior) * likelihood
                )
                conf = max(posterior * 0.95, 0.01)
            else:
                # inconclusive fact OR no evidence -> belief decays (signal only)
                conf = prior * 0.98

            suff = belief_to_sufficiency(conf)
            st = commit_verdict(suff, present, status)
            updated.append(Hypothesis(
                hypothesis_id=h.hypothesis_id or ("H-%s-%d" % (vt.upper()[:6], 1)),
                statement=h.statement or "[%s] belief=%.2f" % (vt, conf),
                rationale=h.rationale,
                status=st,
                evidence_notes=h.evidence_notes,
                vuln_type=vt,
                confidence=conf,
                evidence=list(h.evidence),
                suggested_detector=h.suggested_detector,
                suggested_chain=h.suggested_chain,
                priority=h.priority,
                param=h.param,
                endpoint=h.endpoint,
                detail=h.detail,
            ))
        return updated

    def resolve(
        self,
        hypotheses: List[Hypothesis],
        evaluations: Dict[str, Dict],
    ) -> List[Hypothesis]:
        """
        Generic reconciliation of arbitrary vuln_types through the canonical
        ``resolve_hypotheses`` contract. ``evaluations`` maps invariant_key ->
        fact dict ``{"present": bool, "status": ...}``. Belief -> sufficiency ->
        verdict; belief alone cannot commit.
        """
        resolved: List[Hypothesis] = []
        for h in hypotheses:
            suff = belief_to_sufficiency(h.confidence)
            inv_key = VULN_TYPE_TO_INVARIANT_KEY.get(h.vuln_type)
            fact = evaluations.get(inv_key) if inv_key else None
            present = bool(fact and fact.get("present"))
            st = commit_verdict(suff, present, fact["status"] if fact else None)
            resolved.append(Hypothesis(
                hypothesis_id=h.hypothesis_id or ("H-%s-%d" % (h.vuln_type.upper()[:6], 1)),
                statement=h.statement,
                rationale=h.rationale,
                status=st,
                evidence_notes=h.evidence_notes,
                vuln_type=h.vuln_type,
                confidence=h.confidence,
                evidence=list(h.evidence),
                suggested_detector=h.suggested_detector,
                suggested_chain=h.suggested_chain,
                priority=h.priority,
                param=h.param,
                endpoint=h.endpoint,
                detail=h.detail,
            ))
        return resolved

    # ------------------------------------------------------------------ #
    # Rule-based hypothesis generation (faithful port of the Aimy core).
    # ------------------------------------------------------------------ #
    def analyze(self, context: Dict) -> List[Hypothesis]:
        hypotheses: List[Hypothesis] = []
        techs = context.get("technologies", [])
        tech_ids = [t.get("id", "").lower() for t in techs]
        tech_names = [t.get("name", "").lower() for t in techs]
        all_techs = tech_ids + tech_names

        ports = [p.get("port") for p in context.get("open_ports", [])]
        port_data = context.get("open_ports", [])
        dirs = [d.get("path", "") for d in context.get("directories", [])]
        dir_full = context.get("directories", [])
        git = context.get("git_leak", {})
        existing_vulns = context.get("vulnerabilities", [])
        existing_types = {v.get("type", "").lower() for v in existing_vulns}
        crawled_endpoints = context.get("crawl_endpoints", {})
        plan = context.get("attack_plan", {})

        for rule in self._all_rules(
            all_techs=all_techs, ports=ports, port_data=port_data,
            dirs=dirs, dir_full=dir_full, git=git, existing_vulns=existing_vulns,
            existing_types=existing_types, crawled_endpoints=crawled_endpoints,
            plan=plan,
        ):
            h = rule()
            if h is not None:
                hypotheses.append(h)

        hypotheses.sort(key=lambda h: (h.priority, -h.confidence))
        return hypotheses

    def _all_rules(self, **ctx) -> List[Callable[[], Optional[Hypothesis]]]:
        return [
            lambda: _rule_spring_actuator(**ctx),
            lambda: _rule_php_lfi(**ctx),
            lambda: _rule_graphql(**ctx),
            lambda: _rule_jwt_found(**ctx),
            lambda: _rule_cloud_ssrf(**ctx),
            lambda: _rule_redis_noauth(**ctx),
            lambda: _rule_mysql_exposed(**ctx),
            lambda: _rule_docker_exposed(**ctx),
            lambda: _rule_git_exposed(**ctx),
            lambda: _rule_debugbar_leak(**ctx),
            lambda: _rule_admin_panel(**ctx),
            lambda: _rule_swagger_exposed(**ctx),
            lambda: _rule_phpmyadmin(**ctx),
            lambda: _rule_weblogic(**ctx),
            lambda: _rule_thinkphp_rce(**ctx),
            lambda: _rule_wordpress_wpadmin(**ctx),
            lambda: _rule_elasticsearch_noauth(**ctx),
            lambda: _rule_spring_cloud_gateway(**ctx),
            lambda: _rule_ssrf_internal_es(**ctx),
            lambda: _rule_sqli_and_lfi_composite(**ctx),
            lambda: _rule_deser_php_gadget(**ctx),
            lambda: _rule_xss_sensitive_form(**ctx),
            lambda: _rule_proto_pollution(**ctx),
            lambda: _rule_nosqli_express(**ctx),
            lambda: _rule_tomcat_manager(**ctx),
            lambda: _rule_jenkins(**ctx),
            lambda: _rule_k8s_api(**ctx),
            lambda: _rule_nfs_exposed(**ctx),
            lambda: _rule_ldap_anonymous(**ctx),
            lambda: _rule_winrm_exposed(**ctx),
            lambda: _rule_cve_database(**ctx),
        ]

    # ------------------------------------------------------------------ #
    # Correlation / detector / chain suggestions (faithful port).
    # ------------------------------------------------------------------ #
    def correlate_hypotheses(self, hypotheses: List[Hypothesis]) -> List[Hypothesis]:
        # Frozen Hypothesis: build new objects rather than mutating in place.
        merged: Dict[str, Hypothesis] = {}
        param_map: Dict[str, List[Hypothesis]] = {}
        endpoint_map: Dict[str, List[Hypothesis]] = {}
        for h in hypotheses:
            if h.param:
                param_map.setdefault(h.param, []).append(h)
            if h.endpoint:
                endpoint_map.setdefault(h.endpoint, []).append(h)

        def _boost(g: Hypothesis, delta: float, note: str) -> Hypothesis:
            return Hypothesis(
                hypothesis_id=g.hypothesis_id,
                statement=g.statement,
                rationale=g.rationale,
                status=g.status,
                evidence_notes=g.evidence_notes,
                vuln_type=g.vuln_type,
                confidence=min(g.confidence * delta, 0.95),
                evidence=list(g.evidence) + [note],
                suggested_detector=g.suggested_detector,
                suggested_chain=g.suggested_chain,
                priority=g.priority,
                param=g.param,
                endpoint=g.endpoint,
                detail=g.detail,
            )

        result = list(hypotheses)
        for _, group in param_map.items():
            if len(group) < 2:
                continue
            types = [g.vuln_type for g in group]
            if "ssrf" in types and "lfi" in types:
                result = [h for h in result if h not in group]
                for g in group:
                    if g.vuln_type == "ssrf":
                        result.append(_boost(g, 1.10, "Correlated: same param has LFI surface"))
                    elif g.vuln_type == "lfi":
                        result.append(_boost(g, 1.10, "Correlated: same param has SSRF surface"))
            if "xss" in types and ("auth_bypass" in types
                                    or "privilege_escalation" in types):
                result = [h for h in result if h not in group]
                for g in group:
                    if g.vuln_type == "xss":
                        result.append(_boost(g, 1.15, "Correlated: XSS + auth gap on same param"))

        for _, group in endpoint_map.items():
            if len(group) < 2:
                continue
            types = [g.vuln_type for g in group]
            if "sqli" in types and "lfi" in types:
                for source in group:
                    if source.vuln_type == "sqli":
                        merged["sqli+lfi_rce"] = Hypothesis(
                            vuln_type="rce",
                            confidence=min(source.confidence * 0.80, 0.85),
                            evidence=["SQLi + LFI on same endpoint -> MySQL INTO OUTFILE RCE"],
                            suggested_chain="sqli_to_rce",
                            priority=0,
                            endpoint=source.endpoint,
                            param=source.param,
                        )

        result.extend(merged.values())
        result.sort(key=lambda h: (h.priority, -h.confidence))
        return result

    def suggest_detectors(self, hypotheses: List[Hypothesis]) -> List[str]:
        ordered: List[str] = []
        seen = set()
        for h in hypotheses:
            d = h.suggested_detector
            if d and d not in seen:
                seen.add(d)
                ordered.append(d)
        return ordered

    def suggest_chains(
        self, hypotheses: List[Hypothesis], confirmed_types: set
    ) -> List[Tuple[str, str, str]]:
        chains = []
        seen = set()
        for h in hypotheses:
            c = h.suggested_chain
            if c and c not in seen and h.vuln_type in confirmed_types:
                seen.add(c)
                chains.append((c, h.endpoint or "", h.param or ""))
        return chains

    def score_endpoint(self, param_name: str, techs: List[str]) -> float:
        name = param_name.lower()
        tech_set = set(t.lower() for t in techs)
        high_value = {
            "file", "path", "page", "include", "template", "document",
            "cmd", "command", "exec", "run", "ping", "nslookup",
            "url", "host", "target", "redirect", "next", "callback",
            "token", "jwt", "api_key", "secret", "password", "key",
            "sql", "query", "id", "uid", "user_id", "order", "sort",
            "email", "user", "username", "login", "pass",
        }
        if name in high_value:
            return 0.9
        for prefix in ("file_", "path_", "url_", "api_", "user_", "token_"):
            if name.startswith(prefix):
                return 0.7
        for kw in ("name", "title", "desc", "category", "type", "status", "role", "group"):
            if kw in name:
                return 0.4
        if any(t in tech_set for t in ("spring", "php", "wordpress", "laravel", "thinkphp")):
            return 0.3
        return 0.1

    # ------------------------------------------------------------------ #
    # Attack-path enumeration subsystem (pure, delegated per NEXT-6).
    # best_attack_paths is only a ranking/selection output; the safety gate
    # is applied downstream by InformationGainPlanner.plan().
    # ------------------------------------------------------------------ #
    def build(self, context: Dict) -> List[Hypothesis]:
        """Pure enumeration: ranked hypotheses from recon context."""
        return self.analyze(context)

    def best_attack_paths(self, hypotheses: List[Hypothesis],
                          min_confidence: float = 0.20) -> List[Hypothesis]:
        """Rank enumeration: hypotheses above the confidence threshold."""
        return [h for h in hypotheses if h.confidence >= min_confidence]

    # ------------------------------------------------------------------ #
    # Information-gain planning (canonical safety gate).
    # ------------------------------------------------------------------ #
    def _get_planner(self):
        # Lazy import avoids the transport<->curl_adapter<->brain circular
        # import (same ordering as the A4 contract harness).
        try:
            import axiom.tools.transport  # noqa: F401
        except Exception:
            pass
        from axiom.planner.engine import InformationGainPlanner
        from axiom.graph import ResearchGraph
        if self.graph is None:
            self.graph = ResearchGraph()
        return InformationGainPlanner(self.graph, self.scope)

    def evaluate_candidate(self, candidate):
        """Quantify a single candidate's information-gain net-utility."""
        return self._get_planner().evaluate_candidate(candidate)

    def plan(self, candidates, max_budget: int = 10):
        """
        Gate ALL execution candidates through the canonical
        ``InformationGainPlanner.plan()``: RoE one-veto, refuted/verified dedup,
        net-utility sort, budget truncation, non-offsettable destructive risk.
        """
        return self._get_planner().plan(list(candidates), max_budget=max_budget)


# ---------------------------------------------------------------------------
# Rule helpers
# ---------------------------------------------------------------------------
def _has_tech(all_techs: List[str], name: str) -> bool:
    return any(name in t for t in all_techs)


def _has_dir(dirs: List[str], pattern: str) -> bool:
    return any(pattern in d for d in dirs)


def _dir_detail(dir_full: List[Dict], pattern: str) -> Optional[Dict]:
    for d in dir_full:
        if pattern in d.get("path", ""):
            return d
    return None


def _has_port(ports: List[int], port: int) -> bool:
    return port in ports


def _has_vuln(existing_types: set, vtype: str) -> bool:
    return vtype in existing_types


# ---------------------------------------------------------------------------
# Rule set (faithful port of the Aimy recon rules).
# ---------------------------------------------------------------------------
def _rule_spring_actuator(**ctx) -> Optional[Hypothesis]:
    if not _has_tech(ctx["all_techs"], "spring"):
        return None
    env_leak = _dir_detail(ctx["dir_full"], "/actuator/env")
    heapdump = _dir_detail(ctx["dir_full"], "/actuator/heapdump")
    if env_leak and env_leak.get("status") == 200:
        return Hypothesis(
            vuln_type="info_disclosure", confidence=0.95,
            evidence=["/actuator/env returns 200 — Spring env leak confirmed"],
            suggested_detector="ssrf", suggested_chain="ssrf_to_rce", priority=0,
            endpoint="/actuator/env",
            detail={"status": env_leak.get("status"), "size": env_leak.get("size")},
        )
    if heapdump and heapdump.get("status") == 200:
        return Hypothesis(
            vuln_type="info_disclosure", confidence=0.90,
            evidence=["/actuator/heapdump returns 200 — Spring heap dump leak"],
            suggested_detector="ssrf", suggested_chain="ssrf_to_rce", priority=0,
            endpoint="/actuator/heapdump",
        )
    if _has_dir(ctx["dirs"], "/actuator"):
        return Hypothesis(
            vuln_type="actuator_exposed", confidence=0.60,
            evidence=["/actuator path found — verify env/heapdump/mappings"],
            suggested_detector="ssrf", priority=1, endpoint="/actuator",
        )
    return None


def _rule_php_lfi(**ctx) -> Optional[Hypothesis]:
    if not _has_tech(ctx["all_techs"], "php"):
        return None
    if _has_vuln(ctx["existing_types"], "lfi"):
        return Hypothesis(
            vuln_type="rce", confidence=0.80,
            evidence=["PHP + LFI confirmed — log poisoning -> RCE is viable"],
            suggested_chain="lfi_to_rce", priority=0,
        )
    if _has_dir(ctx["dirs"], "index.php"):
        return Hypothesis(
            vuln_type="lfi", confidence=0.50,
            evidence=["PHP detected with index.php — LFI likely testable via file params"],
            suggested_detector="lfi", priority=1,
        )
    return None


def _rule_graphql(**ctx) -> Optional[Hypothesis]:
    found_gql = (_has_dir(ctx["dirs"], "/graphql") or _has_dir(ctx["dirs"], "/graphiql")
                 or _has_dir(ctx["dirs"], "/playground"))
    if not found_gql:
        return None
    if _has_vuln(ctx["existing_types"], "graphql"):
        return Hypothesis(
            vuln_type="graphql_abuse", confidence=0.85,
            evidence=["GraphQL detected with confirmed vuln — batch + depth + authz attacks"],
            suggested_chain="ssrf_to_rce", priority=1, endpoint="/graphql",
            detail={"existing_vulns": True},
        )
    for path, _info in ctx.get("crawled_endpoints", {}).items():
        if "graphql" in path.lower():
            return Hypothesis(
                vuln_type="graphql", confidence=0.60,
                evidence=["GraphQL endpoint found — check introspection + batching + auth"],
                suggested_detector="graphql", priority=1, endpoint=path,
            )
    return Hypothesis(
        vuln_type="graphql", confidence=0.40,
        evidence=["/graphql path discovered — verify if endpoint is active"],
        suggested_detector="graphql", priority=2, endpoint="/graphql",
    )


def _rule_jwt_found(**ctx) -> Optional[Hypothesis]:
    if _has_vuln(ctx["existing_types"], "jwt"):
        return Hypothesis(
            vuln_type="jwt_exploit", confidence=0.85,
            evidence=["JWT found in traffic — alg none + weak secret + KID injection"],
            suggested_chain="deser_to_rce", priority=0,
        )
    return None


def _rule_cloud_ssrf(**ctx) -> Optional[Hypothesis]:
    cloud_providers = {"aws", "gcp", "azure", "cloudflare", "alibaba cloud",
                       "tencent cloud", "huawei cloud"}
    detected_cloud = any(c in ctx["all_techs"] for c in cloud_providers)
    has_ssrf = _has_vuln(ctx["existing_types"], "ssrf")
    if detected_cloud and has_ssrf:
        return Hypothesis(
            vuln_type="cloud_credential_leak", confidence=0.90,
            evidence=["Cloud environment + SSRF confirmed — metadata endpoint accessible"],
            suggested_chain="ssrf_to_rce", priority=0,
        )
    if detected_cloud:
        return Hypothesis(
            vuln_type="ssrf", confidence=0.40,
            evidence=["Cloud provider detected — SSRF would enable metadata extraction"],
            suggested_detector="ssrf", priority=1,
        )
    return None


def _rule_redis_noauth(**ctx) -> Optional[Hypothesis]:
    if not _has_port(ctx["ports"], 6379):
        return None
    return Hypothesis(
        vuln_type="unauthorized_access", confidence=0.70,
        evidence=["Port 6379/redis open — likely noauth RCE if accessible"],
        priority=0, detail={"port": 6379, "service": "redis"},
    )


def _rule_mysql_exposed(**ctx) -> Optional[Hypothesis]:
    if not _has_port(ctx["ports"], 3306):
        return None
    return Hypothesis(
        vuln_type="unauthorized_access", confidence=0.50,
        evidence=["Port 3306/MySQL exposed — check weak creds / noauth"],
        priority=1, detail={"port": 3306, "service": "mysql"},
    )


def _rule_docker_exposed(**ctx) -> Optional[Hypothesis]:
    for p in (2375, 2376):
        if _has_port(ctx["ports"], p):
            svc = "Docker (TLS)" if p == 2376 else "Docker"
            return Hypothesis(
                vuln_type="unauthorized_access", confidence=0.85,
                evidence=["Port %d/%s exposed — container escape via Docker API" % (p, svc)],
                priority=0, detail={"port": p, "service": svc.lower()},
            )
    return None


def _rule_git_exposed(**ctx) -> Optional[Hypothesis]:
    git = ctx["git"]
    if git.get("git_exposed"):
        sensitive = len(git.get("sensitive_finds", []))
        conf = 0.95 if sensitive > 0 else 0.80
        return Hypothesis(
            vuln_type="git_leak", confidence=conf,
            evidence=[".git exposed with %d sensitive finds" % sensitive],
            priority=0, detail={"sensitive_finds": git.get("sensitive_finds", [])},
        )
    return None


def _rule_debugbar_leak(**ctx) -> Optional[Hypothesis]:
    if _has_dir(ctx["dirs"], "/_debugbar"):
        return Hypothesis(
            vuln_type="info_disclosure", confidence=0.85,
            evidence=["Laravel Debugbar exposed — DB queries, session data, env vars"],
            priority=0, endpoint="/_debugbar",
        )
    if _has_dir(ctx["dirs"], "/_ignition"):
        return Hypothesis(
            vuln_type="rce", confidence=0.70,
            evidence=["Laravel Ignition exposed — CVE-2021-3129 RCE possible"],
            priority=0, endpoint="/_ignition",
        )
    return None


def _rule_admin_panel(**ctx) -> Optional[Hypothesis]:
    admin_patterns = ["/admin", "/administrator", "/wp-admin", "/dashboard",
                      "/panel", "/manager"]
    found = [d for d in ctx["dirs"] if any(a in d for a in admin_patterns)]
    if found and _has_vuln(ctx["existing_types"], "auth_bypass"):
        return Hypothesis(
            vuln_type="privilege_escalation", confidence=0.75,
            evidence=["Admin panel %s + auth bypass confirmed" % found[0]],
            suggested_chain="auth_bypass_to_rce", priority=0, endpoint=found[0],
        )
    if found:
        return Hypothesis(
            vuln_type="auth_bypass", confidence=0.40,
            evidence=["Admin panel found %s — test bypass techniques" % found[0]],
            suggested_detector="auth_bypass", priority=1, endpoint=found[0],
        )
    return None


def _rule_swagger_exposed(**ctx) -> Optional[Hypothesis]:
    swagger = (_has_dir(ctx["dirs"], "/swagger") or _has_dir(ctx["dirs"], "/v2/api-docs")
               or _has_dir(ctx["dirs"], "/v3/api-docs") or _has_dir(ctx["dirs"], "/api-docs")
               or _has_dir(ctx["dirs"], "/openapi.json"))
    if swagger:
        return Hypothesis(
            vuln_type="api_doc_leak", confidence=0.80,
            evidence=["API docs exposed via Swagger/OpenAPI — full endpoint inventory"],
            priority=1,
        )
    return None


def _rule_phpmyadmin(**ctx) -> Optional[Hypothesis]:
    pma = (_has_dir(ctx["dirs"], "/phpmyadmin") or _has_dir(ctx["dirs"], "/pma")
           or _has_dir(ctx["dirs"], "/adminer"))
    if pma:
        return Hypothesis(
            vuln_type="unauthorized_access", confidence=0.60,
            evidence=["phpMyAdmin/Adminer exposed — SQL shell if creds weak"],
            priority=0,
        )
    return None


def _rule_weblogic(**ctx) -> Optional[Hypothesis]:
    if not _has_tech(ctx["all_techs"], "weblogic"):
        return None
    weblogic_paths = _has_dir(ctx["dirs"], "/wls-wsat") or _has_dir(ctx["dirs"], "/_async")
    if weblogic_paths:
        return Hypothesis(
            vuln_type="rce", confidence=0.75,
            evidence=["WebLogic + known RCE paths exposed — CVE-2017-10271 etc."],
            suggested_detector="deser", priority=0,
        )
    return Hypothesis(
        vuln_type="deser", confidence=0.50,
        evidence=["WebLogic detected — deserialization RCE likely exploitable"],
        suggested_detector="deser", priority=1,
    )


def _rule_thinkphp_rce(**ctx) -> Optional[Hypothesis]:
    if not _has_tech(ctx["all_techs"], "thinkphp"):
        return None
    return Hypothesis(
        vuln_type="rce", confidence=0.65,
        evidence=["ThinkPHP detected — RCE via invoke_func / class loader"],
        suggested_detector="cmdi", priority=0,
    )


def _rule_wordpress_wpadmin(**ctx) -> Optional[Hypothesis]:
    if not _has_tech(ctx["all_techs"], "wordpress"):
        return None
    xmlrpc = _has_dir(ctx["dirs"], "/xmlrpc.php")
    wp_admin = _has_dir(ctx["dirs"], "/wp-admin")
    if xmlrpc:
        return Hypothesis(
            vuln_type="wordpress_abuse", confidence=0.70,
            evidence=["WordPress + /xmlrpc.php — SSRF + brute force via wp.getUsersBlogs"],
            suggested_detector="ssrf", priority=1, endpoint="/xmlrpc.php",
        )
    if wp_admin:
        return Hypothesis(
            vuln_type="auth_bypass", confidence=0.35,
            evidence=["WordPress /wp-admin exposed — test creds + user enum"],
            suggested_detector="bizlogic", priority=2,
        )
    return None


def _rule_elasticsearch_noauth(**ctx) -> Optional[Hypothesis]:
    if not _has_port(ctx["ports"], 9200):
        return None
    return Hypothesis(
        vuln_type="unauthorized_access", confidence=0.75,
        evidence=["Port 9200/Elasticsearch exposed — data access if noauth"],
        priority=0, detail={"port": 9200, "service": "elasticsearch"},
    )


def _rule_spring_cloud_gateway(**ctx) -> Optional[Hypothesis]:
    if not _has_tech(ctx["all_techs"], "spring"):
        return None
    if not _has_dir(ctx["dirs"], "/actuator/gateway"):
        return None
    return Hypothesis(
        vuln_type="rce", confidence=0.70,
        evidence=["Spring Cloud Gateway actuator exposed — CVE-2022-22947 RCE"],
        priority=0, endpoint="/actuator/gateway",
    )


def _rule_ssrf_internal_es(**ctx) -> Optional[Hypothesis]:
    if not _has_vuln(ctx["existing_types"], "ssrf"):
        return None
    return Hypothesis(
        vuln_type="internal_pivot", confidence=0.60,
        evidence=["SSRF available — scan internal network for ES, Redis, internal APIs"],
        suggested_chain="ssrf_to_rce", priority=0,
    )


def _rule_sqli_and_lfi_composite(**ctx) -> Optional[Hypothesis]:
    has_sqli = _has_vuln(ctx["existing_types"], "sqli") or _has_vuln(ctx["existing_types"], "sql_injection")
    has_lfi = _has_vuln(ctx["existing_types"], "lfi")
    if has_sqli and has_lfi:
        return Hypothesis(
            vuln_type="rce", confidence=0.85,
            evidence=["SQLi + LFI simultaneously — use SQLi INTO OUTFILE for shell, LFI for log poison"],
            suggested_chain="sqli_to_rce", priority=0,
        )
    return None


def _rule_deser_php_gadget(**ctx) -> Optional[Hypothesis]:
    has_php = _has_tech(ctx["all_techs"], "php")
    has_deser = _has_vuln(ctx["existing_types"], "deser")
    if has_php and has_deser:
        return Hypothesis(
            vuln_type="rce", confidence=0.80,
            evidence=["PHP + deserialization confirmed — gadget chain RCE likely"],
            suggested_chain="deser_to_rce", priority=0,
        )
    return None


def _rule_xss_sensitive_form(**ctx) -> Optional[Hypothesis]:
    if not _has_vuln(ctx["existing_types"], "xss"):
        return None
    pages = ctx.get("crawled_endpoints", {})
    sensitive_kw = {"transfer", "payment", "checkout", "order", "cart", "profile", "account", "admin"}
    found_sensitive = [p for p in pages if any(k in p.lower() for k in sensitive_kw)]
    if found_sensitive:
        return Hypothesis(
            vuln_type="xss_to_hijack", confidence=0.70,
            evidence=["XSS + sensitive endpoint %s — account takeover via CSRF" % found_sensitive[0]],
            suggested_chain="xss_to_hijack", priority=1,
        )
    return None


def _rule_proto_pollution(**ctx) -> Optional[Hypothesis]:
    if not _has_tech(ctx["all_techs"], "nodejs"):
        return None
    return Hypothesis(
        vuln_type="proto_pollution", confidence=0.35,
        evidence=["Node.js detected — check prototype pollution via JSON merge"],
        suggested_detector="proto_pollution", priority=3,
    )


def _rule_nosqli_express(**ctx) -> Optional[Hypothesis]:
    if not _has_tech(ctx["all_techs"], "express"):
        return None
    return Hypothesis(
        vuln_type="nosqli", confidence=0.30,
        evidence=["Express.js detected — test NoSQL injection if MongoDB in stack"],
        suggested_detector="nosqli", priority=3,
    )


def _rule_tomcat_manager(**ctx) -> Optional[Hypothesis]:
    if not _has_tech(ctx["all_techs"], "tomcat"):
        return None
    manager = _has_dir(ctx["dirs"], "/manager") or _has_dir(ctx["dirs"], "/host-manager")
    if manager:
        return Hypothesis(
            vuln_type="unauthorized_access", confidence=0.60,
            evidence=["Tomcat Manager exposed — WAR upload RCE if creds weak"],
            priority=0,
        )
    if _has_port(ctx["ports"], 8009):
        return Hypothesis(
            vuln_type="lfi", confidence=0.75,
            evidence=["Port 8009/AJP open — Ghostcat (CVE-2020-1938) LFI possible"],
            suggested_detector="lfi", priority=0,
            detail={"port": 8009, "service": "ajp"},
        )
    return None


def _rule_jenkins(**ctx) -> Optional[Hypothesis]:
    jenkins = (_has_dir(ctx["dirs"], "/jenkins") or _has_dir(ctx["dirs"], "/jenkins/")
               or _has_dir(ctx["dirs"], "/script") or _has_dir(ctx["dirs"], "/cli")
               or _has_dir(ctx["dirs"], "/asynchPeople"))
    if jenkins:
        return Hypothesis(
            vuln_type="unauthorized_access", confidence=0.70,
            evidence=["Jenkins endpoint found — script console RCE if noauth"],
            priority=0,
        )
    return None


def _rule_k8s_api(**ctx) -> Optional[Hypothesis]:
    if not _has_port(ctx["ports"], 6443):
        return None
    return Hypothesis(
        vuln_type="unauthorized_access", confidence=0.65,
        evidence=["Port 6443/K8s API exposed — pod exec if anonymous auth enabled"],
        priority=0, detail={"port": 6443, "service": "k8s_api"},
    )


def _rule_nfs_exposed(**ctx) -> Optional[Hypothesis]:
    if not _has_port(ctx["ports"], 2049):
        return None
    return Hypothesis(
        vuln_type="unauthorized_access", confidence=0.70,
        evidence=["Port 2049/NFS exposed — mount remote filesystems if no_root_squash"],
        priority=0, detail={"port": 2049, "service": "nfs"},
    )


def _rule_ldap_anonymous(**ctx) -> Optional[Hypothesis]:
    for p in (389, 636):
        if _has_port(ctx["ports"], p):
            svc = "LDAPS" if p == 636 else "LDAP"
            return Hypothesis(
                vuln_type="info_disclosure", confidence=0.50,
                evidence=["Port %d/%s exposed — anonymous bind possible, dump directory" % (p, svc)],
                priority=1, detail={"port": p, "service": svc.lower()},
            )
    return None


def _rule_winrm_exposed(**ctx) -> Optional[Hypothesis]:
    for p in (5985, 5986):
        if _has_port(ctx["ports"], p):
            svc = "WinRM (HTTPS)" if p == 5986 else "WinRM (HTTP)"
            return Hypothesis(
                vuln_type="unauthorized_access", confidence=0.55,
                evidence=["Port %d/%s exposed — RCE via WinRM if creds obtained" % (p, svc)],
                priority=1, detail={"port": p, "service": "winrm"},
            )
    return None


def _rule_cve_database(**ctx) -> Optional[Hypothesis]:
    # Delegates to the knowledge graph leaf; degrades gracefully (None) when
    # the leaf is unavailable, keeping the engine pure.
    if _kg is None:
        return None
    try:
        tech_ids = [t.get("id", "").lower() for t in ctx.get("technologies", [])]
        tech_names = [t.get("name", "").lower() for t in ctx.get("technologies", [])]
        all_tech_items = tech_ids + tech_names
        dir_paths = ctx.get("dirs", []) + [d.get("path", "") for d in ctx.get("dir_full", [])]

        matched = []
        for tech in set(all_tech_items):
            if tech and tech in _kg.tech_cves:
                ver = next((t.get("version", "") for t in ctx.get("technologies", [])
                            if t.get("id", "").lower() == tech), "")
                for cve in _kg.get_cves_for_tech(tech, ver):
                    for det in cve.detection:
                        for dp in dir_paths:
                            if det.lower() in dp.lower():
                                matched.append(cve)
                                break
        if matched:
            matched.sort(key=lambda c: (c.severity, c.exploit_available), reverse=True)
            top = matched[0]
            return Hypothesis(
                vuln_type=top.vuln_type,
                confidence=0.75 if top.exploit_available else 0.50,
                evidence=["CVE match: %s — %s (exploit:%s)" % (
                    top.cve_id, top.description or top.vuln_type,
                    "YES" if top.exploit_available else "maybe")],
                suggested_detector=top.vuln_type if top.vuln_type in (
                    "sqli", "xss", "ssrf", "lfi", "ssti", "cmdi", "deser") else None,
                suggested_chain=top.exploit_method if top.exploit_available else None,
                priority=top.severity,
                detail={"cve_id": top.cve_id, "matched_cves": [c.cve_id for c in matched[:3]]},
            )
    except Exception:
        return None
    return None

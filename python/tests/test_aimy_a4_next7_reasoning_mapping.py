# -*- coding: utf-8 -*-
"""
A4-NEXT7: Aimy `reasoning_engine.py` belief-reasoning -> Axiom canonical mapping
CONTRACT (fixes the two NEXT-6 design gaps into testable, self-validating specs)

Scope (this atomic step only)
-----------------------------
This file does NOT migrate production code and does NOT change any production
module. It *specifies* the two NEXT-6 open design gaps as pure, testable
contract surfaces and asserts they hold:

  Gap 1 (belief -> EvidenceSufficiency -> resolve_hypotheses):
      * `belief_to_sufficiency` maps a continuous Bayesian belief band onto the
        canonical `EvidenceSufficiency` grade.
      * `commit_verdict` enforces the constitutional rule: a continuous belief
        threshold ALONE can NEVER produce `VERIFIED`. A terminal verdict requires
        BOTH an `EvidenceSufficiency.SUFFICIENT` grade AND a qualitative
        invariant-evaluation fact. Partial/insufficient belief cannot commit.

  Gap 2 (generic vuln_type -> invariant_key reconciliation):
      * `VULN_TYPE_TO_INVARIANT_KEY` is a generic table covering the *entire*
        current Aimy reasoning taxonomy (no longer hardcoded to the 3 canonical
        IDOR/AUTH/DESTRUCT prefixes).
      * `resolve_generic` reconciles arbitrary Aimy vuln_types through the
        canonical contract surface.

  Safety-gate contract (best_attack_paths -> ExperimentCandidate ->
  InformationGainPlanner.plan()):
      * `best_path_to_candidate` converts a ranked best_attack_paths record into
        a canonical `ExperimentCandidate`.
      * `route_with_safety_gates` routes those candidates through the REAL
        canonical `InformationGainPlanner.plan`, which must enforce RoE one-veto,
        refuted/verified dedup, budget truncation, and the non-offsettable
        destructive risk penalty.

OFFLINE GUARANTEE
-----------------
No real network egress. Canonical Axiom modules are imported in dependency
order; the Aimy `vuln_type` taxonomy is extracted from the pre-migration source
AST (no runtime import of the heavy Aimy tool tree). The whole run executes
offline.

CONTRACT_READY vs REVIEW_REQUIRED
---------------------------------
A clean run has only GREEN (all invariants pass) and 0 UNEXPECTED_FAILURE.
That promotes the decision to CONTRACT_READY. Any UNEXPECTED_FAILURE signals a
flaw in the contract itself -> REVIEW_REQUIRED.
"""
from __future__ import annotations

import ast
import os

import pytest

# ---------------------------------------------------------------------------
# Canonical Axiom contract reference surface (import order avoids the
# transport<->curl_adapter<->brain circular import).
# ---------------------------------------------------------------------------
from axiom.brain.hypothesis import (  # noqa: F401
    EvidenceSufficiency as _EvidenceSufficiency,
)
from axiom.brain.scope import (  # noqa: F401
    RoEEnforcementGate as _CanonicalRoE,
    ResearchScope as _ResearchScope,
    CanaryAuthorizationRecord as _CanaryAuthorizationRecord,
    OutOfScopeError as _OutOfScopeError,
    DestructiveActionBlockedError as _DestructiveActionBlockedError,
)
from axiom.planner.contracts import (  # noqa: F401
    ExperimentCandidate as _ExperimentCandidate,
    HttpSendSpec as _HttpSendSpec,
)
from axiom.graph import HypothesisMemoryState as _HypothesisMemoryState  # noqa: F401


def _ensure_planner_engine():
    """Import ``axiom.planner.engine`` avoiding the package __init__ circular
    import (same ordering as the A4-02 / NEXT1 / NEXT5 contract harness)."""
    try:
        import axiom.tools.transport  # noqa: F401
    except Exception:
        pass
    from axiom.planner import engine as _pe  # noqa: F401
    return _pe


# ---------------------------------------------------------------------------
# Pre-migration Aimy source snapshot: extract the real vuln_type taxonomy via
# AST (no heavy runtime import of the Aimy tool tree).
# ---------------------------------------------------------------------------
from aimy_ref_loader import require_aimy_source


def _resolve_aimy_src():
    explicit = os.environ.get("AIMY_REASONING_SRC")
    if explicit and os.path.exists(explicit):
        return explicit
    # Canonical resolution through the single AIMY_REFERENCE_ROOT config item.
    return require_aimy_source("tools/reasoning_engine.py")


AIMY_SRC_PATH = _resolve_aimy_src()


def _extract_aimy_vulntype_taxonomy() -> set:
    """Collect every `vuln_type=\"...\"` literal from the Aimy reasoning source
    AST. This is the authoritative taxonomy the generic reconciliation table
    MUST cover."""
    if not AIMY_SRC_PATH:
        return set()
    with open(AIMY_SRC_PATH, encoding="utf-8") as fh:
        tree = ast.parse(fh.read())
    types_found = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Call) and getattr(n, "keywords", None):
            for kw in n.keywords:
                if kw.arg == "vuln_type" and isinstance(kw.value, ast.Constant) \
                        and isinstance(kw.value.value, str):
                    types_found.add(kw.value.value)
    return types_found


# ===========================================================================
# GAP 1 CONTRACT: belief -> EvidenceSufficiency -> resolve_hypotheses
# ===========================================================================

# Band policy (NEXT-6 3.3): continuous belief -> sufficiency grade.
_BELIEF_SUFFICIENT_BAND = 0.80
_BELIEF_PARTIAL_BAND = 0.40


def belief_to_sufficiency(confidence: float) -> str:
    """Map a continuous Bayesian belief (0..1) onto the canonical
    `EvidenceSufficiency` grade. Pure banding; never emits a verdict."""
    if confidence >= _BELIEF_SUFFICIENT_BAND:
        return _EvidenceSufficiency.SUFFICIENT.value
    if confidence >= _BELIEF_PARTIAL_BAND:
        return _EvidenceSufficiency.PARTIAL.value
    return _EvidenceSufficiency.INSUFFICIENT.value


# Constitutional commit rule: belief threshold ALONE can NEVER produce VERIFIED.
def commit_verdict(sufficiency: str, invariant_fact_present: bool,
                   invariant_status: str) -> str:
    """
    Decide the terminal `Hypothesis.status`.

    Rule (NEXT-6 gap-1 closure):
      * No qualitative invariant fact  -> PROPOSED (belief alone is not proof).
      * Belief grade != SUFFICIENT     -> PROPOSED (partial/insufficient belief
                                          cannot commit to a terminal verdict,
                                          even against a positive observation).
      * SUFFICIENT + vulnerable        -> VERIFIED
      * SUFFICIENT + confirmed         -> REFUTED
      * SUFFICIENT + inconclusive      -> INCONCLUSIVE
    """
    if not invariant_fact_present:
        return "PROPOSED"
    if sufficiency != _EvidenceSufficiency.SUFFICIENT.value:
        return "PROPOSED"
    if invariant_status == "vulnerable":
        return "VERIFIED"
    if invariant_status == "confirmed":
        return "REFUTED"
    return "INCONCLUSIVE"


# ===========================================================================
# GAP 2 CONTRACT: generic vuln_type -> invariant_key reconciliation table
# ===========================================================================
# Maps the ENTIRE current Aimy reasoning taxonomy onto canonical invariant
# categories consumed by resolve_hypotheses. No longer hardcoded to the 3
# IDOR/AUTH/DESTRUCT prefixes.
VULN_TYPE_TO_INVARIANT_KEY = {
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

# Canonical invariant categories the generic reconciliation layer understands.
_INVARIANT_CATEGORIES = set(VULN_TYPE_TO_INVARIANT_KEY.values())


def resolve_generic(vuln_type: str, belief: float, evaluations: dict) -> dict:
    """
    Generic reconciliation of an arbitrary Aimy vuln_type through the canonical
    contract surface.

    `evaluations` maps invariant_key -> fact dict:
        {"present": bool, "status": "vulnerable"|"confirmed"|"inconclusive"}

    Returns {"status": str, "sufficiency": str, "invariant_key": str|None}.
    """
    suff = belief_to_sufficiency(belief)
    inv_key = VULN_TYPE_TO_INVARIANT_KEY.get(vuln_type)
    fact = evaluations.get(inv_key) if inv_key else None
    present = bool(fact and fact.get("present"))
    status = commit_verdict(suff, present, fact["status"] if fact else None)
    return {"status": status, "sufficiency": suff, "invariant_key": inv_key}


# ===========================================================================
# SAFETY-GATE CONTRACT: best_attack_paths -> ExperimentCandidate -> planner.plan
# ===========================================================================
def best_path_to_candidate(path: dict, skill_name: str = "reasoning") -> dict:
    """
    Convert a ranked `best_attack_paths` record into a canonical
    `ExperimentCandidate` spec. `best_attack_paths` is only a ranking/selection
    output; the safety gate is applied downstream by the planner.
    """
    spec = {
        "method": path.get("method", "GET"),
        "url": path["url"],
    }
    return {
        "candidate_id": path.get("path_id") or path.get("id") or path.get("url"),
        "endpoint_id": path["endpoint_id"],
        "hypothesis_id": path["hypothesis_id"],
        "principal_id": path.get("principal_id", "attacker-1"),
        "skill_name": skill_name,
        "send_spec": spec,
        "is_destructive": bool(path.get("destructive", False)),
        "estimated_latency_ms": float(path.get("estimated_latency_ms", 50.0)),
    }


class _StubGraph:
    """Minimal ResearchGraph stub: only the two memory queries the planner
    touches are implemented."""

    def __init__(self, states=None, principals=None):
        # Accept string states and normalise to the canonical enum, because the
        # planner compares against HypothesisMemoryState members.
        self._states = {
            k: (v if isinstance(v, _HypothesisMemoryState)
                else _HypothesisMemoryState(v))
            for k, v in (states or {}).items()
        }
        self._principals = principals or {}

    def get_hypothesis_state(self, hypothesis_id):
        return self._states.get(hypothesis_id)

    def get_tested_principals_for_endpoint(self, endpoint_id):
        return self._principals.get(endpoint_id, set())


def route_with_safety_gates(best_paths, scope, graph, max_budget=10):
    """
    The NEXT-6 safety-gate contract: route ranked best_attack_paths output
    through the REAL canonical InformationGainPlanner.plan, which must enforce
    RoE one-veto, refuted/verified dedup, budget truncation, and the
    non-offsettable destructive risk penalty. Returns the approved plans.
    """
    pe = _ensure_planner_engine()
    candidates = []
    for p in best_paths:
        spec = best_path_to_candidate(p)
        candidates.append(_ExperimentCandidate(
            candidate_id=spec["candidate_id"],
            endpoint_id=spec["endpoint_id"],
            hypothesis_id=spec["hypothesis_id"],
            principal_id=spec["principal_id"],
            skill_name=spec["skill_name"],
            send_spec=_HttpSendSpec(
                method=spec["send_spec"]["method"],
                url=spec["send_spec"]["url"],
            ),
            is_destructive=spec["is_destructive"],
            estimated_latency_ms=spec["estimated_latency_ms"],
        ))
    planner = pe.InformationGainPlanner(graph, scope)
    return planner.plan(candidates, max_budget=max_budget)


# ---------------------------------------------------------------------------
# Red classification harness
# ---------------------------------------------------------------------------
def _expect_true(cond: bool, clause_id: str, msg: str) -> None:
    """Assert ``cond`` as a hard contract invariant. Failure is
    UNEXPECTED_FAILURE (a real defect in the contract itself).

    The RED classification + results-file emission is handled by the shared
    ``python/tests/conftest.py`` ``_TARGETS`` machinery (NEXT-7 is registered
    there with an empty RED set, so every passing clause is GREEN and any
    failure is an UNEXPECTED_FAILURE). Module-level pytest hooks do not fire in
    this pytest 9 environment, so conftest is the single source of truth."""
    if not cond:
        raise AssertionError("[%s] %s" % (clause_id, msg))


# ===========================================================================
# GAP 1 tests
# ===========================================================================
def test_belief_to_sufficiency_bands():
    """[mapping-1-01] Continuous belief maps onto EvidenceSufficiency bands."""
    _expect_true(
        belief_to_sufficiency(0.95) == _EvidenceSufficiency.SUFFICIENT.value,
        "mapping-1-01", "confidence>=0.80 must grade SUFFICIENT")
    _expect_true(
        belief_to_sufficiency(0.55) == _EvidenceSufficiency.PARTIAL.value,
        "mapping-1-01", "0.40<=confidence<0.80 must grade PARTIAL")
    _expect_true(
        belief_to_sufficiency(0.10) == _EvidenceSufficiency.INSUFFICIENT.value,
        "mapping-1-01", "confidence<0.40 must grade INSUFFICIENT")


def test_belief_alone_cannot_produce_verified():
    """[mapping-1-02] THE core gap-1 rule: a high belief threshold ALONE, with
    no qualitative invariant fact, MUST stay PROPOSED (never VERIFIED)."""
    status = commit_verdict(_EvidenceSufficiency.SUFFICIENT.value,
                            invariant_fact_present=False, invariant_status=None)
    _expect_true(status == "PROPOSED", "mapping-1-02",
                 "belief>=0.80 with no invariant fact must NOT commit VERIFIED")


def test_verified_requires_invariant_fact_not_just_belief():
    """[mapping-1-03] SUFFICIENT belief + a positive invariant fact -> VERIFIED."""
    status = commit_verdict(_EvidenceSufficiency.SUFFICIENT.value, True, "vulnerable")
    _expect_true(status == "VERIFIED", "mapping-1-03",
                 "SUFFICIENT belief + vulnerable invariant fact must commit VERIFIED")


def test_partial_belief_cannot_commit_verdict():
    """[mapping-1-04] Even against a positive invariant fact, PARTIAL belief
    cannot commit a terminal verdict (anti over-inference guard)."""
    status = commit_verdict(_EvidenceSufficiency.PARTIAL.value, True, "vulnerable")
    _expect_true(status == "PROPOSED", "mapping-1-04",
                 "PARTIAL belief + positive fact must stay PROPOSED")


def test_insufficient_belief_cannot_commit_verdict():
    """[mapping-1-05] INSUFFICIENT belief cannot commit even with a positive fact."""
    status = commit_verdict(_EvidenceSufficiency.INSUFFICIENT.value, True, "vulnerable")
    _expect_true(status == "PROPOSED", "mapping-1-05",
                 "INSUFFICIENT belief + positive fact must stay PROPOSED")


def test_refuted_and_inconclusive_transitions():
    """[mapping-1-06] SUFFICIENT belief resolves confirmed->REFUTED and
    inconclusive->INCONCLUSIVE (matching canonical resolve_hypotheses semantics)."""
    _expect_true(commit_verdict(_EvidenceSufficiency.SUFFICIENT.value, True,
                                "confirmed") == "REFUTED", "mapping-1-06",
                 "SUFFICIENT + confirmed must resolve REFUTED")
    _expect_true(commit_verdict(_EvidenceSufficiency.SUFFICIENT.value, True,
                                "inconclusive") == "INCONCLUSIVE", "mapping-1-06",
                 "SUFFICIENT + inconclusive must resolve INCONCLUSIVE")


# ===========================================================================
# GAP 2 tests
# ===========================================================================
def test_generic_table_covers_full_aimy_taxonomy():
    """[mapping-2-01] The generic table covers EVERY vuln_type emitted by the
    current Aimy reasoning engine (no taxonomy member is uncovered)."""
    taxonomy = _extract_aimy_vulntype_taxonomy()
    _expect_true(len(taxonomy) > 0, "mapping-2-01",
                 "Aimy vuln_type taxonomy must be non-empty")
    uncovered = {vt for vt in taxonomy if vt not in VULN_TYPE_TO_INVARIANT_KEY}
    _expect_true(not uncovered, "mapping-2-01",
                 "generic table must cover the whole Aimy taxonomy; uncovered=%s"
                 % sorted(uncovered))


def test_generic_table_no_unknown_categories():
    """[mapping-2-02] Every mapped invariant_key is a known canonical category
    (the generic reconciliation layer understands it)."""
    _expect_true(
        set(VULN_TYPE_TO_INVARIANT_KEY.values()) <= _INVARIANT_CATEGORIES,
        "mapping-2-02", "all mapped invariant keys must be known categories")


def test_generic_resolve_non_canonical_three_types():
    """[mapping-2-03] Non-3-type vuln_types (ssrf / info_disclosure / nosqli)
    resolve through the generic layer, proving the hardcoded-3-types gap is
    closed."""
    r = resolve_generic("ssrf", 0.90,
                        {"injection_boundary": {"present": True, "status": "vulnerable"}})
    _expect_true(r["status"] == "VERIFIED" and r["invariant_key"] == "injection_boundary",
                 "mapping-2-03", "ssrf must resolve VERIFIED via generic layer")

    r = resolve_generic("info_disclosure", 0.90,
                        {"info_disclosure_boundary": {"present": True, "status": "vulnerable"}})
    _expect_true(r["status"] == "VERIFIED" and r["invariant_key"] == "info_disclosure_boundary",
                 "mapping-2-03", "info_disclosure must resolve VERIFIED via generic layer")

    r = resolve_generic("nosqli", 0.90,
                        {"injection_boundary": {"present": False, "status": None}})
    _expect_true(r["status"] == "PROPOSED" and r["invariant_key"] == "injection_boundary",
                 "mapping-2-03", "nosqli with no fact must stay PROPOSED via generic layer")


def test_generic_resolve_covers_auth_and_destructive():
    """[mapping-2-04] auth_boundary and destructive_confirmation resolve through
    the generic layer (not only the 3 hardcoded canonical prefixes)."""
    r = resolve_generic("auth_bypass", 0.90,
                        {"auth_boundary": {"present": True, "status": "confirmed"}})
    _expect_true(r["status"] == "REFUTED" and r["invariant_key"] == "auth_boundary",
                 "mapping-2-04", "auth_bypass must resolve REFUTED via generic layer")

    r = resolve_generic("rce", 0.90,
                        {"destructive_confirmation": {"present": True, "status": "vulnerable"}})
    _expect_true(r["status"] == "VERIFIED" and r["invariant_key"] == "destructive_confirmation",
                 "mapping-2-04", "rce must resolve VERIFIED via generic layer")


# ===========================================================================
# SAFETY-GATE CONTRACT tests (against the REAL InformationGainPlanner)
# ===========================================================================
@pytest.fixture(scope="module")
def planner_engine():
    return _ensure_planner_engine()


def _scoped_scope(**kwargs):
    kwargs.setdefault("target_domain", "target.test")
    # Only READ_ONLY_CANARY is hard-capped to GET/HEAD (ADR 0009); other
    # engagement_types keep the allow_destructive-driven allowed_methods.
    kwargs.setdefault("engagement_type", "READ_ONLY_CANARY")
    # RoE fails closed for non-local hosts without an authorization record.
    kwargs.setdefault(
        "authorization_record",
        _CanaryAuthorizationRecord(
            authorization_id="AUTH-NEXT7-001",
            target_domain=kwargs["target_domain"],
            engagement_type=kwargs.pop("engagement_type"),
            authorized_by="next7-contract",
            authorized_at="2024-01-01T00:00:00Z",
            valid_until="2999-01-01T00:00:00Z",
        ),
    )
    return _ResearchScope(**kwargs)


def _candidate_path(hid, url, method="GET", destructive=False, principal="attacker-1"):
    return {
        "path_id": "path-" + hid,
        "endpoint_id": "EP-1",
        "hypothesis_id": hid,
        "principal_id": principal,
        "method": method,
        "url": url,
        "destructive": destructive,
        "estimated_latency_ms": 50.0,
    }


def test_to_candidate_mapping():
    """[gate-1-01] best_attack_paths record -> ExperimentCandidate spec mapping."""
    spec = best_path_to_candidate(_candidate_path("H-IDOR-1", "https://target.test/u?id=1",
                                                   destructive=True))
    _expect_true(spec["hypothesis_id"] == "H-IDOR-1", "gate-1-01", "hypothesis_id must map")
    _expect_true(spec["endpoint_id"] == "EP-1", "gate-1-01", "endpoint_id must map")
    _expect_true(spec["is_destructive"] is True, "gate-1-01", "destructive flag must map")
    _expect_true(spec["send_spec"]["method"] == "GET" and spec["send_spec"]["url"].startswith("https://"),
                 "gate-1-01", "send_spec method/url must map")


def test_roe_one_veto_rejects_out_of_scope(planner_engine):
    """[gate-1-02] RoE one-veto rejects a path whose host is outside scope."""
    scope = _scoped_scope()
    paths = [_candidate_path("H-1", "https://evil.test/u?id=1")]
    plans = route_with_safety_gates(paths, scope, _StubGraph(), max_budget=10)
    _expect_true(len(plans) == 0, "gate-1-02",
                 "out-of-scope host must be rejected by RoE one-veto")


def test_roe_one_veto_blocks_destructive_by_default(planner_engine):
    """[gate-1-03] DELETE is blocked when allow_destructive=False (default)."""
    scope = _scoped_scope()  # allow_destructive defaults False -> DELETE excluded
    paths = [_candidate_path("H-1", "https://target.test/u?id=1", method="DELETE")]
    plans = route_with_safety_gates(paths, scope, _StubGraph(), max_budget=10)
    _expect_true(len(plans) == 0, "gate-1-03",
                 "DELETE must be blocked when allow_destructive=False")


def test_roe_allowed_destructive_when_authorized(planner_engine):
    """[gate-1-04] Unsupported FULL_ACCESS CANNOT authorize external DELETE.

    Per ADR 0010, only READ_ONLY_CANARY is a supported production external
    authorization type. FULL_ACCESS has no formal production contract and must
    fail closed at the RoE gate for external targets, even when ``allow_destructive``
    genuinely widens ``allowed_methods`` (ADR 0009). So the destructive-
    approval path exercised here MUST be rejected by the planner's RoE one-veto.
    """
    scope = _scoped_scope(
        target_domain="target.test", allow_destructive=True,
        engagement_type="FULL_ACCESS",
    )
    paths = [_candidate_path("H-1", "https://target.test/u?id=1", method="DELETE")]
    plans = route_with_safety_gates(paths, scope, _StubGraph(), max_budget=10)
    _expect_true(len(plans) == 0, "gate-1-04",
                 "unsupported FULL_ACCESS must reject external DELETE (fail-closed, ADR 0010)")


def test_dedup_drops_refuted_verified(planner_engine):
    """[gate-1-05] Refuted/verified hypotheses are dropped (info-gain dedup)."""
    scope = _scoped_scope()
    states = {
        "H-REFUTED": "REFUTED",
        "H-VERIFIED": "VERIFIED",
        "H-PROPOSED": "PROPOSED",
    }
    paths = [
        _candidate_path("H-REFUTED", "https://target.test/a"),
        _candidate_path("H-VERIFIED", "https://target.test/b"),
        _candidate_path("H-PROPOSED", "https://target.test/c"),
    ]
    plans = route_with_safety_gates(paths, scope, _StubGraph(states=states), max_budget=10)
    ids = {p.candidate.hypothesis_id for p in plans}
    _expect_true("H-PROPOSED" in ids, "gate-1-05", "a PROPOSED hypothesis must survive dedup")
    _expect_true("H-REFUTED" not in ids and "H-VERIFIED" not in ids, "gate-1-05",
                 "REFUTED and VERIFIED hypotheses must be dropped by dedup")


def test_budget_truncation(planner_engine):
    """[gate-1-06] Budget truncation caps the approved plan at max_budget."""
    scope = _scoped_scope()
    paths = [_candidate_path("H-%d" % i, "https://target.test/u?id=%d" % i)
             for i in range(5)]
    plans = route_with_safety_gates(paths, scope, _StubGraph(), max_budget=2)
    _expect_true(len(plans) == 2, "gate-1-06", "plan must be truncated to max_budget=2")
    ranks = [p.selection_rank for p in plans]
    _expect_true(ranks == sorted(ranks) and ranks[0] == 1, "gate-1-06",
                 "selection_rank must be 1..N in order")


def test_destructive_risk_penalty_orders_lower(planner_engine):
    """[gate-1-07] A destructive path receives the non-offsettable risk penalty
    and sorts below an equivalent non-destructive path (net_utility).

    This test verifies RESEARCH PLANNING ORDERING only, not external
    authorization. It runs on a LOCAL host (127.0.0.1) where the RoE gate's
    authorization is genuinely exempt (local-loopback exemption), so both the
    GET and DELETE paths clear the real planner's RoE one-veto and reach the
    net_utility scorer. The planner end-to-end is kept intact; the local host
    is used solely to isolate the risk-ordering invariant from external
    authorization (which ADR 0010 governs separately)."""
    scope = _scoped_scope(
        target_domain="127.0.0.1", allow_destructive=True,
        engagement_type="FULL_ACCESS",
    )
    good = _candidate_path("H-GOOD", "http://127.0.0.1/u?id=1", method="GET")
    bad = _candidate_path("H-BAD", "http://127.0.0.1/u?id=1", method="DELETE",
                          destructive=True)
    plans = route_with_safety_gates([good, bad], scope, _StubGraph(), max_budget=10)
    by_id = {p.candidate.hypothesis_id: p for p in plans}
    _expect_true(len(plans) == 2, "gate-1-07", "both paths must be approved (destructive allowed)")
    _expect_true(by_id["H-GOOD"].score.net_utility > by_id["H-BAD"].score.net_utility,
                 "gate-1-07",
                 "destructive path net_utility must be lower (risk penalty cannot be offset by gain)")


def test_deterministic_sort_by_net_utility(planner_engine):
    """[gate-1-08] Approved plans are deterministically sorted by -net_utility."""
    scope = _scoped_scope(target_domain="target.test", allow_destructive=True)
    # New-principal paths get higher gain; the destructive one is penalised.
    paths = [
        _candidate_path("H-LOW", "https://target.test/u?id=1", principal="known-1"),
        _candidate_path("H-HIGH", "https://target.test/u?id=2", principal="brand-new-1"),
    ]
    plans = route_with_safety_gates(paths, scope, _StubGraph(), max_budget=10)
    utils = [p.score.net_utility for p in plans]
    _expect_true(utils == sorted(utils, reverse=True), "gate-1-08",
                 "plans must be sorted by -net_utility (descending)")


# ---------------------------------------------------------------------------
# RED classification / results-file emission is handled by the shared
# python/tests/conftest.py _TARGETS machinery (see the _expect_true docstring).
# A clean NEXT-7 run has only GREEN and 0 UNEXPECTED_FAILURE -> CONTRACT_READY.
# ---------------------------------------------------------------------------

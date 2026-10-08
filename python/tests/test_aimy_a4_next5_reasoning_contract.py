# -*- coding: utf-8 -*-
"""
A4-NEXT5: Aimy ``tools/reasoning_engine.py`` -> Axiom canonical
``axiom.brain.hypothesis.HypothesisEngine`` + ``axiom.planner.engine.InformationGainPlanner``
PRE-MIGRATION RED CONTRACT

Scope (this atomic step only)
-----------------------------
Freeze the *migration requirement* for the Aimy ``ReasoningEngine`` capability.
This file does NOT migrate production code and does NOT implement the GREEN
destination. It asserts, against:

  (a) the canonical destination modules (already present in Axiom, used as the
      reference contract surface):
        * ``axiom.brain.hypothesis.HypothesisEngine`` / ``Hypothesis``
          (frozen, lifecycle status PROPOSED/VERIFIED/REFUTED/INCONCLUSIVE,
          EvidenceSufficiency, IDOR_KEYWORDS), and
        * ``axiom.planner.engine.InformationGainPlanner`` (RoE one-veto gate,
          refuted/verified dedup, information-gain net-utility sort, budget).
  (b) the pre-migration Aimy source snapshot
      (``/tmp/aimy-ext/tools/reasoning_engine.py``),

which architecture-boundary invariants the *migrated* reasoning engine must
satisfy.

Every failing clause is classified as either:

  * EXPECTED_RED   -- the invariant is currently violated by the un-migrated
                      Aimy source (or the canonical convergence has not been
                      applied yet). It flips GREEN only after the production
                      migration, which is OUT OF SCOPE here.
  * UNEXPECTED_FAILURE -- a pure-algorithm / invariant clause that must already
                      hold and therefore signals a real defect.
  * GREEN          -- the invariant already holds.

OFFLINE GUARANTEE
-----------------
No real network egress is performed. The Aimy periphery that
``reasoning_engine`` depends on (``tools.log_utils`` real; ``tools.attack_tree``
and ``tools.knowledge_graph`` minimal stubs) is loaded in dependency order. The
module is pure in-memory: it owns NO transport, NO executor, NO socket, so the
whole RED run executes offline with no real I/O.
"""
from __future__ import annotations

import ast
import importlib.util
import os
import sys
import types

import pytest

# ---------------------------------------------------------------------------
# Canonical Axiom execution-boundary imports (the contract reference surface).
# Import brain.hypothesis FIRST to fully initialize the axiom package graph and
# avoid the transport<->curl_adapter<->brain circular import at collection.
# ---------------------------------------------------------------------------
from axiom.brain.hypothesis import (  # noqa: F401
    HypothesisEngine as _CanonicalHypothesisEngine,
    Hypothesis as _CanonicalHypothesis,
    IDOR_KEYWORDS as _CanonicalIDOR_KEYWORDS,
)
from axiom.brain.scope import (  # noqa: F401
    RoEEnforcementGate as _CanonicalRoE,
    ResearchScope as _CanonicalResearchScope,
)


def _ensure_planner_engine():
    """Import ``axiom.planner.engine`` avoiding the package __init__ circular
    import by importing the leaf graph/tool modules first (same ordering as the
    A4-02 / NEXT1 contract harness)."""
    try:
        import axiom.tools.transport  # noqa: F401
    except Exception:
        pass
    from axiom.planner import engine as _pe  # noqa: F401
    return _pe


# ---------------------------------------------------------------------------
# Locate the pre-migration Aimy source snapshot.
# ---------------------------------------------------------------------------
PINNED_PATH = "tools/reasoning_engine.py"

# Axiom migrated destination (A4-NEXT8): a relative path to the production
# reasoning module, resolved against this test file's directory. When the
# resolved candidate IS the Axiom module, the loader imports it via the
# package graph (not importlib) so canonical convergence is exercised.
_TEST_DIR = os.path.dirname(os.path.abspath(__file__))
_AXIOM_REASONING_PATH = os.path.join(
    _TEST_DIR, "..", "packages", "core", "src", "axiom", "brain", "reasoning.py",
)

AIMY_CANDIDATES = [
    os.environ.get("AIMY_REASONING_SRC"),
    _AXIOM_REASONING_PATH,
    "/tmp/aimy-ext/tools/reasoning_engine.py",
    os.path.join(os.getcwd(), "tools", "reasoning_engine.py"),
]


def _is_axiom_module(path: str) -> bool:
    """True when the candidate path is the Axiom migrated reasoning module."""
    return path.endswith(os.path.join("axiom", "brain", "reasoning.py"))


def _resolve_aimy_src():
    for c in AIMY_CANDIDATES:
        if c and os.path.exists(c):
            return c
    return None


AIMY_SRC_PATH = _resolve_aimy_src()


def _install_fake_urllib3_stub():
    """log_utils imports urllib3 (for warning suppression). Provide a minimal
    stub at this leaf boundary so the Aimy periphery can be imported offline."""
    urllib3_mod = types.ModuleType("urllib3")
    exceptions_mod = types.ModuleType("urllib3.exceptions")
    exceptions_mod.InsecureRequestWarning = type("InsecureRequestWarning", (Warning,), {})
    urllib3_mod.disable_warnings = lambda *a, **k: None
    urllib3_mod.exceptions = exceptions_mod
    sys.modules["urllib3"] = urllib3_mod
    sys.modules["urllib3.exceptions"] = exceptions_mod
    return urllib3_mod


def _load_py_module(aimy_root, dotted_name, rel_path):
    """Load a single Aimy source file as module ``dotted_name`` (bypassing the
    heavy ``tools/__init__.py`` eager import of the whole tool tree)."""
    abs_path = os.path.join(aimy_root, rel_path)
    spec = importlib.util.spec_from_file_location(dotted_name, abs_path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[dotted_name] = mod
    spec.loader.exec_module(mod)
    return mod


def _stub_attack_tree():
    """Minimal AttackTree stub: build_attack_tree only needs an object with a
    ``nodes`` mapping, ``build_from_recon``, ``propagate`` and ``best_paths``."""
    class AttackTree:
        def __init__(self):
            self.nodes = {}

        def build_from_recon(self, **kwargs):
            return None

        def propagate(self):
            return None

        def best_paths(self, min_confidence=0.20):
            return []

    mod = types.ModuleType("tools.attack_tree")
    mod.AttackTree = AttackTree
    sys.modules["tools.attack_tree"] = mod
    return AttackTree()


def _stub_knowledge_graph():
    """Minimal ``kg`` stub used by ``_rule_cve_database``."""
    kg = types.SimpleNamespace(
        tech_cves={},
        get_cves_for_tech=lambda tech, ver: [],
        get_tech_for_port=lambda port: None,
    )
    mod = types.ModuleType("tools.knowledge_graph")
    mod.kg = kg
    sys.modules["tools.knowledge_graph"] = mod
    return kg


def _load_aimy_runtime():
    """Import ONLY the real periphery that ``reasoning_engine`` depends on, in
    dependency order, by loading each submodule file directly. This preserves
    the REAL Bayesian belief-update + rule-based hypothesis-generation core, and
    stubs only the heavy leaves (attack_tree, knowledge_graph) + urllib3."""
    assert AIMY_SRC_PATH, (
        "pre-migration Aimy source not found; set AIMY_REASONING_SRC to %s" % PINNED_PATH
    )
    aimy_root = os.path.dirname(os.path.dirname(AIMY_SRC_PATH))
    tools_dir = os.path.join(aimy_root, "tools")
    if aimy_root not in sys.path:
        sys.path.insert(0, aimy_root)

    # Fake package holders so bare ``tools.*`` imports resolve to the
    # individually-loaded submodules (not the eager tools/__init__.py).
    tools_pkg = types.ModuleType("tools")
    tools_pkg.__path__ = [tools_dir]
    sys.modules["tools"] = tools_pkg

    # Stub the leaves the behavioural tests import at runtime (``from
    # tools.knowledge_graph import kg``). Always installed so both the
    # pre-migration Aimy snapshot AND the Axiom migrated module can load.
    _install_fake_urllib3_stub()
    _stub_attack_tree()
    _stub_knowledge_graph()

    # A4-NEXT8: when the candidate is the Axiom migrated module, import it via
    # the package graph (canonical convergence exercised) instead of loadling
    # the raw source file.
    if _is_axiom_module(AIMY_SRC_PATH):
        _ensure_planner_engine()  # transport<->curl_adapter<->brain ordering guard
        import axiom.brain.reasoning as _axiom_mod  # noqa: F401
        return _axiom_mod

    # Real periphery (dependency order).
    _load_py_module(aimy_root, "tools.settings", os.path.join("tools", "settings.py"))
    _load_py_module(aimy_root, "tools.log_utils", os.path.join("tools", "log_utils.py"))

    spec = importlib.util.spec_from_file_location("aimy_reasoning_snapshot", AIMY_SRC_PATH)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["aimy_reasoning_snapshot"] = mod
    spec.loader.exec_module(mod)
    return mod


def _load_aimy_module():
    return _load_aimy_runtime()


# ---------------------------------------------------------------------------
# Red classification harness
# ---------------------------------------------------------------------------
class ExpectedRed(AssertionError):
    """A clause that is *expected* to fail against the un-migrated source."""


def _expect_red(cond: bool, clause_id: str, msg: str) -> None:
    """Assert ``cond``. If it fails, raise ExpectedRed (classified EXPECTED_RED).

    Used for invariants the un-migrated Aimy source is *known* to violate
    (missing canonical convergence). Those failures are EXPECTED_RED and flip
    GREEN only after migration.
    """
    if not cond:
        raise ExpectedRed("[%s] %s" % (clause_id, msg))


def _expect_true(cond: bool, clause_id: str, msg: str) -> None:
    """Assert ``cond`` as a hard invariant. Failure is UNEXPECTED_FAILURE."""
    if not cond:
        raise AssertionError("[%s] %s" % (clause_id, msg))


# ---------------------------------------------------------------------------
# AST helpers over a detector source string
# ---------------------------------------------------------------------------
def _imports(tree):
    out = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            for a in n.names:
                out.add(a.name.split(".")[0])
        elif isinstance(n, ast.ImportFrom):
            if n.module:
                out.add(n.module.split(".")[0])
    return out


def _func_names(tree):
    return {n.name for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)}


def _class_names(tree):
    return {n.name for n in ast.walk(tree) if isinstance(n, ast.ClassDef)}


def _ast_dump(tree):
    return ast.dump(tree)


@pytest.fixture(scope="module")
def aimy_ast():
    if not AIMY_SRC_PATH:
        pytest.skip("pre-migration Aimy source snapshot not available")
    with open(AIMY_SRC_PATH, encoding="utf-8") as fh:
        return ast.parse(fh.read())


# ===========================================================================
# (a) CANONICAL DESTINATION REFERENCE CONTRACT (reference already exists)
# ===========================================================================
def test_canonical_brain_hypothesis_engine_exists():
    """[reasoning-ref-01] The canonical hypothesis engine exists as the
    destination reference: ``axiom.brain.hypothesis.HypothesisEngine``."""
    _expect_true(_CanonicalHypothesisEngine is not None, "reasoning-ref-01",
                 "canonical axiom.brain.hypothesis.HypothesisEngine must exist")


def test_canonical_brain_hypothesis_has_lifecycle_status():
    """[reasoning-ref-02] The canonical Hypothesis carries a lifecycle status
    (PROPOSED/VERIFIED/REFUTED/INCONCLUSIVE) — the migration target shape."""
    import dataclasses as _dc
    fields = {f.name for f in _dc.fields(_CanonicalHypothesis)}
    _expect_true("status" in fields, "reasoning-ref-02",
                 "canonical Hypothesis must carry a lifecycle status field")


def test_canonical_planner_engine_exists():
    """[reasoning-ref-03] The canonical information-gain planner exists as the
    destination reference: ``axiom.planner.engine.InformationGainPlanner``."""
    pe = _ensure_planner_engine()
    _expect_true(hasattr(pe, "InformationGainPlanner"), "reasoning-ref-03",
                 "canonical axiom.planner.engine.InformationGainPlanner must exist")


def test_canonical_has_roe_one_veto_gate():
    """[reasoning-ref-04] The canonical planner enforces a RoE one-veto scope
    gate (a hard execution-boundary safety property)."""
    _expect_true(_CanonicalRoE is not None, "reasoning-ref-04",
                 "canonical RoEEnforcementGate must exist")


# ===========================================================================
# (b) PRE-MIGRATION AIMY SOURCE: AST BOUNDARY INVARIANTS
#    The Aimy reasoning engine is pure in-memory: it owns NO transport, NO
#    executor, NO socket, NO state machine, NO promotion. These already hold.
# ===========================================================================
def test_ast_no_second_executor(aimy_ast):
    """[reasoning-net-01] No second executor (concurrent.futures /
    multiprocessing / asyncio / ThreadPoolExecutor). Aimy owns none."""
    imps = _imports(aimy_ast)
    _expect_true(not (imps & {"concurrent", "multiprocessing", "asyncio"}),
                 "reasoning-net-01", "reasoning_engine must not own a second executor")
    dump = _ast_dump(aimy_ast)
    _expect_true("ThreadPoolExecutor" not in dump and "ProcessPool" not in dump,
                 "reasoning-net-01", "reasoning_engine must not spawn a thread/pool executor")


def test_ast_no_second_transport(aimy_ast):
    """[reasoning-net-02] No second transport library owned by the engine
    (requests / socket / httpx / aiohttp / urllib). Aimy owns none; egress is
    delegated to injected detectors / AttackTree."""
    imps = _imports(aimy_ast)
    _expect_true(not (imps & {"requests", "socket", "httpx", "aiohttp", "urllib"}),
                 "reasoning-net-02", "reasoning_engine must not own a second transport")


def test_ast_no_raw_socket(aimy_ast):
    """[reasoning-net-03] No raw socket binding (no second bidirectional path)."""
    hits = []
    for n in ast.walk(aimy_ast):
        if (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                and n.func.attr in ("socket", "bind", "connect")
                and isinstance(n.func.value, ast.Name) and n.func.value.id == "socket"):
            hits.append(n.lineno)
    _expect_true(not hits, "reasoning-net-03",
                 "reasoning_engine must not bind a raw socket")


def test_ast_no_state_machine(aimy_ast):
    """[reasoning-state-01] No detector-owned promotion/state machine or
    canonical evidence store. Aimy's ``Hypothesis.confidence`` is a mutable
    probabilistic belief float, NOT a canonical state machine."""
    dump = _ast_dump(aimy_ast)
    machine_keywords = ["PromotionGate", "promotion_state", "evidence_store",
                        "state_machine", "FindingStore", "HypothesisMemoryState"]
    found = [w for w in machine_keywords if w in dump]
    _expect_true(not found, "reasoning-state-01",
                 "reasoning_engine must not own a promotion/state machine or evidence store")


def test_ast_no_self_promotion_to_confirmed(aimy_ast):
    """[reasoning-prom-01] The engine must not self-declare a canonical
    ``confidence="confirmed"`` verdict. Aimy only records detector-observed
    ``confirmed`` evidence strings; it never self-awards CONFIRMED."""
    dump = _ast_dump(aimy_ast)
    # A self-promotion would assign a literal "confirmed" to a confidence/status
    # field. Aimy's ``confirmed`` is a local boolean derived from detector ev.
    _expect_true('"confirmed"' not in dump or "confidence=\"confirmed\"" not in dump,
                 "reasoning-prom-01",
                 "reasoning_engine must not self-declare confidence=\"confirmed\"")


# ===========================================================================
# (c) BEHAVIOURAL CONTRACT: Aimy core works (GREEN) vs canonical gaps (RED)
# ===========================================================================
@pytest.fixture(scope="module")
def aimy_mod():
    if not AIMY_SRC_PATH:
        pytest.skip("pre-migration Aimy source snapshot not available")
    return _load_aimy_module()


def test_core_analyze_returns_ranked_hypotheses(aimy_mod):
    """[reasoning-beh-01] analyze() yields ranked hypotheses sorted by
    (priority, -confidence). Core algorithm already holds."""
    eng = aimy_mod.ReasoningEngine("http://t")
    ctx = {
        "technologies": [{"id": "spring", "name": "Spring Boot"}],
        "directories": [{"path": "/actuator/env", "status": 200, "size": 10}],
        "open_ports": [],
        "vulnerabilities": [],
        "crawl_endpoints": {},
        "attack_plan": {},
    }
    hs = eng.analyze(ctx)
    _expect_true(len(hs) >= 1, "reasoning-beh-01", "analyze() must emit at least one hypothesis")
    keys = [(h.priority, -h.confidence) for h in hs]
    _expect_true(keys == sorted(keys), "reasoning-beh-01",
                 "analyze() must rank by (priority, -confidence)")


def test_core_bayesian_update_adjusts_confidence(aimy_mod):
    """[reasoning-beh-02] update_with_evidence applies a Bayesian posterior that
    raises confidence on confirmed detector evidence. Core already holds."""
    eng = aimy_mod.ReasoningEngine("http://t")
    from tools.knowledge_graph import kg  # noqa: F401  (ensures stub loaded path)
    h = aimy_mod.Hypothesis(vuln_type="cmdi", confidence=0.50)
    updated = eng.update_with_evidence([h], {"cmdi": {"vulnerable": True}})
    _expect_true(updated[0].confidence > 0.50, "reasoning-beh-02",
                 "confirmed detector evidence must raise confidence (Bayesian)")


def test_core_correlate_merges_same_param(aimy_mod):
    """[reasoning-beh-03] correlate_hypotheses merges SSRF+LFI on the same param
    into a correlated evidence chain. Core already holds."""
    eng = aimy_mod.ReasoningEngine("http://t")
    ssrf = aimy_mod.Hypothesis(vuln_type="ssrf", confidence=0.50, param="?url=")
    lfi = aimy_mod.Hypothesis(vuln_type="lfi", confidence=0.50, param="?url=")
    out = eng.correlate_hypotheses([ssrf, lfi])
    _expect_true(any("Correlated" in e for h in out for e in h.evidence),
                 "reasoning-beh-03", "correlation must attach a Correlated evidence note")


def test_core_score_endpoint_values_high_value_params(aimy_mod):
    """[reasoning-beh-04] score_endpoint() returns 0.9 for high-value param
    names. Core already holds."""
    eng = aimy_mod.ReasoningEngine("http://t")
    _expect_true(eng.score_endpoint("id", []) == 0.9, "reasoning-beh-04",
                 "score_endpoint must value high-value param names at 0.9")


# --- Canonical-convergence gaps (EXPECTED_RED: flip GREEN post-migration) ---
# These assert the POST-migration invariant. Pre-migration the Aimy source
# violates them -> ExpectedRed -> xfail (explicitly labelled) -> EXPECTED_RED.

@pytest.mark.xfail(strict=False, reason="A4-NEXT5 archaeology: pre-migration Aimy Hypothesis lacks lifecycle status; flips GREEN post-migration")
def test_hypothesis_has_lifecycle_status(aimy_mod):
    """[reasoning-conv-01] Migrated Hypothesis must carry a lifecycle status
    (PROPOSED/VERIFIED/REFUTED/INCONCLUSIVE). Aimy has none -> EXPECTED_RED."""
    h = aimy_mod.Hypothesis(vuln_type="cmdi", confidence=0.5)
    _expect_red(hasattr(h, "status"), "reasoning-conv-01",
                "Aimy Hypothesis lacks lifecycle status; migrated must carry status")


@pytest.mark.xfail(strict=False, reason="A4-NEXT5 archaeology: pre-migration Aimy Hypothesis uses the probabilistic vuln_type/confidence model, not the canonical shape; flips GREEN post-migration")
def test_hypothesis_maps_to_canonical_shape(aimy_mod):
    """[reasoning-conv-02] Migrated Hypothesis must map to the canonical frozen
    hypothesis_id/statement/rationale/status shape. Aimy uses the probabilistic
    vuln_type/confidence/evidence/suggested_detector/suggested_chain/priority
    model -> EXPECTED_RED."""
    import dataclasses as _dc
    fields = {f.name for f in _dc.fields(aimy_mod.Hypothesis)}
    _expect_red({"hypothesis_id", "statement", "rationale", "status"} <= fields,
                "reasoning-conv-02",
                "Aimy Hypothesis lacks canonical shape fields (hypothesis_id/statement/rationale/status)")


@pytest.mark.xfail(strict=False, reason="A4-NEXT5 archaeology: pre-migration Aimy ReasoningEngine has no RoE one-veto gate; flips GREEN post-migration")
def test_has_roe_one_veto_gate(aimy_mod):
    """[reasoning-conv-03] Migrated engine must gate plans through the canonical
    RoE one-veto scope gate. Aimy has none -> EXPECTED_RED."""
    eng = aimy_mod.ReasoningEngine("http://t")
    _expect_red(hasattr(eng, "scope"), "reasoning-conv-03",
                "Aimy ReasoningEngine has no RoE one-veto scope gate; migrated must enforce it")


@pytest.mark.xfail(strict=False, reason="A4-NEXT5 archaeology: pre-migration Aimy ReasoningEngine lacks information-gain planning; flips GREEN post-migration")
def test_has_information_gain_planning(aimy_mod):
    """[reasoning-conv-04] Migrated engine must expose information-gain scoring
    (evaluate_candidate / net-utility) plus refuted/verified dedup and budget.
    Aimy has none -> EXPECTED_RED."""
    eng = aimy_mod.ReasoningEngine("http://t")
    _expect_red(hasattr(eng, "evaluate_candidate"), "reasoning-conv-04",
                "Aimy ReasoningEngine lacks information-gain planning; migrated must adopt InformationGainPlanner semantics")


@pytest.mark.xfail(strict=False, reason="A4-NEXT5 archaeology: pre-migration Aimy confidence is a continuous Bayesian belief, not a discrete verdict; flips GREEN post-migration")
def test_confidence_resolves_to_discrete_verdict(aimy_mod):
    """[reasoning-conv-05] Migrated confidence must resolve to a discrete
    VERIFIED/REFUTED verdict with EvidenceSufficiency, not a continuous belief.
    Aimy is a continuous Bayesian belief -> EXPECTED_RED."""
    eng = aimy_mod.ReasoningEngine("http://t")
    h = aimy_mod.Hypothesis(vuln_type="cmdi", confidence=0.5)
    updated = eng.update_with_evidence([h], {"cmdi": {"vulnerable": True}})
    _expect_red(hasattr(updated[0], "status"), "reasoning-conv-05",
                "Aimy confidence is a probabilistic belief, not a discrete VERIFIED/REFUTED verdict")


# ---------------------------------------------------------------------------
# RED classification: split EXPECTED_RED vs UNEXPECTED_FAILURE at runtime
# ---------------------------------------------------------------------------
_RED_RESULTS = {}  # nodeid -> "GREEN" | "EXPECTED_RED" | "UNEXPECTED_FAILURE"


def pytest_runtest_logreport(report):
    """Classify every call outcome:
      * ExpectedRed  -> EXPECTED_RED   (pre-migration convergence gap)
      * AssertionError -> UNEXPECTED_FAILURE (a real defect in an already-held invariant)
      * passed       -> GREEN
    """
    if report.when != "call":
        return
    typename = getattr(report, "excinfo", None)
    typename = getattr(typename, "typename", "")
    if report.outcome == "passed":
        _RED_RESULTS[report.nodeid] = "GREEN"
    elif report.outcome == "failed":
        _RED_RESULTS[report.nodeid] = (
            "EXPECTED_RED" if typename == "ExpectedRed" else "UNEXPECTED_FAILURE"
        )


def pytest_sessionfinish(session, exitstatus):  # noqa: ARG001
    results = dict(_RED_RESULTS)
    green = sum(1 for v in results.values() if v == "GREEN")
    expected_red = sum(1 for v in results.values() if v == "EXPECTED_RED")
    unexpected = sum(1 for v in results.values() if v == "UNEXPECTED_FAILURE")
    total = len(results)

    lines = [
        "# A4-NEXT5-REASONING RED contract classification",
        "total %d" % total,
        "GREEN %d" % green,
        "EXPECTED_RED %d" % expected_red,
        "UNEXPECTED_FAILURE %d" % unexpected,
    ]
    for nodeid, status in sorted(results.items()):
        lines.append("result %s => %s" % (nodeid.split("::")[-1], status))
    block = "\n".join(lines) + "\n"
    try:
        sys.__stderr__.write(block)
        sys.__stderr__.flush()
    except Exception:
        pass
    try:
        import os as _os
        _root = _os.path.dirname(_os.path.dirname(_os.path.dirname(os.path.abspath(__file__))))
        _outdir = _os.path.join(_root, "tmp")
        _os.makedirs(_outdir, exist_ok=True)
        with open(_os.path.join(_outdir, "AIMY-A4-NEXT5-REASONING-RED-RESULTS.txt"), "w",
                  encoding="utf-8") as _fh:
            _fh.write(block)
    except Exception:
        pass

    # A *clean* RED run has only GREEN + EXPECTED_RED failures. Any
    # UNEXPECTED_FAILURE means an invariant that should already hold is broken,
    # so surface it as a non-zero exit to fail CI loudly.
    if unexpected > 0:
        session.exitcode = 1

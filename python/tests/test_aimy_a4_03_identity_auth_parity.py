# -*- coding: utf-8 -*-
"""
A4-03 differential parity harness for the identity / auth research-logic
migration: `tools.auth_state_machine` -> `axiom.oracle.auth_replay`.

Two-phase design (mirrors test_aimy_a4_02_parity.py):

  RED  -- lock the Aimy *reference* behavior on a fixed set of deterministic
          offline fixtures (authenticated / unauthenticated / same-principal /
          different-principal / missing-identity / invalid-identity / boundary /
          each differential signal).
  PARITY -- strict structural equality on the SAME fixtures between the Aimy
            reference and the Axiom migrated module.

Aimy reference is loaded via importlib from a fixed temp checkout
(``AIMY_REF_PATH``, default /tmp/aimy-ext) so the heavy ``tools`` package is
never imported. The only stub is ``tools.log_utils`` (stdlib logging wrapper).
No network / subprocess / browser / unseeded randomness anywhere: every request
goes through a deterministic in-memory ``FakeSession`` that returns a pre-baked
(status, body) pair. The migrated Axiom module performs NO direct I/O -- it only
talks to the injected ``sess``.
"""
import importlib.util
import logging
import os
import sys
import types

import pytest

from aimy_ref_loader import aimy_source_path, resolve_aimy_root

AIMY_REF_PATH = resolve_aimy_root()

if not os.path.isdir(AIMY_REF_PATH):
    raise FileNotFoundError(
        "Aimy reference source root not found: %s\n"
        "Set the environment variable AIMY_REFERENCE_ROOT to the locked Aimy "
        "checkout root (e.g. /home/zhz/sources/aimy-skill)."
        % AIMY_REF_PATH
    )

# ---------------------------------------------------------------------------
# Aimy reference loader (isolated, offline)
# ---------------------------------------------------------------------------
def _ensure_stubs():
    if _ensure_stubs.done:  # type: ignore[attr-defined]
        return
    _ensure_stubs.done = True  # type: ignore[attr-defined]

    if "tools.log_utils" not in sys.modules:
        lu = types.ModuleType("tools.log_utils")
        lu.get_logger = lambda name: logging.getLogger(name)
        sys.modules["tools.log_utils"] = lu


_ensure_stubs.done = False  # type: ignore[attr-defined]


def _load_aimy_auth_state_machine():
    path = aimy_source_path("tools/auth_state_machine.py")
    if not os.path.isfile(path):
        return None
    _ensure_stubs()
    modname = "aimy_ref_auth_state_machine"
    sys.modules.pop(modname, None)
    spec = importlib.util.spec_from_file_location(modname, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[modname] = mod
    spec.loader.exec_module(mod)
    return mod


aimy_asm = _load_aimy_auth_state_machine()

try:
    from axiom.oracle.auth_replay import (
        AuthStateMachine as ax_AuthStateMachine,
        auth_replay as ax_auth_replay,
    )
    AXIOM_AVAILABLE = True
except Exception:  # pragma: no cover - migration not yet applied
    ax_AuthStateMachine = None
    ax_auth_replay = None
    AXIOM_AVAILABLE = False


# ---------------------------------------------------------------------------
# Deterministic in-memory transport (FakeSession)
# ---------------------------------------------------------------------------
class FakeResp:
    def __init__(self, status, text, url="", headers=None):
        self.status_code = status
        self.text = text
        self.url = url
        self.headers = headers or {"Content-Type": "text/html"}
        self.content = text.encode("utf-8")


class FakeSession:
    """Returns a pre-baked (status, body) for the given url.

    ``responses`` maps url -> (status, body). A role's identity is fully
    described by which responses its session returns.
    """

    def __init__(self, responses):
        self.responses = responses
        self.calls = []

    def request(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        status, body = self.responses.get(url, (0, ""))
        return FakeResp(status, body, url=url)


class ExplodingSession:
    """Simulates a transport error on request()."""

    def request(self, method, url, **kwargs):
        raise RuntimeError("connection reset by peer")


# ---------------------------------------------------------------------------
# Fixtures. Each entry: (name, roles, url, method, expected_aimy_result)
# roles: [{"label", "rank", "sess"}]; rank 0 = anonymous.
# ---------------------------------------------------------------------------
def _role(label, rank, responses):
    return {"label": label, "rank": rank, "sess": FakeSession(responses)}


FIXTURES = [
    # --- authz_inversion: lower role allowed, highest role denied ---
    {
        "name": "authz_inversion",
        "url": "/api/admin",
        "method": "GET",
        "roles": [
            _role("anon", 0, {"/api/admin": (200, "public-data")}),
            _role("user", 1, {"/api/admin": (403, "Forbidden")}),
            _role("admin", 2, {"/api/admin": (403, "Forbidden")}),
        ],
    },
    # --- privilege_gap: lower role identical body to highest ---
    {
        "name": "privilege_gap",
        "url": "/api/secret",
        "method": "GET",
        "roles": [
            _role("anon", 0, {"/api/secret": (200, "shared-secret-body")}),
            _role("admin", 2, {"/api/secret": (200, "shared-secret-body")}),
        ],
    },
    # --- bola: two distinct identities, same rank, identical data ---
    {
        "name": "bola",
        "url": "/api/orders/42",
        "method": "GET",
        "roles": [
            _role("alice", 1, {"/api/orders/42": (200, "ORDER-42-BODY")}),
            _role("bob", 1, {"/api/orders/42": (200, "ORDER-42-BODY")}),
            _role("admin", 3, {"/api/orders/42": (200, "ADMIN-BODY")}),
        ],
    },
    # --- clean: requires auth, distinct bodies, no gaps ---
    {
        "name": "clean_no_gap",
        "url": "/api/profile",
        "method": "GET",
        "roles": [
            _role("anon", 0, {"/api/profile": (401, "Unauthorized")}),
            _role("user", 1, {"/api/profile": (200, "USER-PROFILE")}),
            _role("admin", 3, {"/api/profile": (200, "ADMIN-PROFILE")}),
        ],
    },
    # --- bola negative: same rank, different identities, different data ---
    {
        "name": "bola_negative",
        "url": "/api/doc",
        "method": "GET",
        "roles": [
            _role("alice", 1, {"/api/doc": (200, "ALICE-BODY")}),
            _role("bob", 1, {"/api/doc": (200, "BOB-BODY")}),
            _role("admin", 3, {"/api/doc": (200, "ADMIN-BODY")}),
        ],
    },
    # --- missing identity: roles without label key (defaults to "?") ---
    {
        "name": "missing_identity",
        "url": "/api/admin",
        "method": "GET",
        "roles": [
            {"rank": 0, "sess": FakeSession({"/api/admin": (200, "anondata")})},
            {"rank": 2, "sess": FakeSession({"/api/admin": (403, "Forbidden")})},
        ],
    },
    # --- invalid identity: missing rank key defaults to 0 (anonymous) ---
    {
        "name": "invalid_identity",
        "url": "/api/shared",
        "method": "GET",
        "roles": [
            {"label": "x", "sess": FakeSession({"/api/shared": (200, "SAME")})},
            {"label": "y", "rank": 0, "sess": FakeSession({"/api/shared": (200, "SAME")})},
        ],
    },
    # --- boundary: single role, no comparisons possible ---
    {
        "name": "boundary_single_role",
        "url": "/api/only",
        "method": "GET",
        "roles": [
            _role("admin", 5, {"/api/only": (200, "ADMIN-ONLY")}),
        ],
    },
    # --- boundary: 302 login redirect must be treated as denial (no false pos) ---
    {
        "name": "boundary_login_redirect",
        "url": "/api/admin",
        "method": "GET",
        "roles": [
            _role("anon", 0, {"/api/admin": (302, "", "https://idp.example/login?next=/api/admin")}),
            _role("admin", 2, {"/api/admin": (200, "ADMIN-BODY")}),
        ],
    },
    # --- anon_access only: anonymous reaches an authenticated resource ---
    {
        "name": "anon_access",
        "url": "/api/pub-secret",
        "method": "GET",
        "roles": [
            _role("anon", 0, {"/api/pub-secret": (200, "PUBLIC-SECRET")}),
            _role("admin", 2, {"/api/pub-secret": (200, "ADMIN-DATA")}),
        ],
    },
    # --- error path: one session raises, must not crash ---
    {
        "name": "error_path",
        "url": "/api/flaky",
        "method": "GET",
        "roles": [
            {"label": "anon", "rank": 0, "sess": ExplodingSession()},
            _role("admin", 2, {"/api/flaky": (200, "ADMIN-BODY")}),
        ],
    },
    # --- body-marker denial: 200 but 'please login' body must count as denied ---
    {
        "name": "body_marker_denial",
        "url": "/api/admin",
        "method": "GET",
        "roles": [
            _role("anon", 0, {"/api/admin": (200, "Please login to continue")}),
            _role("admin", 2, {"/api/admin": (200, "ADMIN-BODY")}),
        ],
    },
]


def _run(auth_cls, url, method, roles):
    machine = auth_cls(roles, timeout=10.0)
    return machine.replay(url, method=method, roles=roles)


# ---------------------------------------------------------------------------
# RED: lock Aimy reference behavior (skip if reference unavailable)
# ---------------------------------------------------------------------------
@pytest.mark.skipif(aimy_asm is None, reason="Aimy reference checkout not available")
@pytest.mark.parametrize("fx", FIXTURES, ids=[f["name"] for f in FIXTURES])
def test_red_aimy_reference(fx):
    result = _run(aimy_asm.AuthStateMachine, fx["url"], fx["method"], fx["roles"])
    # Known-good invariants locked from the Aimy reference.
    ftype = [f["type"] for f in result["findings"]]
    if fx["name"] == "authz_inversion":
        # only rank0 anon is allowed+lower than denied rank2 admin; rank1 user is denied
        assert ftype == ["authz_inversion"]
        assert result["findings"][0]["label"] == "anon"
        assert result["vulnerable"] is True
        assert result["findings"][0]["severity"] == "high"
    elif fx["name"] == "privilege_gap":
        assert "privilege_gap" in ftype
        assert "anon_access" in ftype
        assert result["vulnerable"] is True
    elif fx["name"] == "bola":
        assert ftype == ["bola"]
        assert result["findings"][0]["label"] == "alice,bob"
        assert result["vulnerable"] is True
    elif fx["name"] == "clean_no_gap":
        assert result["findings"] == []
        assert result["vulnerable"] is False
    elif fx["name"] == "bola_negative":
        assert result["findings"] == []
        assert result["vulnerable"] is False
    elif fx["name"] == "missing_identity":
        # label key is *omitted* -> defaults to "?"
        assert ftype == ["authz_inversion"]
        assert result["findings"][0]["label"] == "?"
    elif fx["name"] == "invalid_identity":
        # rank key is *omitted* for x -> defaults to 0 (anonymous, same rank as y)
        assert ftype == ["bola"]
        assert result["findings"][0]["label"] == "x,y"
    elif fx["name"] == "boundary_single_role":
        assert result["findings"] == []
        assert result["vulnerable"] is False
    elif fx["name"] == "boundary_login_redirect":
        assert result["findings"] == []
        assert result["vulnerable"] is False
    elif fx["name"] == "anon_access":
        assert ftype == ["anon_access"]
        assert result["findings"][0]["severity"] == "low"
        assert result["vulnerable"] is False
    elif fx["name"] == "error_path":
        assert result["findings"] == []
        assert result["vulnerable"] is False
        # error surfaced in the role row, not a crash
        anon_row = [r for r in result["roles"] if r["label"] == "anon"][0]
        assert anon_row["status"] == 0
        assert anon_row["error"]
    elif fx["name"] == "body_marker_denial":
        assert result["findings"] == []
        assert result["vulnerable"] is False
    else:  # pragma: no cover
        raise AssertionError("uncovered fixture " + fx["name"])


# ---------------------------------------------------------------------------
# PARITY: Aimy reference == Axiom migrated on the SAME fixtures
# ---------------------------------------------------------------------------
@pytest.mark.skipif(not AXIOM_AVAILABLE, reason="Axiom module not migrated yet")
@pytest.mark.parametrize("fx", FIXTURES, ids=[f["name"] for f in FIXTURES])
def test_parity_structural_equality(fx):
    assert aimy_asm is not None
    aimy_result = _run(aimy_asm.AuthStateMachine, fx["url"], fx["method"], fx["roles"])
    ax_result = _run(ax_AuthStateMachine, fx["url"], fx["method"], fx["roles"])
    assert ax_result == aimy_result, (
        "parity mismatch on %s\naimy=%r\naxiom=%r"
        % (fx["name"], aimy_result, ax_result)
    )


@pytest.mark.skipif(not AXIOM_AVAILABLE, reason="Axiom module not migrated yet")
def test_parity_public_function():
    assert aimy_asm is not None
    fx = FIXTURES[0]
    aimy_out = aimy_asm.auth_replay([{"url": fx["url"], "method": fx["method"]}], fx["roles"], timeout=10.0)
    ax_out = ax_auth_replay([{"url": fx["url"], "method": fx["method"]}], fx["roles"], timeout=10.0)
    assert ax_out == aimy_out


@pytest.mark.skipif(not AXIOM_AVAILABLE, reason="Axiom module not migrated yet")
def test_parity_batch():
    assert aimy_asm is not None
    points = [{"url": f["url"], "method": f["method"]} for f in FIXTURES[:4]]
    aimy_out = aimy_asm.auth_replay(points, FIXTURES[0]["roles"], timeout=10.0)
    ax_out = ax_auth_replay(points, FIXTURES[0]["roles"], timeout=10.0)
    assert ax_out == aimy_out
    assert ax_out["points_replayed"] == aimy_out["points_replayed"]
    assert ax_out["vulnerable"] == aimy_out["vulnerable"]


@pytest.mark.skipif(not AXIOM_AVAILABLE, reason="Axiom module not migrated yet")
def test_no_second_transport_no_direct_io():
    """The migrated module must not import requests / open sockets itself; all
    requests flow through the injected sess (single physical egress)."""
    import axiom.oracle.auth_replay as m
    src = __import__("inspect", fromlist=["auth_replay"]).getsource(m)
    assert "import requests" not in src
    assert "socket" not in src.split("def _fetch")[0]
    # every injected FakeSession records exactly one call per replay
    sess = FIXTURES[0]["roles"][0]["sess"]
    sess.calls.clear()
    _run(ax_AuthStateMachine, FIXTURES[0]["url"], FIXTURES[0]["method"], FIXTURES[0]["roles"])
    assert len(sess.calls) == 1

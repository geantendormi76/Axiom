# -*- coding: utf-8 -*-
"""
A4-04 differential parity harness for the JWT / token reasoning migration:
`tools.jwt_detector` -> `axiom.oracle.detectors.jwt_detector`.

Two-phase design (mirrors test_aimy_a4_03_identity_auth_parity.py):

  RED  -- lock the Aimy *reference* behavior on a fixed set of deterministic
          offline fixtures (header/payload decode, alg:none generation,
          weak-secret HMAC, high-priv token discovery, clean page).
  PARITY -- strict structural equality on the SAME fixtures between the Aimy
            reference and the Axiom migrated module.

Aimy reference is loaded via importlib from a fixed temp checkout
(``AIMY_REF_PATH``, default /tmp/aimy-ext) so the heavy ``tools`` package is
never imported. The only stubs are ``tools.log_utils`` and ``tools.settings``.
No network / subprocess / browser / unseeded randomness anywhere: every request
goes through a deterministic in-memory ``FakeSession`` that returns a pre-baked
(status, body) pair. The migrated Axiom module performs NO direct I/O -- it only
talks to the injected ``sess``.
"""
import base64
import hashlib
import hmac
import importlib.util
import json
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

    if "tools.settings" not in sys.modules:
        st = types.ModuleType("tools.settings")
        s = types.SimpleNamespace(verify_ssl=False)
        st.settings = s
        sys.modules["tools.settings"] = st

    # Aimy tools.jwt_detector imports ``requests`` at module top (used only for
    # ``requests.Session()`` inside check()). Stub it so the reference can be
    # imported offline without a real transport.
    if "requests" not in sys.modules:
        rq = types.ModuleType("requests")

        class _StubSession:
            verify = False

            def get(self, url, headers=None, timeout=None, **kw):
                raise RuntimeError("stub requests.Session (offline reference)")

            def post(self, url, data=None, timeout=None, **kw):
                raise RuntimeError("stub requests.Session (offline reference)")

        rq.Session = _StubSession
        sys.modules["requests"] = rq


_ensure_stubs.done = False  # type: ignore[attr-defined]


def _load_aimy_jwt_detector():
    path = aimy_source_path("tools/jwt_detector.py")
    if not os.path.isfile(path):
        return None
    _ensure_stubs()
    modname = "aimy_ref_jwt_detector"
    sys.modules.pop(modname, None)
    spec = importlib.util.spec_from_file_location(modname, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[modname] = mod
    spec.loader.exec_module(mod)
    return mod


aimy_jwt = _load_aimy_jwt_detector()

try:
    from axiom.oracle.detectors.jwt_detector import (  # noqa: F401
        check as ax_check,
        decode_jwt_header as ax_decode_jwt_header,
        decode_jwt_payload as ax_decode_jwt_payload,
        check_jwt_none as ax_check_jwt_none,
        check_jwt_weak_secret as ax_check_jwt_weak_secret,
    )
    AXIOM_AVAILABLE = True
except Exception:  # pragma: no cover - migration not yet applied
    ax_check = None
    ax_decode_jwt_header = None
    ax_decode_jwt_payload = None
    ax_check_jwt_none = None
    ax_check_jwt_weak_secret = None
    AXIOM_AVAILABLE = False


# ---------------------------------------------------------------------------
# Helpers to build deterministic JWTs (mirrors Aimy's base64url + HMAC layout)
# ---------------------------------------------------------------------------
def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def make_token(header: dict, payload: dict, secret: str = None, alg: str = None) -> str:
    h = dict(header)
    if alg is not None:
        h["alg"] = alg
    hb = _b64u(json.dumps(h, separators=(",", ":")).encode())
    pb = _b64u(json.dumps(payload, separators=(",", ":")).encode())
    token = "%s.%s." % (hb, pb)
    if secret is not None:
        msg = ("%s.%s" % (hb, pb)).encode()
        sig = base64.urlsafe_b64encode(
            hmac.new(secret.encode(), msg, hashlib.sha256).digest()
        ).decode().rstrip("=")
        token += sig
    else:
        token += "SIG"
    return token


# ---------------------------------------------------------------------------
# Deterministic in-memory transport (FakeSession)
# ---------------------------------------------------------------------------
class FakeResp:
    def __init__(self, status, text, headers=None):
        self.status_code = status
        self.text = text
        self.headers = headers or {}

    def items(self):
        return self.headers.items()

    def get(self, key, default=""):
        return self.headers.get(key, default)


class FakeSession:
    """Returns a pre-baked (status, body, headers) for any GET."""

    def __init__(self, text, status=200, headers=None):
        self.text = text
        self.status = status
        self.headers = headers or {}
        self.calls = []

    def get(self, url, headers=None, timeout=None):
        self.calls.append((url, headers))
        return FakeResp(self.status, self.text, self.headers)


# ---------------------------------------------------------------------------
# Fixtures (name -> FakeSession payload + expected Aimy finding signature)
# ---------------------------------------------------------------------------
ADMIN_PLD = {"sub": "admin-001", "role": "admin", "name": "alice"}
ALGNONE_HDR = {"alg": "none", "typ": "JWT"}
HS256_HDR = {"alg": "HS256", "typ": "JWT"}

FIXTURES = [
    {
        "name": "high_priv_body",
        "sess": FakeSession("access_token=" + make_token(HS256_HDR, ADMIN_PLD, secret="secret")),
        "expect_findings": ["high-privilege token found in page body"],
    },
    {
        "name": "weak_secret_body",
        "sess": FakeSession("t=" + make_token(HS256_HDR, {"sub": "u1", "role": "user"}, secret="changeme")),
        "expect_findings": ["weak secret: changeme"],
    },
    {
        "name": "algnone_header_body",
        "sess": FakeSession(
            "x=" + make_token(ALGNONE_HDR, {"sub": "admin", "role": "admin"}, secret="secret"),
            headers={"X-Jwt": "Bearer " + make_token(ALGNONE_HDR, {"sub": "admin", "role": "admin"}, secret="secret")},
        ),
        "expect_findings": ["alg:none token header detected in page body"],
    },
    {
        "name": "clean_body",
        "sess": FakeSession("no jwt tokens present here"),
        "expect_findings": [],
    },
]


# ---------------------------------------------------------------------------
# RED: lock Aimy reference behavior on the pure (network-free) reasoning logic
# ---------------------------------------------------------------------------
@pytest.mark.skipif(aimy_jwt is None, reason="Aimy reference checkout not available")
def test_red_decode_payload():
    tok = make_token(HS256_HDR, ADMIN_PLD)
    assert aimy_jwt.decode_jwt_payload(tok) == ADMIN_PLD
    assert aimy_jwt.decode_jwt_payload("not-a-jwt") is None
    assert aimy_jwt.decode_jwt_payload("a.b") is None


@pytest.mark.skipif(aimy_jwt is None, reason="Aimy reference checkout not available")
def test_red_decode_header():
    tok = make_token(HS256_HDR, ADMIN_PLD)
    assert aimy_jwt.decode_jwt_header(tok)["alg"] == "HS256"
    assert aimy_jwt.decode_jwt_header(tok)["typ"] == "JWT"


@pytest.mark.skipif(aimy_jwt is None, reason="Aimy reference checkout not available")
def test_red_weak_secret_found_and_absent():
    weak = make_token(HS256_HDR, {"sub": "u"}, secret="secret")
    res = aimy_jwt.check_jwt_weak_secret(weak)
    assert res["vulnerable"] is True
    assert res["found_secret"] == "secret"

    # signature produced with a different secret must NOT match the wordlist
    other = make_token(HS256_HDR, {"sub": "u"}, secret="ultrasecret-xyz-not-in-list")
    # wordlist default does not contain 'ultrasecret-xyz-not-in-list'
    res2 = aimy_jwt.check_jwt_weak_secret(other)
    assert res2["vulnerable"] is False
    assert res2["found_secret"] is None


@pytest.mark.skipif(aimy_jwt is None, reason="Aimy reference checkout not available")
def test_red_algnone_generation_structure():
    # freeze Aimy wall-clock for a deterministic offline assertion
    old = aimy_jwt._time.time
    aimy_jwt._time.time = lambda: 1_700_000_000.0
    try:
        res = aimy_jwt.check_jwt_none(None)
    finally:
        aimy_jwt._time.time = old
    # Aimy's no-network branch returns the generated token WITHOUT a "vulnerable"
    # key (a documented quirk we lock here).
    assert "vulnerable" not in res
    assert res["header"]["alg"] == "none"
    assert res["header"]["typ"] == "JWT"
    assert res["payload"]["role"] == "admin"
    # generated token must be decodable and round-trip the header/payload
    tok = res["token"]
    assert aimy_jwt.decode_jwt_header(tok)["alg"] == "none"
    assert aimy_jwt.decode_jwt_payload(tok)["role"] == "admin"


@pytest.mark.skipif(aimy_jwt is None, reason="Aimy reference checkout not available")
def test_red_algnone_network_accept():
    fs = FakeSession("ok", status=200)
    res = aimy_jwt.check_jwt_none(fs, "http://example.test/login")
    assert res["vulnerable"] is True
    assert res["type"] == "alg_none"


@pytest.mark.skipif(aimy_jwt is None, reason="Aimy reference checkout not available")
@pytest.mark.parametrize("fx", FIXTURES, ids=[f["name"] for f in FIXTURES])
def test_red_check_aimy_reference(fx):
    res = aimy_jwt.check("http://example.test/login", sess=fx["sess"])
    for needle in fx["expect_findings"]:
        assert needle in res["findings"], (
            "Aimy reference missing %r in %r" % (needle, res["findings"])
        )


# ---------------------------------------------------------------------------
# RED (hard): the migrated Axiom module must exist and behave correctly.
# No skipif -- this test ERRORS (RED) before migration, passes (GREEN) after.
# ---------------------------------------------------------------------------
def test_red_axiom_module_importable_and_behaves():
    from axiom.oracle.detectors.jwt_detector import check as ax_check_local

    fx = FIXTURES[0]
    res = ax_check_local("http://example.test/login", sess=fx["sess"])
    assert "high-privilege token found in page body" in res["findings"]


# ---------------------------------------------------------------------------
# PARITY: Aimy reference == Axiom migrated on the SAME fixtures
# ---------------------------------------------------------------------------
@pytest.mark.skipif(not AXIOM_AVAILABLE, reason="Axiom module not migrated yet")
def test_parity_decode_payload():
    tok = make_token(HS256_HDR, ADMIN_PLD)
    assert ax_decode_jwt_payload(tok) == aimy_jwt.decode_jwt_payload(tok)
    assert ax_decode_jwt_payload("garbage") == aimy_jwt.decode_jwt_payload("garbage")


@pytest.mark.skipif(not AXIOM_AVAILABLE, reason="Axiom module not migrated yet")
def test_parity_decode_header():
    tok = make_token(HS256_HDR, ADMIN_PLD)
    assert ax_decode_jwt_header(tok) == aimy_jwt.decode_jwt_header(tok)


@pytest.mark.skipif(not AXIOM_AVAILABLE, reason="Axiom module not migrated yet")
def test_parity_weak_secret():
    weak = make_token(HS256_HDR, {"sub": "u"}, secret="secret")
    assert ax_check_jwt_weak_secret(weak) == aimy_jwt.check_jwt_weak_secret(weak)
    # unknown secret -> no match in both
    other = make_token(HS256_HDR, {"sub": "u"}, secret="ultrasecret-xyz-not-in-list")
    assert ax_check_jwt_weak_secret(other) == aimy_jwt.check_jwt_weak_secret(other)


@pytest.mark.skipif(not AXIOM_AVAILABLE, reason="Axiom module not migrated yet")
def test_parity_algnone_generation_structure():
    # freeze Aimy wall-clock so the time-dependent iat / token match Axiom's
    # deterministic _Clock.now exactly (strict structural equality).
    old = aimy_jwt._time.time
    aimy_jwt._time.time = lambda: 1_700_000_000.0
    try:
        ref = aimy_jwt.check_jwt_none(None)
    finally:
        aimy_jwt._time.time = old
    ax = ax_check_jwt_none(None)
    assert ax == ref


@pytest.mark.skipif(not AXIOM_AVAILABLE, reason="Axiom module not migrated yet")
def test_parity_algnone_network_accept():
    fs = FakeSession("ok", status=200)
    ax = ax_check_jwt_none(fs, "http://example.test/login")
    ref = aimy_jwt.check_jwt_none(fs, "http://example.test/login")
    assert ax == ref


@pytest.mark.skipif(not AXIOM_AVAILABLE, reason="Axiom module not migrated yet")
@pytest.mark.parametrize("fx", FIXTURES, ids=[f["name"] for f in FIXTURES])
def test_parity_check_structural_equality(fx):
    assert aimy_jwt is not None
    ax_res = ax_check("http://example.test/login", sess=fx["sess"])
    ref_res = aimy_jwt.check("http://example.test/login", sess=fx["sess"])
    assert ax_res == ref_res, (
        "parity mismatch on %s\naimy=%r\naxiom=%r" % (fx["name"], ref_res, ax_res)
    )


@pytest.mark.skipif(not AXIOM_AVAILABLE, reason="Axiom module not migrated yet")
def test_parity_clean_page_only_algnone_signal():
    # clean body -> no token findings; the only signal is the alg:none probe
    fx = FIXTURES[3]
    ax_res = ax_check("http://example.test/login", sess=fx["sess"])
    ref_res = aimy_jwt.check("http://example.test/login", sess=fx["sess"])
    assert ax_res == ref_res
    # no high-priv / weak / algnone-header body findings on the clean page
    assert "high-privilege token found in page body" not in ax_res["findings"]
    assert "weak secret:" not in " ".join(ax_res["findings"])


@pytest.mark.skipif(not AXIOM_AVAILABLE, reason="Axiom module not migrated yet")
def test_no_second_transport_no_direct_io():
    """The migrated module must not import requests / open sockets itself; all
    requests flow through the injected sess (single physical egress)."""
    import ast
    import inspect

    import axiom.oracle.detectors.jwt_detector as m

    src = inspect.getsource(m)
    tree = ast.parse(src)
    top_level_imports = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top_level_imports.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                top_level_imports.add(node.module.split(".")[0])
    # the docstring mentions "import requests" in the adaptation notes; only real
    # import statements matter here.
    assert "requests" not in top_level_imports
    assert "socket" not in top_level_imports
    # the injected sess records the GETs per check() call. Aimy's check() issues
    # exactly two: one body scan + one alg-none probe. Axiom mirrors this on the
    # SAME injected transport (single physical egress), so the count matches.
    fx = FIXTURES[0]
    fx["sess"].calls.clear()
    ax_check("http://example.test/login", sess=fx["sess"])
    ax_calls = len(fx["sess"].calls)
    aimy_sess = FakeSession("access_token=" + make_token(HS256_HDR, ADMIN_PLD, secret="secret"))
    aimy_sess.calls.clear()
    aimy_jwt.check("http://example.test/login", sess=aimy_sess)
    assert ax_calls == len(aimy_sess.calls) == 2

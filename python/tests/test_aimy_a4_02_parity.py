# -*- coding: utf-8 -*-
"""
A4-02 differential parity harness for the second Aimy research-logic migration
batch: `tools.sql_injection` -> `axiom.oracle.detectors.sql_injection` and
`tools.xss_detector` -> `axiom.oracle.detectors.xss_detector`.

Two-phase design:
  RED  (lock Aimy original behavior)  -- asserts known-good values from the Aimy
        reference implementation loaded from an isolated temp checkout.
  PARITY (Aimy reference == Axiom migrated) -- strict structural equality on the
        SAME deterministic offline fixtures.

Aimy reference modules are loaded via importlib from a fixed temp checkout
(AIMY_REF_PATH, default /tmp/aimy-ext) so the heavy `tools`/`engine` packages
are never imported. All Aimy external deps are stubbed:
  * requests                 -> minimal stub (Session/Timeout)
  * tools.log_utils          -> stdlib logging wrapper
  * tools.http_client        -> real build_url
  * tools.response_profiler  -> real Aimy profiler
  * tools.html_context_parser-> real Aimy parser
  * tools.settings           -> minimal settings
  * tools.waf_bypass         -> no-op fingerprint
  * tools.payload_engine     -> DETERMINISTIC snapshot from /tmp/all_payloads.json
        (same seed snapshot that was inlined into the Axiom-owned
        `_sqli_payloads`/`_xss_payloads` catalogs, so the payload streams are
        byte-identical -> the differential comparison is exact).

No network / subprocess / browser / unseeded randomness anywhere.
The only injected transport is a deterministic in-memory FakeSession.
"""
import importlib.util
import json
import logging
import os
import random
import re
import sys
import types
import urllib.parse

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

PAYLOAD_SNAPSHOT = os.environ.get(
    "AIMY_PAYLOAD_SNAPSHOT", "/tmp/all_payloads.json"
)

random.seed(20261007)


# ---------------------------------------------------------------------------
# Aimy reference loader (isolated, offline)
# ---------------------------------------------------------------------------
def _ensure_stubs():
    if _ensure_stubs.done:  # type: ignore[attr-defined]
        return
    _ensure_stubs.done = True  # type: ignore[attr-defined]

    # requests stub
    if "requests" not in sys.modules:
        req = types.ModuleType("requests")

        class _Session:
            verify = True

        class _Timeout(Exception):
            pass

        req.Session = _Session
        req.Timeout = _Timeout
        sys.modules["requests"] = req

    # tools.log_utils
    if "tools.log_utils" not in sys.modules:
        lu = types.ModuleType("tools.log_utils")
        lu.get_logger = lambda name: logging.getLogger(name)
        sys.modules["tools.log_utils"] = lu

    # tools.http_client (real build_url)
    if "tools.http_client" not in sys.modules:
        hc = types.ModuleType("tools.http_client")

        def build_url(base_url, param, value):
            parsed = urllib.parse.urlparse(base_url)
            q = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
            q[param] = [value]
            nq = urllib.parse.urlencode(q, doseq=True)
            return urllib.parse.ParseResult(
                parsed.scheme, parsed.netloc, parsed.path, parsed.params, nq,
                parsed.fragment,
            ).geturl()

        hc.build_url = build_url
        sys.modules["tools.http_client"] = hc

    # tools.response_profiler (real Aimy)
    if "tools.response_profiler" not in sys.modules:
        rprof_path = os.path.join(AIMY_REF_PATH, "tools/response_profiler.py")
        spec = importlib.util.spec_from_file_location(
            "tools.response_profiler", rprof_path
        )
        rprof = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(rprof)
        sys.modules["tools.response_profiler"] = rprof

    # tools.settings
    if "tools.settings" not in sys.modules:
        st = types.ModuleType("tools.settings")

        class _S:
            verify_ssl = False
            oob_domain = ""
            oob_callback_url = ""

        st.settings = _S()
        sys.modules["tools.settings"] = st

    # tools.waf_bypass (no-op)
    if "tools.waf_bypass" not in sys.modules:
        wbf = types.ModuleType("tools.waf_bypass")
        wbf.fingerprint_waf = lambda *a, **k: {"name": None}
        sys.modules["tools.waf_bypass"] = wbf

    # tools.payload_engine (deterministic snapshot)
    if "tools.payload_engine" not in sys.modules:
        _pay = json.load(open(PAYLOAD_SNAPSHOT))
        pe = types.ModuleType("tools.payload_engine")

        def _err(ctx, waf_name=None):
            return list(_pay["err_" + ("string" if ctx == "string" else "numeric")])

        def _bool(ctx, waf_name=None):
            src = _pay["bool_" + ("string" if ctx == "string" else "numeric")]
            return [tuple(p) for p in src]

        def _time(waf_name=None):
            return list(_pay["time"])

        def _stacked(ctx, waf_name=None):
            return list(_pay["stacked_" + ("string" if ctx == "string" else "numeric")])

        def _for_dbms(group, key, dbms, context="all", waf_name=None, max_payloads=50):
            pats = list(_pay["for_dbms"].get(dbms, []))
            if max_payloads and len(pats) > max_payloads:
                pats = pats[:max_payloads]
            return [{"dbms": dbms, "payload": p} for p in pats]

        def _time_for(dbms, waf_name=None):
            return list(_pay["time_for"].get(dbms, []))

        def _generate(seed_group, seed_key, context="all", waf_name=None, max_payloads=50):
            if seed_group == "xss":
                fam = _pay.get("xss_" + seed_key, [])
                return [{"payload": p} for p in fam[:max_payloads]]
            return []

        pe.generate_sqli_error = _err
        pe.generate_sqli_boolean = _bool
        pe.generate_sqli_time = _time
        pe.generate_sqli_stacked = _stacked
        pe.generate_for_dbms = _for_dbms
        pe.generate_sqli_time_for = _time_for
        pe.generate = _generate
        sys.modules["tools.payload_engine"] = pe


_ensure_stubs.done = False  # type: ignore[attr-defined]


def _load_aimy(relpath: str):
    path = aimy_source_path(relpath)
    if not os.path.isfile(path):
        return None
    _ensure_stubs()
    modname = "aimy_ref_" + relpath.replace("/", "_")
    sys.modules.pop(modname, None)
    spec = importlib.util.spec_from_file_location(modname, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[modname] = mod
    spec.loader.exec_module(mod)
    return mod


aimy_sqli = _load_aimy("tools/sql_injection.py")
# html_context_parser must be importable as tools.html_context_parser for xss.
if aimy_sqli is not None:
    hcp_path = os.path.join(AIMY_REF_PATH, "tools/html_context_parser.py")
    if os.path.isfile(hcp_path):
        _ensure_stubs()
        spec = importlib.util.spec_from_file_location(
            "tools.html_context_parser", hcp_path
        )
        hcp = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(hcp)
        sys.modules["tools.html_context_parser"] = hcp
aimy_xss = _load_aimy("tools/xss_detector.py")

try:
    from axiom.oracle.detectors.sql_injection import check as ax_sqli_check
    from axiom.oracle.detectors.xss_detector import check as ax_xss_check
    AXIOM_AVAILABLE = True
except Exception:  # pragma: no cover - migration not yet applied
    ax_sqli_check = ax_xss_check = None
    AXIOM_AVAILABLE = False


# ---------------------------------------------------------------------------
# Deterministic in-memory transport (FakeSession + targets)
# ---------------------------------------------------------------------------
class FakeResp:
    def __init__(self, status, text, headers=None):
        self.status_code = status
        self.text = text
        self.headers = headers or {"Content-Type": "text/html"}


class FakeSess:
    def __init__(self, target):
        self.target = target

    def get(self, url, timeout=None):
        return self.target("GET", url, None)

    def post(self, url, data=None, timeout=None):
        return self.target("POST", url, data)


class ExceptionSess(FakeSess):
    def get(self, url, timeout=None):
        raise RuntimeError("simulated upstream failure")

    def post(self, url, data=None, timeout=None):
        raise RuntimeError("simulated upstream failure")


def _get_pl(url, param):
    return urllib.parse.unquote(
        urllib.parse.parse_qs(urllib.parse.urlparse(url).query).get(param, [""])[0]
    )


def _post_pl(data, param):
    return data.get(param, "") if data else ""


CLEAN = "<html><body>home page normal content</body></html>"
LONG = "<html><body>" + ("x" * 5000) + "</body></html>"
SHORT = "<html><body>short</body></html>"
ERRTEXT = "<html><body>you have an error in your sql syntax in the query</body></html>"


def _contains(substrs, pl):
    return any(s in pl for s in substrs)


def clean_target(method, url, data, param="id"):
    if method == "POST":
        _ = _post_pl(data, param)
    else:
        _ = _get_pl(url, param)
    return FakeResp(200, CLEAN)


def error_target(method, url, data, param="id"):
    pl = _post_pl(data, param) if method == "POST" else _get_pl(url, param)
    if _contains(["'", "or", "union", "1=1", "%27", "%2527"], pl):
        return FakeResp(200, ERRTEXT)
    return FakeResp(200, CLEAN)


def boolean_target(method, url, data, param="id"):
    pl = _post_pl(data, param) if method == "POST" else _get_pl(url, param)
    lp = pl.lower()
    if ("=1" in lp) or (">0" in lp):
        return FakeResp(200, LONG)
    if ("=2" in lp) or ("<0" in lp):
        return FakeResp(200, SHORT)
    return FakeResp(200, CLEAN)


def union_target(method, url, data, param="id"):
    pl = _post_pl(data, param) if method == "POST" else _get_pl(url, param)
    lp = pl.lower()
    if "order by" in lp:
        try:
            n = int(re.search(r"order\s+by\s+(\d+)", lp).group(1))
        except Exception:
            n = 99
        if n <= 4:
            return FakeResp(200, CLEAN)
        return FakeResp(500, "<html><body>different number of columns</body></html>")
    if "union select" in lp:
        markers = re.findall(r"'([^']*)'", pl)
        body = CLEAN[: -len("</body></html>")] + " | " + "|".join(markers) + "</body></html>"
        return FakeResp(200, body)
    return FakeResp(200, CLEAN)


def time_target(method, url, data, param="id"):
    pl = _post_pl(data, param) if method == "POST" else _get_pl(url, param)
    if _contains(["sleep(", "pg_sleep", "waitfor delay", "benchmark("], pl):
        import time as _t
        _t.sleep(2.5)
    return FakeResp(200, CLEAN)


def boundary_target(method, url, data, param="id"):
    pl = _post_pl(data, param) if method == "POST" else _get_pl(url, param)
    if pl == "\'	Or	1=1--	":
        return FakeResp(200, ERRTEXT)
    return FakeResp(200, CLEAN)


def ambiguous_target(method, url, data, param="id"):
    pl = _post_pl(data, param) if method == "POST" else _get_pl(url, param)
    if pl == "' AnD '1'='1":
        return FakeResp(200, LONG)
    if pl == "' AND '1'='2":
        return FakeResp(200, SHORT)
    return FakeResp(200, CLEAN)


def xss_clean_target(method, url, data, param="q"):
    if method == "POST":
        _ = data.get(param, "") if data else ""
    else:
        _ = _get_pl(url, param)
    return FakeResp(200, CLEAN)


def xss_reflect_target(method, url, data, param="q"):
    pl = data.get(param, "") if method == "POST" else _get_pl(url, param)
    if "XSS_TEST_" in pl:
        return FakeResp(200, "<html><body>search: " + pl + " results</body></html>")
    return FakeResp(200, CLEAN)


def xss_escaped_target(method, url, data, param="q"):
    pl = data.get(param, "") if method == "POST" else _get_pl(url, param)
    if "XSS_TEST_" in pl:
        esc = pl.replace("<", "&lt;").replace(">", "&gt;").replace("&", "&amp;")
        return FakeResp(200, "<html><body>search: " + esc + " results</body></html>")
    return FakeResp(200, CLEAN)


SQLI_FIXTURES = [
    ("negative", clean_target),
    ("positive_error", error_target),
    ("positive_boolean", boolean_target),
    ("positive_union", union_target),
    ("positive_time", time_target),
    ("boundary_error", boundary_target),
    ("ambiguous_boolean", ambiguous_target),
]

XSS_FIXTURES = [
    ("negative", xss_clean_target),
    ("reflected", xss_reflect_target),
    ("escaped", xss_escaped_target),
]


# ---------------------------------------------------------------------------
# Strict structural equality (one mismatch => STOP)
# ---------------------------------------------------------------------------
def _deep_eq(a, b, path=""):
    if isinstance(a, dict):
        if not isinstance(b, dict):
            return "type %s != %s at %s" % (type(b).__name__, "dict", path)
        if set(a) != set(b):
            return "keys differ at %s: aimy_only=%s ax_only=%s" % (
                path, sorted(set(a) - set(b)), sorted(set(b) - set(a)),
            )
        for k in a:
            r = _deep_eq(a[k], b[k], path + "." + str(k))
            if r:
                return r
        return None
    if isinstance(a, list):
        if not isinstance(b, list):
            return "type %s != %s at %s" % (type(b).__name__, "list", path)
        if len(a) != len(b):
            return "len differ at %s: %d != %d" % (path, len(a), len(b))
        for i, (x, y) in enumerate(zip(a, b)):
            r = _deep_eq(x, y, "%s[%d]" % (path, i))
            if r:
                return r
        return None
    if isinstance(a, float):
        if a != b:
            return "float differ at %s: %r != %r" % (path, a, b)
        return None
    if a != b:
        return "value differ at %s: %r != %r" % (path, a, b)
    return None


# ===========================================================================
# RED: lock Aimy original behavior (no Axiom dependency)
# ===========================================================================
@pytest.mark.skipif(aimy_sqli is None, reason="Aimy reference checkout not found")
class TestRedSqlInjection:
    def test_clean_is_not_vulnerable(self):
        r = aimy_sqli.check("http://x.com/?id=1", "id", sess=FakeSess(clean_target))
        assert r["vulnerable"] is False
        assert r["type"] is None

    def test_error_is_vulnerable_error_type(self):
        r = aimy_sqli.check("http://x.com/?id=1", "id", sess=FakeSess(error_target))
        assert r["vulnerable"] is True
        assert r["type"] == "error"

    def test_boolean_is_vulnerable(self):
        r = aimy_sqli.check("http://x.com/?id=1", "id", sess=FakeSess(boolean_target))
        assert r["vulnerable"] is True
        assert r["type"] == "boolean"

    def test_union_is_vulnerable(self):
        r = aimy_sqli.check("http://x.com/?id=1", "id", sess=FakeSess(union_target))
        assert r["vulnerable"] is True
        assert r["type"] == "union"

    def test_exception_is_not_vulnerable_and_no_crash(self):
        r = aimy_sqli.check("http://x.com/?id=1", "id", sess=ExceptionSess(clean_target))
        assert r["vulnerable"] is False


@pytest.mark.skipif(aimy_xss is None, reason="Aimy reference checkout not found")
class TestRedXss:
    def test_clean_is_not_vulnerable(self):
        r = aimy_xss.check("http://x.com/", "q", sess=FakeSess(xss_clean_target))
        assert r["vulnerable"] is False

    def test_reflected_is_vulnerable(self):
        r = aimy_xss.check("http://x.com/", "q", sess=FakeSess(xss_reflect_target))
        assert r["vulnerable"] is True
        assert r["type"] == "reflected_html"


# ===========================================================================
# PARITY: Axiom migrated == Aimy reference on identical fixtures
# ===========================================================================
@pytest.mark.skipif(not AXIOM_AVAILABLE, reason="Axiom modules not migrated yet")
class TestParitySqlInjection:
    def _run(self, target):
        ref = aimy_sqli.check(
            "http://x.com/?id=1", "id", sess=FakeSess(target), timeout=10.0
        )
        got = ax_sqli_check(
            "http://x.com/?id=1", "id", sess=FakeSess(target), timeout=10.0
        )
        return ref, got

    @pytest.mark.parametrize("name,target", SQLI_FIXTURES)
    def test_parity(self, name, target):
        ref, got = self._run(target)
        diff = _deep_eq(ref, got)
        assert diff is None, "SQLi parity mismatch on %s: %s" % (name, diff)

    def test_parity_exception(self):
        ref = aimy_sqli.check(
            "http://x.com/?id=1", "id", sess=ExceptionSess(clean_target), timeout=10.0
        )
        got = ax_sqli_check(
            "http://x.com/?id=1", "id", sess=ExceptionSess(clean_target), timeout=10.0
        )
        diff = _deep_eq(ref, got)
        assert diff is None, "SQLi exception parity mismatch: %s" % (diff,)


@pytest.mark.skipif(not AXIOM_AVAILABLE, reason="Axiom modules not migrated yet")
class TestParityXss:
    def _run(self, target):
        ref = aimy_xss.check(
            "http://x.com/", "q", sess=FakeSess(target), timeout=10.0
        )
        got = ax_xss_check(
            "http://x.com/", "q", sess=FakeSess(target), timeout=10.0
        )
        return ref, got

    @pytest.mark.parametrize("name,target", XSS_FIXTURES)
    def test_parity(self, name, target):
        ref, got = self._run(target)
        diff = _deep_eq(ref, got)
        assert diff is None, "XSS parity mismatch on %s: %s" % (name, diff)

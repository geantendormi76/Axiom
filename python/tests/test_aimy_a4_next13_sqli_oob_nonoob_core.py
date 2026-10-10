# -*- coding: utf-8 -*-
"""
A4-NEXT13: Aimy `tools/sqli_oob.py` 非 OOB 核心迁移边界 RED contract

在 NEXT-10 (REVIEW_REQUIRED) 之上，本文件对 **非 OOB 核心** 做收敛裁决：

  * 可迁移 (MIGRATABLE)：OOB_PAYLOADS 数据目录 + SQLi HTTP 检测逻辑
    (test_all / test_xp_cmdshell，经注入 sess 发 GET)。
  * 必须 DEFER：HTTPServer / UDP / threading / OOB callback / self-verdict。

对照现有 axiom 能力判断 EXISTING_AXIOM vs 真 gap：

  * EXISTING_AXIOM (复用，非 gap)：
      - axiom.tools.transport.HttpTransport            (单一注入出网边)
      - axiom.oracle.detectors.sql_injection.check     (A4-02 执行边界模板,
                                                        fail-closed _NoOpSession)
      - axiom.oracle.detectors._sqli_payloads           (payload 目录范式)
      - axiom.findings.models.FindingRecord             (canonical 证据记录)
      - axiom.verifier.fresh_verifier.IndependentVerifier  (独立 PoC 验证)
      - axiom.gates.verification.PromotionGate          (单一晋级边)
  * 真 gap (须先建基础设施 -> DEFER)：canonical 注入式 OOB transport
    (DNS/TCP/UDP 接收端)，OOB verdict 须绑定真实 callback 的不变量。

分类模型 (三类)：
  * GREEN        -- 非 OOB 核心边界已成立 (pre-migration 已满足)。
  * EXPECTED_RED -- 未迁移源违反、但属 adaptation (复用现有 axiom 能力即可)。
  * DEFERRED     -- 须等 canonical OOB transport 落地后才能满足的不变量。

OFFLINE GUARANTEE
-----------------
无真实出网；注入传输为 canonical HttpTransport 形态的内存 harness。Aimy
OOBListener 的 HTTPServer 在行为子句中不真实建 socket。生产代码未改动。
"""
from __future__ import annotations

import ast
import importlib.util
import os
import sys
import types

import pytest

from aimy_ref_loader import require_aimy_source

# 先导入已迁移的 canonical 检测器，初始化 axiom 图、避免循环导入。
from axiom.oracle.detectors.sql_injection import check as _sql_check_ref  # noqa: F401

from axiom.tools.transport import HttpTransport, TransportResponse  # noqa: F401
from axiom.tools.contracts import (  # noqa: F401
    ToolRequest, ToolResult, ToolType, HttpSendSpec,
)

AIMY_SRC_PATH = require_aimy_source("tools/sqli_oob.py")
AIMY_SHA256 = "430ac7cb3ff6615fbfdb2446fe33ebfec908e93b9848def8ab5b5c9cc1eae71a"


class ExpectedRed(AssertionError):
    """预期对未迁移源失败的 clause (adaptation)"""


class DeferredRed(AssertionError):
    """须等 canonical OOB transport 落定的 clause (DEFERRED)"""


def _expect_red(cond, clause_id, msg):
    if not cond:
        raise ExpectedRed("[%s] %s" % (clause_id, msg))


def _expect_deferred(cond, clause_id, msg):
    if not cond:
        raise DeferredRed("[%s] %s" % (clause_id, msg))


def _expect_true(cond, clause_id, msg):
    if not cond:
        raise AssertionError("[%s] %s" % (clause_id, msg))


# ---------------------------------------------------------------------------
# Offline harness (canonical HttpTransport 形态)
# ---------------------------------------------------------------------------
class _Resp:
    def __init__(self, status, text):
        self.status_code = status
        self.text = text
        self.headers = {"Content-Type": "text/html"}


class _FakeCanonicalSess:
    def __init__(self, target, call_log, oob_callbacks=None):
        self._target = target
        self._call_log = call_log
        self.verify = True
        self._oob_callbacks = oob_callbacks if oob_callbacks is not None else []

    def _send(self, method, url, payload_bytes=None):
        spec = HttpSendSpec(method=method, url=url, payload_bytes=payload_bytes)
        req = ToolRequest(tool_type=ToolType.CURL, spec=spec)
        self._call_log.append(req)
        resp = self._target(method, url, payload_bytes)
        return TransportResponse(
            status_code=resp.status_code, text=resp.text, headers=resp.headers,
            raw_bytes=resp.text.encode("utf-8"), content_hash="",
        )

    def get(self, url, timeout=None):
        return self._send("GET", url)

    def post(self, url, data=None, timeout=None):
        return self._send("POST", url, payload_bytes=(data or None))


def _clean_target(method, url, payload_bytes=None):
    return _Resp(200, "<html><body>oob probe page</body></html>")


def _load_aimy_sqli_oob():
    _ensure_aimy_periphery()
    spec = importlib.util.spec_from_file_location("aimy_sqli_oob_snapshot", AIMY_SRC_PATH)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["aimy_sqli_oob_snapshot"] = mod
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def aimy_mod():
    """Aimy sqli_oob 快照模块 (供需要未迁移源的行为子句使用)。"""
    return _load_aimy_sqli_oob()


def _ensure_aimy_periphery():
    if "tools.log_utils" not in sys.modules:
        m = types.ModuleType("tools.log_utils")
        m.get_logger = lambda name: types.SimpleNamespace(
            debug=lambda *a, **k: None, info=lambda *a, **k: None)
        sys.modules["tools.log_utils"] = m
    if "tools.settings" not in sys.modules:
        s = types.ModuleType("tools.settings")
        s.settings = types.SimpleNamespace(verify_ssl=False, mode="canary", timeout=10, threads=1)
        sys.modules["tools.settings"] = s
    if "requests" not in sys.modules:
        r = types.ModuleType("requests")

        class _Session:
            verify = True

            def get(self, *a, **k):
                return _Resp(200, "ok")

            def post(self, *a, **k):
                return _Resp(200, "ok")

        r.Session = _Session
        sys.modules["requests"] = r


_AST = None
try:
    _AST = ast.parse(open(AIMY_SRC_PATH).read())
except Exception:  # pragma: no cover
    _AST = ast.parse("")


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


def _has_import(tree, name):
    return name in _imports(tree) or (name.split(".")[0] in _imports(tree))


# ===========================================================================
# EXISTING_AXIOM 复用性 (复用现有能力 -> GREEN, 非 gap)
# ===========================================================================
def test_existing_axiom_httptransport_injectable():
    """[nonoob-core-existing-01] HttpTransport 存在且为单一注入出网边。"""
    _expect_true(
        hasattr(HttpTransport, "request"),
        "nonoob-core-existing-01",
        "HttpTransport.request 缺失 (注入出网边不存在)")


def test_existing_axiom_verifier_and_gate():
    """[nonoob-core-existing-02] IndependentVerifier + PromotionGate +
    FindingRecord + FreshSandboxVerifier 均已落地，非 OOB 核心可路由其判决。
    (IndependentVerifier/PromotionGate 在 axiom.gates.verification；
    FreshSandboxVerifier 在 axiom.verifier.fresh_verifier)"""
    from axiom.gates.verification import IndependentVerifier, PromotionGate  # noqa: F401
    from axiom.verifier.fresh_verifier import FreshSandboxVerifier  # noqa: F401
    from axiom.findings.models import FindingRecord  # noqa: F401
    _expect_true(hasattr(PromotionGate, "promote"), "nonoob-core-existing-02",
                 "PromotionGate.promote 缺失")
    _expect_true(hasattr(IndependentVerifier, "verify"), "nonoob-core-existing-02",
                 "IndependentVerifier.verify 缺失")
    _expect_true(hasattr(FreshSandboxVerifier, "verify_poc"), "nonoob-core-existing-02",
                 "FreshSandboxVerifier.verify_poc 缺失")


def test_existing_axiom_sql_injection_contract_template():
    """[nonoob-core-existing-03] sql_injection.check 提供 fail-closed 模板
    (_NoOpSession, 无 requests 裸用, 无 threading) 可被非 OOB 核心照搬。"""
    import axiom.oracle.detectors.sql_injection as si
    _expect_true(hasattr(si, "_NoOpSession"), "nonoob-core-existing-03",
                 "sql_injection fail-closed _NoOpSession 模板缺失")


# ===========================================================================
# MIGRATABLE: 非 OOB 核心边界 (pre-migration 已成立 -> GREEN)
# ===========================================================================
def test_nonoob_payload_catalog_is_pure_data():
    """[nonoob-core-migrate-01] OOB_PAYLOADS 为纯数据目录 (str->str 模板)，
    可迁移为确定性目录 (与 _sqli_payloads 同构)。"""
    mod = _load_aimy_sqli_oob()
    payloads = getattr(mod, "OOB_PAYLOADS", None)
    _expect_true(isinstance(payloads, dict) and payloads, "nonoob-core-migrate-01",
                 "OOB_PAYLOADS 非 dict 或为空")
    _expect_true(all(isinstance(k, str) and isinstance(v, str)
                     for k, v in payloads.items()), "nonoob-core-migrate-01",
                 "OOB_PAYLOADS 含非 str 项 (非纯数据)")


def test_nonoob_core_test_all_uses_injected_sess():
    """[nonoob-core-migrate-02] test_all 经注入 sess 发 egress (HttpTransport
    边)。未迁移源在注入 sess 时已满足 -> GREEN。"""
    mod = _load_aimy_sqli_oob()
    log = []
    sess = _FakeCanonicalSess(_clean_target, log)
    eng = mod.SQLiOOB(sess=sess, timeout=1.0)
    eng.test_all("http://t/", "id", "oob.local")
    _expect_true(len(log) > 0, "nonoob-core-migrate-02", "注入 sess 无 egress")


def test_nonoob_core_test_xp_cmdshell_uses_injected_sess():
    """[nonoob-core-migrate-03] test_xp_cmdshell 经注入 sess 发 egress。"""
    mod = _load_aimy_sqli_oob()
    log = []
    sess = _FakeCanonicalSess(_clean_target, log)
    eng = mod.SQLiOOB(sess=sess, timeout=1.0)
    eng.test_xp_cmdshell("http://t/", "id", "oob.local")
    _expect_true(len(log) > 0, "nonoob-core-migrate-03", "注入 sess 无 egress")


# ===========================================================================
# EXPECTED_RED: 未迁移源违反、但属 adaptation (复用现有 axiom 能力)
# ===========================================================================
@pytest.mark.xfail(reason="nonoob-core-adapt-01: un-migrated check(sess=None) materialises a real requests.Session()")
def test_nonoob_core_must_fail_closed_without_transport(aimy_mod, monkeypatch):
    """[nonoob-core-adapt-01] check(sess=None) 须 fail-closed 且不建 real
    requests.Session (照搬 sql_injection _NoOpSession 范式)。未迁移源会建 real
    Session -> EXPECTED_RED (adaptation, 复用现有 fail-closed 范式即可)。"""
    mod = aimy_mod
    created = {"count": 0}

    class _SpySession:
        def __init__(self, *a, **k):
            created["count"] += 1
        verify = True
        def get(self, *a, **k):
            return _Resp(200, "ok")

    orig = sys.modules["requests"].Session
    sys.modules["requests"].Session = _SpySession
    try:
        out = mod.check("http://t/", "id", "oob.local", sess=None, timeout=1.0)
    finally:
        sys.modules["requests"].Session = orig
    _expect_red(created["count"] == 0, "nonoob-core-adapt-01",
                "未迁移 check(sess=None) 建了 real requests.Session()")
    _expect_true(out is not None, "nonoob-core-adapt-01", "check(sess=None) 无返回")


@pytest.mark.xfail(reason="nonoob-core-adapt-02: un-migrated sqli_oob self-certifies (no PromotionGate/verifier)")
def test_nonoob_core_verdict_must_route_promotion_gate():
    """[nonoob-core-adapt-02] 非 OOB 核心判决须路由到 PromotionGate /
    IndependentVerifier (消除自我判决)。未迁移源无这些引用 -> EXPECTED_RED
    (adaptation, 复用现有 gate 即可)。"""
    src = open(AIMY_SRC_PATH).read()
    for token in ("PromotionGate", "IndependentVerifier", "evidence_store",
                  "finding_id", "Verdict"):
        # 健康态须引用这些 canonical token；未迁移源缺失 -> 自我判决缺陷
        # -> EXPECTED_RED (adaptation, 复用现有 gate 即可)。与 NEXT-10 同构。
        _expect_red(token in src, "nonoob-core-adapt-02",
                    "未迁移 sqli_oob 自我判决 (缺 %s)" % token)


# ===========================================================================
# DEFERRED: 须等 canonical OOB transport 落定的不变量
# ===========================================================================
@pytest.mark.xfail(reason="oob-defer-01: OOBListener owns second transport + daemon thread (needs canonical OOB transport)")
def test_defer_oob_listener_owns_second_transport_and_thread():
    """[oob-defer-01] OOBListener 自持 HTTPServer + daemon threading 线程 (第二
    传输 / 后台 fanout) -> 属 DEFER 边界 (axiom 无 canonical 注入式 OOB
    transport)。确认该边界存在即标 DEFERRED。"""
    # Aimy OOBListener 自持第二传输 + daemon 线程 (defer 边界)。
    owns_second_transport = _has_import(_AST, "http.server") and _has_import(
        _AST, "threading")
    _expect_true(owns_second_transport, "oob-defer-01",
                 "Aimy OOBListener 未自持 HTTPServer+threading (defer 边界缺失)")
    if owns_second_transport:
        # axiom 无 canonical 注入式 OOB transport -> 该边界须 defer。
        raise DeferredRed("[oob-defer-01] OOBListener 自持第二传输+daemon 线程, "
                          "须 defer 至 canonical OOB transport 落地")


@pytest.mark.xfail(reason="oob-defer-02: OOB verdict decoupled from real callback (needs canonical OOB transport)")
def test_defer_oob_verdict_requires_actual_callback():
    """[oob-defer-02] OOB vulnerable 判决须绑定真实 callback 到达。未迁移源在
    空 callback 存储下对任意 benign GET 即判 vulnerable=True -> 须等 canonical
    OOB transport 后才能满足 -> DEFERRED。"""
    mod = _load_aimy_sqli_oob()
    sess = _FakeCanonicalSess(_clean_target, [], oob_callbacks=[])
    eng = mod.SQLiOOB(sess=sess, timeout=1.0)
    eng.start_listener = lambda *a, **k: None
    eng.stop_listener = lambda *a, **k: None
    res = eng.test_all("http://t/", "id", "oob.local")
    # 未迁移 test_all 在空 callback 存储下对任意 benign GET 即判 vulnerable=True
    # -> 判决与 callback 解耦; 须等 canonical OOB transport 后才能满足真实
    # callback 不变量 -> 确认该解耦缺陷即标 DEFERRED。
    decoupled = res.get("vulnerable") is True
    _expect_true(decoupled, "oob-defer-02",
                 "未迁移 test_all 未解耦判决与 callback (defer 边界缺失)")
    if decoupled:
        raise DeferredRed("[oob-defer-02] OOB 判决与 callback 解耦, 须 defer "
                          "至 canonical OOB transport 落地")


# ===========================================================================
# Runner / 分类
# ===========================================================================
class _MonkeyPatch:
    def __init__(self):
        self._undo = []

    def setattr(self, target, name, value):
        self._undo.append((target, name, getattr(target, name, None)))
        setattr(target, name, value)

    def undo(self):
        for target, name, val in reversed(self._undo):
            setattr(target, name, val)
        self._undo.clear()


def _run_all():
    results = {}
    tests = [v for k, v in sorted(globals().items())
             if k.startswith("test_") and callable(v)]
    mp = _MonkeyPatch()
    sys.modules.setdefault("pytest", pytest)
    for t in tests:
        try:
            args = {}
            if "aimy_mod" in t.__code__.co_varnames:
                args["aimy_mod"] = _load_aimy_sqli_oob()
            if "monkeypatch" in t.__code__.co_varnames:
                args["monkeypatch"] = mp
            t(**args)
            results[t.__name__] = "GREEN"
        except ExpectedRed:
            results[t.__name__] = "EXPECTED_RED"
        except DeferredRed:
            results[t.__name__] = "DEFERRED"
        except Exception as e:  # pragma: no cover - defensive
            results[t.__name__] = "UNEXPECTED_FAILURE:%s" % e
        finally:
            mp.undo()
    return results


if __name__ == "__main__":
    import json
    res = _run_all()
    green = sum(1 for v in res.values() if v == "GREEN")
    ered = sum(1 for v in res.values() if v == "EXPECTED_RED")
    defer = sum(1 for v in res.values() if v == "DEFERRED")
    unf = sum(1 for v in res.values() if v.startswith("UNEXPECTED_FAILURE"))
    print(json.dumps(res, indent=2))
    print("total %d | GREEN %d | EXPECTED_RED %d | DEFERRED %d | UNEXPECTED_FAILURE %d"
          % (len(res), green, ered, defer, unf))
    # 裁决依据: 无 UNEXPECTED_FAILURE 即裁决成立 (GREEN/EXPECTED_RED/DEFERRED
    # 均为裁决预期态)。
    sys.exit(0 if unf == 0 else 1)

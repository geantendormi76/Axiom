# -*- coding: utf-8 -*-
"""
Axiom CORS Scanner (跨域资源共享配置缺陷检测算子)
Aimy ``tools.cors_scanner`` 的高保真迁移。纯 HTTP 检测逻辑，通过注入的
``sess`` (Axiom canonical HttpTransport) 完成物理出网。
模块内部不裸用 requests、不开 socket、不 spawn 进程、不拥有任何多线程或带外 (OOB) 依赖。
适配边界 (CONTRACTED_ADAPTATION):
  * requests.Session() fallback -> _NoOpSession (fail-closed)
  * tools.settings.settings.verify_ssl -> 移除 (Axiom 由统一策略管理)
  * tools.log_utils.get_logger -> axiom.utils.logging.get_logger
不变量: TEST_ORIGINS 语料 / ACAO 反射匹配 / ACAC 凭证反射 / OPTIONS 预检 / Vary 头检查全部保持与 Aimy 一致。
"""
from typing import Any, Dict, List, Optional
from axiom.utils.logging import get_logger

logger = get_logger("cors_scanner")


class _NoOpSession:
    """Minimal fail-closed placeholder when sess is None."""
    verify = False

    def get(self, url: str, **kwargs: Any) -> Any:
        raise RuntimeError("No transport injected; fail closed.")

    def options(self, url: str, **kwargs: Any) -> Any:
        raise RuntimeError("No transport injected; fail closed.")


TEST_ORIGINS = [
    "http://evil.com",
    "https://evil.com",
    "null",
    "http://evil.com.evil.com",
    "http://evilevil.com",
    "https://attacker.com",
    "http://evil.com:8080",
    "http://192.168.1.1",
    "http://127.0.0.1",
    "http://10.0.0.1",
    "http://172.16.0.1",
    "http://localhost",
    "http://evil.com/",
    "http://evil.com%2F",
    "https://evil.com.evil.com",
    "http://evil.co",
    "http://evil.com.evildomain.com",
    "http://test",
]


def check_single_origin(url: str, origin: str, sess: Any,
                        timeout: float = 10.0) -> Dict[str, Any]:
    finding: Dict[str, Any] = {"origin": origin, "acao": "", "credentialed": False}
    try:
        r = sess.get(url, headers={"Origin": origin}, timeout=timeout)
        acao = r.headers.get("Access-Control-Allow-Origin", "")
        acc = r.headers.get("Access-Control-Allow-Credentials", "")
        if acao == origin or acao == "*":
            finding["acao"] = acao
            finding["status"] = r.status_code
            if acc == "true":
                finding["credentialed"] = True
    except Exception as e:
        logger.debug("cors test %s: %s", origin[:20], e)
    return finding


def check_options_preflight(url: str, sess: Any,
                            timeout: float = 10.0) -> Dict[str, Any]:
    finding: Dict[str, Any] = {"method": "OPTIONS", "acao": "", "allow_methods": "", "expose_headers": ""}
    try:
        r = sess.options(url, timeout=timeout)
        finding["acao"] = r.headers.get("Access-Control-Allow-Origin", "")
        finding["allow_methods"] = r.headers.get("Access-Control-Allow-Methods", "")
        finding["expose_headers"] = r.headers.get("Access-Control-Expose-Headers", "")
    except Exception as e:
        logger.debug("cors options: %s", e)
    return finding


def check(url: str, param: Optional[str] = None, sess: Optional[Any] = None,
          timeout: float = 10.0) -> Dict[str, Any]:
    if sess is None:
        sess = _NoOpSession()
    result: Dict[str, Any] = {"vulnerable": False, "findings": [], "sensitive_headers_exposed": []}

    if not url.startswith("http"):
        url = "http://" + url

    for origin in TEST_ORIGINS:
        finding = check_single_origin(url, origin, sess, timeout)
        if finding.get("acao"):
            result["findings"].append(finding)
            result["vulnerable"] = True

    pref = check_options_preflight(url, sess, timeout)
    if pref.get("acao"):
        result["findings"].append(pref)

    sensitive_headers = {"access-control-expose-headers"}
    expose_headers = {h.lower() for h in pref.get("expose_headers", "").split(",") if h.strip()}
    if expose_headers & sensitive_headers:
        result["sensitive_headers_exposed"].append(pref["expose_headers"])

    try:
        r = sess.get(url, timeout=timeout)
        vary = r.headers.get("Vary", "")
        if vary and "origin" not in vary.lower():
            result["findings"].append({
                "note": "Vary header missing 'Origin' (caching risk)",
                "vary": vary
            })
    except Exception as e:
        logger.debug("cors vary check: %s", e)

    return result

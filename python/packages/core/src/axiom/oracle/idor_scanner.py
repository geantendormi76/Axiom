# -*- coding: utf-8 -*-
"""
Axiom IDOR Scanner (水平越权与未授权访问检测算子)
Aimy tools.idor_scanner 的高保真迁移。纯 HTTP 检测逻辑，通过注入的
sess_a / sess_b (Axiom canonical HttpTransport) 完成物理出网。
模块内部不裸用 requests、不开 socket、不 spawn 进程，零外部副作用。
适配边界 (CONTRACTED_ADAPTATION):
  * 剔除外部会话构造器与全局 Session 依赖
  * tools.log_utils.get_logger -> axiom.utils.logging.get_logger
  * 未注入会话时由 _NoOpSession 安全失败闭合 (fail-closed)
不变量: AUTH_REDIRECT_HINTS / _fill_template / _looks_like_data / check / check_unauthorized
全部保持与 Aimy 原版一致。
"""
import re
from typing import Any, Dict, Optional
from axiom.utils.logging import get_logger

logger = get_logger("idor_scanner")

AUTH_REDIRECT_HINTS = ["login", "signin", "auth", "redirect", "sso", "logout"]


class _NoOpSession:
    """Fail-closed transport placeholder when no session is injected."""
    verify = False

    def request(self, method: str, url: str, **kwargs: Any) -> Any:
        raise RuntimeError("No transport injected; fail closed.")

    def get(self, url: str, **kwargs: Any) -> Any:
        raise RuntimeError("No transport injected; fail closed.")

    def post(self, url: str, **kwargs: Any) -> Any:
        raise RuntimeError("No transport injected; fail closed.")


def _fill_template(tpl: str, value: str) -> str:
    """Replace {id}-style placeholder (or the last path segment / query value)."""
    if "{id}" in tpl or "{value}" in tpl:
        return tpl.replace("{id}", value).replace("{value}", value)
    if "id=" in tpl:
        return re.sub(r"id=[^&]*", "id=" + value, tpl)
    return tpl.rstrip("/") + "/" + value


def _looks_like_data(resp: Any) -> bool:
    """Response actually returns content (not an auth wall / empty / error)."""
    if resp is None:
        return False
    if getattr(resp, "status_code", 0) in (401, 403, 404, 410):
        return False
    if getattr(resp, "status_code", 0) >= 500:
        return False
    text = str(getattr(resp, "text", "") or "").strip().lower()
    if not text or len(text) < 8:
        return False
    if getattr(resp, "status_code", 0) in (301, 302, 303, 307, 308):
        loc = str((getattr(resp, "headers", {}) or {}).get("Location", "")).lower()
        if any(h in loc for h in AUTH_REDIRECT_HINTS):
            return False
        return True
    if any(h in text for h in ("login", "sign in", "please log in",
                               "unauthorized", "forbidden", "access denied")):
        return False
    if text in ("null", "[]", "{}", "false", "true", "ok", "success"):
        return False
    return True


def _request(sess: Any, url: str, method: str, json_body: Optional[dict],
             timeout: float) -> Optional[Any]:
    try:
        m = method.upper()
        if hasattr(sess, "request"):
            if json_body is not None:
                return sess.request(m, url, json=json_body, timeout=timeout)
            return sess.request(m, url, timeout=timeout)
        if m == "POST" and hasattr(sess, "post"):
            return sess.post(url, json=json_body, timeout=timeout)
        if hasattr(sess, "get"):
            return sess.get(url, timeout=timeout)
    except Exception as e:
        logger.debug("idor req %s: %s", url, e)
        return None
    return None


def check(url: str, param: str = "id", sess_a: Optional[Any] = None,
          sess_b: Optional[Any] = None,
          my_id: str = "", other_id: str = "",
          method: str = "GET", json_param: Optional[str] = None,
          timeout: float = 10.0) -> Dict[str, Any]:
    """Horizontal privilege escalation check."""
    if sess_a is None:
        sess_a = _NoOpSession()
    result: Dict[str, Any] = {"vulnerable": False, "type": "idor", "evidence": [],
                              "target_url": url, "param": param}

    if not my_id or not other_id:
        result["error"] = "my_id and other_id required (自己资源的 id 与目标用户的 id)"
        return result

    if json_param:
        own_url = other_url = url
        own_body = {json_param: my_id}
        other_body = {json_param: other_id}
    else:
        own_url = _fill_template(url, my_id)
        other_url = _fill_template(url, other_id)
        own_body = other_body = None

    # 1. Baseline: A accesses its own resource -> should return data
    r_own = _request(sess_a, own_url, method, own_body, timeout)
    if not _looks_like_data(r_own):
        result["evidence"].append("baseline own resource not accessible (status=%s)" % (
            getattr(r_own, "status_code", None)))
        return result

    # 2. A accesses B's resource (horizontal escalation)
    r_other = _request(sess_a, other_url, method, other_body, timeout)
    if not _looks_like_data(r_other):
        result["evidence"].append(
            "other resource blocked (status=%s) - no horizontal escalation" % (
                getattr(r_other, "status_code", None)))
        return result

    # 3. Distinguish "returns B's data" from "generic page"
    is_escalation = False
    if sess_b is not None:
        r_other_b = _request(sess_b, other_url, method, other_body, timeout)
        if _looks_like_data(r_other_b):
            same = (r_other_b.status_code == r_other.status_code and
                    abs(len(r_other_b.text) - len(r_other.text)) <= max(40, len(r_other.text) // 5))
            is_escalation = same
        else:
            is_escalation = False
    else:
        if len((r_other.text or "")) >= 20 and r_other.text != r_own.text:
            is_escalation = True

    if is_escalation:
        result["vulnerable"] = True
        result["evidence"].append(
            "IDOR: session A reads resource %s (id=%s) -> %d, len=%d (matches B's view)" % (
                other_url, other_id, r_other.status_code, len(r_other.text or "")))
        result["own_url"] = own_url
        result["other_url"] = other_url
        result["response_preview"] = (r_other.text or "")[:200]
    else:
        result["evidence"].append(
            "other resource returns data but differs from B's view - may be generic page, not IDOR")
    return result


def check_unauthorized(url: str, sess: Optional[Any] = None,
                       timeout: float = 10.0) -> Dict[str, Any]:
    """Unauthenticated access: no session -> protected resource still returns data."""
    if sess is None:
        sess = _NoOpSession()
    result: Dict[str, Any] = {"vulnerable": False, "type": "unauth_access", "evidence": [], "url": url}
    r = _request(sess, url, "GET", None, timeout)
    if _looks_like_data(r):
        result["vulnerable"] = True
        result["evidence"].append(
            "unauthenticated access returns data: %d, len=%d" % (
                r.status_code, len(r.text or "")))
        result["response_preview"] = (r.text or "")[:200]
    else:
        result["evidence"].append("unauthenticated access blocked (status=%s)" % (
            getattr(r, "status_code", None)))
    return result

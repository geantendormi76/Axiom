# -*- coding: utf-8 -*-
"""
Axiom 提交包叙事生成（Submission Narrative）

职责：
    把 `FindingRecord + EndpointIR + PoC` 翻译成**与攻击类一致**的复现步骤与影响陈述，
    并生成人工提交所需的字段骨架（完整 URL / 方法 / 参数 / 请求头体 / 补证清单）。

铁律：
    1. 影响陈述只能覆盖 PoC 实际证明的范围；不得把 XSS 写成"跨租户数据泄露"。
    2. 不发明字段：URL / 方法 / 请求头体从 PoC 中**解析**；解析失败则显式留空待人工补。
    3. `authorization`（越权）族保持既有叙事不变，避免破坏既有契约与历史报告。
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from axiom.ast.models import EndpointIR
from axiom.findings.models import FindingRecord

_URL_RE = re.compile(r"https?://[^\s'\"]+")
_METHOD_RE = re.compile(r"-X\s+([A-Za-z]+)")
_HEADER_RE = re.compile(r"-H\s+(['\"])(.+?):\s*(.*?)\1")
_BODY_QUOTED_RE = re.compile(r"(?:--data-binary|--data|-d)\s+(['\"])(.*?)\1", re.DOTALL)
_BODY_BARE_RE = re.compile(r"(?:--data-binary|--data|-d)\s+(@?\S+)")
_DETECTOR_REF_RE = re.compile(r"^DETECTOR:[^:]+:([^:]+):")
_VECTOR_REF_RE = re.compile(r"^VECTOR:(.+)$", re.DOTALL)
_TRACE_SIGNAL_RE = re.compile(r"detector signal \(([^)]+)\)")

# 仅用于提交字段骨架的通用补证项（所有族都需要）。
_BASE_CHECKLIST: List[str] = [
    "归属证明：官网首页（含完整地址栏 URL）截图；或爱站 / 百度权重检索结果截图",
    "漏洞证明：执行 PoC 的终端截图（命令 + 完整响应头 / 响应体）",
    "请求报文：原始请求与响应（curl -i 或代理工具截图），必须包含完整 URL 与注入参数",
]

_FAMILY_CHECKLIST: Dict[str, List[str]] = {
    "xss": ["浏览器渲染截图：payload 在页面中执行（弹窗 / 控制台），并标注同源上下文"],
    "sqli": ["SQL 注入证据截图：数据库错误回显，或基线 vs 注入的响应耗时对比"],
    "ssti": ["模板求值证据截图：注入表达式被服务端求值后的响应片段"],
    "cmdi": ["命令执行证据截图：命令输出（例如 `uid=` / 主机名）"],
    "lfi": ["文件读取证据截图：目标文件内容回显（例如 `/etc/passwd` 行）"],
    "ssrf": ["SSRF 证据截图：回连记录或内网响应特征（如适用，需 OOB 平台记录）"],
    "nosqli": ["NoSQL 注入证据截图：错误/延时/返回集差异"],
    "cors": ["跨源响应头截图：`Access-Control-Allow-Origin` / `Allow-Credentials` 实际取值"],
    "xxe": ["XXE 证据截图：响应中回显的本地文件行；原始 XML 请求体全文"],
    "unauth_access": ["未授权访问截图：请求头无 Cookie / Authorization，仍返回业务数据；附正常鉴权失败对照"],
}


@dataclass(frozen=True)
class RequestFacts:
    """从 PoC 中解析出的请求事实（解析失败字段保持空，不猜测）。"""

    method: str = ""
    url: str = ""
    headers: Dict[str, str] = field(default_factory=dict)
    body: str = ""


@dataclass(frozen=True)
class Narrative:
    """与攻击类匹配的复现步骤、影响陈述与补证清单。"""

    steps: List[str]
    impact: str
    attacker_label: str
    victim_label: str
    checklist: List[str]


def parse_curl_poc(poc_code: Optional[str]) -> RequestFacts:
    """从 `curl` PoC 中提取方法 / URL / 请求头 / 请求体（纯函数）。"""
    text = (poc_code or "").strip()
    if not text:
        return RequestFacts()

    method_match = _METHOD_RE.search(text)
    method = method_match.group(1).upper() if method_match else "GET"

    url = ""
    url_match = _URL_RE.search(text)
    if url_match:
        url = url_match.group(0).rstrip("'\"),;")

    headers: Dict[str, str] = {}
    for _quote, name, value in _HEADER_RE.findall(text):
        headers[name.strip()] = value.strip()

    body = ""
    body_match = _BODY_QUOTED_RE.search(text)
    if body_match:
        raw = body_match.group(2).strip()
    else:
        bare_match = _BODY_BARE_RE.search(text)
        raw = bare_match.group(1).strip() if bare_match else ""
    if raw:
        body = f"<原始请求体文件 {raw}，内容需人工粘贴>" if raw.startswith("@") else raw

    return RequestFacts(method=method, url=url, headers=headers, body=body)


def injection_param_from_finding(finding: FindingRecord) -> str:
    """从检测器证据引用中提取受影响参数名（`DETECTOR:<family>:<param>:...`）。"""
    for ref in finding.evidence_refs or []:
        match = _DETECTOR_REF_RE.match(str(ref))
        if match:
            return match.group(1)
    return ""


def marker_from_finding(finding: FindingRecord) -> str:
    """提取 XSS 等族的逐字回显标记（`VECTOR:<payload>`）。"""
    for ref in finding.evidence_refs or []:
        match = _VECTOR_REF_RE.match(str(ref))
        if match:
            return match.group(1)
    return ""


def detector_type_from_finding(finding: FindingRecord) -> str:
    """提取检测器子类型（error / time / union / reflected_* 等）。"""
    for step in finding.trace or []:
        match = _TRACE_SIGNAL_RE.search(getattr(step, "description", "") or "")
        if match:
            return match.group(1)
    return ""


def build_narrative(
    attack_class: str,
    endpoint: EndpointIR,
    finding: FindingRecord,
    facts: RequestFacts,
    attacker_id: str = "Attacker",
) -> Narrative:
    """
    按攻击类生成叙事。

    `authorization` / 未知类回退到既有越权叙事（保证历史契约不变）；
    其余族只陈述 PoC 能证明的事实。
    """
    family = (attack_class or "").lower()
    param = injection_param_from_finding(finding) or "（参数待确认）"
    url = facts.url or "（完整 URL 见 PoC）"
    method = facts.method or endpoint.method or "GET"
    status = ""
    if finding.execution is not None and finding.execution.status_code:
        status = str(finding.execution.status_code)
    status_text = f"响应状态码为 HTTP {status}" if status else "响应状态码与 PoC 一致"
    marker = marker_from_finding(finding)
    det_type = detector_type_from_finding(finding)
    checklist = list(_BASE_CHECKLIST) + list(_FAMILY_CHECKLIST.get(family, []))

    if family == "xss":
        steps = [
            "无需认证。构造包含有效载荷的 URL（参数 `%s`）。" % param,
            "在不携带任何 Cookie / Authorization 的情况下发送请求：`%s %s`。" % (method, url),
        ]
        if marker:
            steps.append(
                "%s，有效载荷未被 HTML 实体编码，逐字出现在响应体中：`%s`。"
                % (status_text, marker)
            )
        else:
            steps.append("%s，有效载荷未被 HTML 实体编码，逐字出现在响应体中。" % status_text)
        steps.append("Fresh 双盲复验：以相同请求在干净环境重放，回显再次出现（`is_reproduced=True`）。")
        impact = (
            "攻击者可构造链接诱导受害者访问，在目标站点**同源上下文**中执行任意 JavaScript"
            "（读取同源页面数据、以受害者身份发起请求、篡改页面内容）。"
            "本条证据仅证明『输入未编码即进入响应』；实际影响范围取决于该页面的同源数据与受害者会话权限，"
            "不声明任何未经 PoC 证明的数据窃取。"
        )
        return Narrative(steps, impact, "未认证远程攻击者（诱导受害者点击链接）", "访问该页面的任意用户", checklist)

    if family == "sqli":
        if det_type == "time":
            proof = "注入后响应耗时达到派发器实测下限（基线 vs 注入差分），说明延时被服务端真实执行。"
        elif det_type == "error":
            proof = "注入后出现数据库错误签名，且该签名在基线请求中不存在（基线差分）。"
        elif det_type == "volume_diff":
            proof = (
                "注入使用闭合 + 注释载荷后，响应返回集显著增长（基线 vs 注入的条目数/字节数差分），"
                "说明注入改变了查询语义。"
            )
        else:
            proof = "注入后出现与基线不同的数据库解析行为（错误签名 / 延时 / 返回集差异）。"
        steps = [
            "无需认证。对参数 `%s` 注入载荷。" % param,
            "发送 `%s %s`，对照基线请求（参数为中性值）与注入请求的响应。" % (method, url),
            proof,
            "Fresh 双盲复验：相同载荷重放，同一观测再次出现（`is_reproduced=True`）。",
        ]
        if det_type == "time":
            observed = "注入引起可测量的服务端延时（基线差分）"
        elif det_type == "error":
            observed = "注入引起数据库解析错误（错误签名基线差分）"
        elif det_type == "volume_diff":
            observed = "注入导致返回集体量显著增长（基线 vs 注入差分，闭合/注释载荷生效）"
        else:
            observed = "注入引起与基线不同的数据库解析行为"
        impact = (
            "参数值被拼接到 SQL 语句并进入数据库解析路径，攻击者可影响查询语义。"
            f"本条证据仅证明{observed}；未对返回数据做进一步提取或使用，不声明具体敏感数据泄露范围。"
        )
        return Narrative(steps, impact, "未认证远程攻击者", "应用数据库与业务数据", checklist)

    if family == "xxe":
        steps = [
            "无需认证。向接受 XML 的端点发送包含外部实体的请求体。",
            "发送 `%s %s`，请求体为 PoC 中的原始 XML（不经过任何重编码）。" % (method, url),
            "响应体中回显服务器本地文件内容（确定性标记：`root:x:0:0:` 形态的 `/etc/passwd` 行）。",
            "Fresh 双盲复验：逐字节重放同一 XML 体，文件内容再次回显（`is_reproduced=True`）。",
        ]
        impact = (
            "XML 解析器解析了外部实体并读取服务器本地文件，攻击者可读取解析进程权限可访问的文件。"
            "本条证据仅证明文件读取（`/etc/passwd`）；未证明命令执行或内网穿透。"
        )
        return Narrative(steps, impact, "未认证远程攻击者", "目标服务器文件系统", checklist)

    if family == "unauth_access":
        steps = [
            "不携带任何 Cookie / Authorization，直接请求 `%s %s`。" % (method, url),
            "%s，且响应体包含业务数据（非登录页 / 非 401 / 非 403）。" % status_text,
            "差分对照：同主机确定性不存在路径返回 4xx 且不含同样数据标记，"
            "说明响应来自真实端点，而不是全站 catch-all 兜底页。",
            "Fresh 双盲复验：无凭据重放仍返回同一数据（`is_reproduced=True`）。",
        ]
        impact = (
            "受保护资源在**未认证**状态下直接返回业务数据，缺失身份校验。"
            "实际暴露范围以响应内容为限；不声明横向越权（那需要两个合法身份对照）。"
        )
        return Narrative(steps, impact, "未认证远程攻击者", "资源所有者", checklist)

    if family == "cors":
        steps = [
            "发送带 `Origin: <攻击者源>` 的请求：`%s %s`。" % (method, url),
            "响应返回 `Access-Control-Allow-Origin` 反射攻击者源；若同时 `Allow-Credentials: true`，"
            "则跨源页面可携凭据读取响应。",
            "Fresh 双盲复验：相同 Origin 重放，响应头再次复现（`is_reproduced=True`）。",
        ]
        impact = (
            "跨源页面可能读取该端点响应。是否构成实质危害取决于响应是否含敏感数据、"
            "是否允许凭据（`Allow-Credentials`）以及目标是否依赖 Cookie 会话；未证明的部分不声明。"
        )
        return Narrative(steps, impact, "恶意网页作者（诱导已登录用户访问）", "已登录用户", checklist)

    if family in _FAMILY_CHECKLIST:
        # 其余已接线族（ssti / cmdi / lfi / ssrf / nosqli）：通用但不说越权。
        steps = [
            "无需认证。对参数 `%s` 注入 PoC 载荷。" % param,
            "发送 `%s %s`，观察响应与基线请求的差异。" % (method, url),
            "Fresh 双盲复验：相同载荷重放，观测结果再次复现（`is_reproduced=True`）。",
        ]
        impact = (
            f"{family.upper()} 类缺陷被 PoC 复现；影响范围以 PoC 实际证明的观测为限，"
            "不作超出证据的推断。"
        )
        return Narrative(steps, impact, "未认证远程攻击者", "目标应用", checklist)

    # 兼容路径：authorization / 未知类保持既有越权叙事（历史契约不变）。
    legacy_steps = [
        f"1. Login or obtain credentials for authorized attacker identity: {attacker_id}",
        f"2. Send an unauthorized request to victim asset '{endpoint.path}' bypassing authorization checks.",
        f"3. Execute the reproducible command: `{finding.poc_code or 'N/A'}`",
        "4. Observe that victim confidential data is returned in the response with HTTP 200 OK without restriction.",
    ]
    legacy_impact = (
        "An unauthorized user or different tenant can access, view, and exfiltrate "
        f"private business resources belonging to other users. This completely bypasses {attack_class} controls."
    )
    return Narrative(
        legacy_steps,
        legacy_impact,
        "External / Cross-Tenant",
        "Victim Resource Owner",
        checklist,
    )

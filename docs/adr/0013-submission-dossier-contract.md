# ADR 0013 — 提交包叙事分族与人工提交字段契约

- **状态**：ENFORCED（`python/tests/test_submission_narrative_and_submission_fields_contract.py`）
- **关联**：ADR 0006（事实血缘）、ADR 0012（检测信号→复验）
- **日期**：2026-10-20

## 1. 问题

`BountySubmissionPackage.compose_from_finding()` 对所有攻击类复用了同一套"跨租户越权"叙事：

> 1. Login or obtain credentials …
> 2. Send an unauthorized request … bypassing authorization checks.
> 4. Observe that victim confidential data is returned …

对反射型 XSS / SQLi / XXE 而言，这段陈述与 PoC 事实不一致（无需登录、没有返回他人数据），
在 SRC 语境中等价于"报告与证据不一致 ≈ 误报"。同时提交包缺少人工提交所需的字段骨架
（完整 URL / 方法 / 参数 / 请求头体 / 补证清单）。

## 2. 决策

### D1 — 叙事由攻击类决定（`reporting/narratives.py`）

- `authorization`（及未知类）**保持**既有越权叙事，历史契约不回归；
- `xss / sqli / xxe / unauth_access / cors / ssti / cmdi / lfi / ssrf / nosqli`
  使用各自的复现步骤与影响陈述；
- 影响陈述只覆盖 PoC 实际证明的范围，显式写出"未证明的部分不声明"；
- XSS 的标记取自 `VECTOR:<payload>`；SQLi 子类型取自 trace 的 `detector signal (<type>)`。

### D2 — 请求事实从 PoC 解析，缺失即留空

- `parse_curl_poc()` 提取方法 / URL / 请求头 / 请求体；
- 解析失败或字段缺失时渲染 `（见 PoC）` / `（人工确认）`，**不猜测、不补造**；
- PoC 作为证据逐字渲染，**不改写**；仅在派生的"请求头"字段对凭据做 `<REDACTED>`。

### D3 — 人工提交字段与补证清单

`render_markdown()` 新增两节：

1. `## 提交字段（人工填报）`：项目编号 / 资产 / 危害等级 / 完整 URL / 方法 / 参数 /
   请求头 / 请求体 / 平台权重规则；
2. `## 人工补证清单`：归属证明、PoC 终端截图、请求报文截图，按族追加专项截图
   （XSS 浏览器渲染、SQLi 错误/延时、XXE 文件回显、未授权访问对照等）。

项目编号仅当授权记录**真实覆盖**本次目标时从 `approval_reference` 带入
（避免本地回环运行误挂真实项目号）。

## 3. 不变量

1. 叙事与攻击类一致；不得把非越权漏洞写成跨租户数据泄露。
2. 证据字符串（PoC）逐字保留，不脱敏改写；派生字段可脱敏。
3. 缺失字段显式标注，提交包永不"看起来完整"但内容为猜测。

## 3b. P0-3 — 未授权访问接线（uni-auth access）

- `DetectorFamily.UNAUTH = "unauth_access"` 接入 `oracle.idor_scanner.check_unauthorized`；
- 弱信号（任意 200 页面）**不产生 hits**：必须通过差分——
  1) 无凭据请求返回 2xx；
  2) 响应体命中 PII 值（邮箱/手机号/设备 ID）或 ≥2 个业务字段名（按出现顺序取）；
  3) 同主机确定性控制路径（`/__axiom_unauth_control_<sha256[:10]>`）返回 4xx 且不含同样标记；
- 差分失败写入 `UNAUTH_NO_DATA_MARKER` / `UNAUTH_CONTROL_IS_CATCH_ALL` /
  `UNAUTH_CONTROL_CONTAINS_MARKERS` / `UNAUTH_NOT_2XX` / `UNAUTH_PROBE_BUDGET_EXHAUSTED`；
- 复验不变量 `unauth_data_exposure`：2xx + 标记命中 → `vulnerable`；401/403/3xx → `confirmed`；
- PoC 恒为不带 Cookie/Authorization 的 GET，`expected_status_code` 取实测状态码；
- 严重性：标记含 PII **值**（邮箱/手机/设备 ID）→ `HIGH`；仅业务字段名 → `MEDIUM`；
- 标题/根因/修复建议按族生成（`Unauthenticated Access to …` / `Require authentication …`），
  不再复用"输入未过滤"文案。

### 3c. 已知误报类与修正（2026-10-20 真实目标实测）

首次对 `www.ikuai8.com` 运行 campaign 时，`unauth_access` 把公开营销页
（`/`、`/aboutus/*.html`）判为"未授权访问"，共 5 条误报 CONFIRMED。
根因：旧规则只看「2xx + PII/业务字段 + 控制路径 4xx」，没有区分**公开页面**与
**受保护数据端点**——营销页天然 200 且含邮箱/电话。

修正（已落地并有回归测试）：

1. `unauth_access` 只适用于**结构化数据端点**：
   - 响应为 HTML（`content-type` 含 html 或以 `<!doctype html>/<html` 开头）
     → `UNAUTH_HTML_PUBLIC_PAGE`，不确认；
   - 非 JSON/XML 且非 `{`/`[` 开头 → `UNAUTH_NOT_STRUCTURED_DATA`，不确认。
2. 任务价值排序：有参数 / API 形态优先，静态 HTML 页面降权
   （`recon/tasks.py::prioritize_tasks`），避免任务预算被营销页吃掉。

> 结论：**"无标记不确认"不足以保证质量，还需要"无保护边界不确认"**。
> 任何在真实目标上出现的 CONFIRMED，都必须能回答：这个响应为什么本该需要认证？

## 4. 影响

- 仅影响提交包叙事与渲染；不涉及检测、复验、晋级门禁。
- 既有 `authorization` 报告文本不变，`test_bounty_submission_*` 全部保持 GREEN。

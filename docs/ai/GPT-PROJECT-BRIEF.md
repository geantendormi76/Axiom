# GPT 项目评审简报（Axiom / 2026-10）

> 你是资深安全工程架构师。请基于本简报 + 随附代码包，给出一份**可执行的 Axiom 重构推进方案**。
> 目标：在**授权范围内**提高"可复验、可提交"的漏洞产出，而不是增加扫描噪音。

---

## 1. 项目是什么

Axiom 是一条授权范围内的 Web 安全审计管线：

```
资产侦察 → 任务面构造 → 检测算子 → Fresh 双盲复验 → 晋级门禁 → 交付物/提交草稿
```

它服务的目标：在补天 SRC 等授权项目中，对**明确授权的主机**做只读/低噪声测试，
产出可人工提交的漏洞材料（不自动提交）。

---

## 2. 不可违反的硬约束（评审时必须遵守）

1. **单一物理出口**：所有目标 HTTP 必须经 `HttpTransport → CurlToolAdapter`；
   禁止引入 nuclei/ffuf/dalfox 等二进制作为第二出网通道。
2. **授权精确匹配**：`authorized_subdomains` 逐条列名，禁通配；当前仅
   `www.ikuai8.com`、`bbs.ikuai8.com`、`yun.ikuai8.com`。
3. **只读**：`READ_ONLY_CANARY` 仅 GET/HEAD；POST/PUT/DELETE 被门禁拒绝。
4. **证据链**：原始字节 + SHA-256；检测算子命中只是 Candidate；
   只有 `PromotionGate.promote()` 能产生 `CONFIRMED`。
5. **无标记不确认**：`response_marker` / `response_time_floor` / `unauth_data_exposure`
   缺证据一律 `inconclusive`；`budget_exhausted` 不等于"安全"。
6. **不自动提交**：平台无公开 API；提交是人工网页表单 + 截图/归属证明。
7. **边缘拦截即停**：主页 403/405/406/429 → `edge_blocked`，不得继续。

> 任何"绕过 RoE / 放宽精确匹配 / 加武器化模块 / 自动提交"的方案都直接判为不合格。

---

## 3. 当前状态（截至 2026-10-20）

| 项 | 值 |
|---|---|
| 测试 | 1553 passed / 0 failed |
| 架构审计 | `g01_static_audit.py` 100% PASS（零裸网络出口、单一晋级边） |
| 真实目标 | `www` 已被边缘 **405** 拦截（首页同样 405），实测暂停；`yun` SPA 壳；`bbs` 超时 |
| 平台状态 | 补天 cid 65526 快照「暂不收取漏洞」，当前未知 |
| 实验室 | Juice Shop v20.3.0：内容发现 recall 4/4、软 404 零误报；SQLi 2 探测 CONFIRMED |
| 真实目标产出 | 0 条 CONFIRMED；不把“405/任务少”当成唯一原因，按 roadmap §3 分层诊断 |

---

## 4. 架构分层

| 层 | 模块 | 职责 |
|---|---|---|
| 授权 | `brain/scope.py` | 授权记录、精确主机匹配、RoE 门禁 |
| 物理出口 | `tools/transport.py`、`tools/curl_adapter.py`、`tools/capability.py`、`tools/ratelimit.py` | 唯一 HTTP 门面；逐跳门禁；能力溯源；限速/并发 |
| 侦察 | `recon/probe.py`、`crawl.py`、`discovery.py`、`download.py`、`tasks.py`、`campaign.py` | 存活/爬取/内容发现/JS 存证/任务面/编排 |
| 认知 | `oracle/dispatch.py`、`oracle/detectors/`、`oracle/invariant.py` | 算子派发、预算、体量/未授权差分、不变量裁决 |
| 验证 | `verifier/fresh_verifier.py`、`candidate_verification.py` | 干净环境重放 PoC |
| 门禁 | `gates/verification.py`、`bounty_eligibility.py` | 独立复核 + 唯一晋级边 + 7 问资格 |
| 交付 | `reporting/models.py`、`projector.py`、`narratives.py` | 8 类交付物、分族叙事、提交字段 |
| 审计 | `audit/checkpoint.py`、`trace.py` | 断点、执行追踪、检测指标 |

---

## 5. 数据流（一次 campaign）

```
hosts.txt
  → probe（存活；403/405/406/429 → edge_blocked）
  → crawl（depth≤2，跨主机不入队）
  → discovery（可选：快速路径 + SecLists 词表 + 备份/source-map/配置 + 404 基线）
  → JS 下载 + AST 提取
  → tasks（URL query + AST，合并/排序；可 per-param 预算）
  → audit（detectors → Candidate → Fresh 重放 → PromotionGate → 8 交付物）
  → campaign 汇总 + 跨运行 fingerprint 底账
```

证据链：`raw_bytes → SHA-256 → TransportResponse.content_hash → PoC → FreshVerificationResult.content_hash → dossier`。

---

## 6. 已具备 / 缺失（这是评审重点）

| 能力 | 状态 |
|---|---|
| 反射 XSS、错误/时间/体量差分 SQLi、XXE、未授权数据暴露 | ✅ 可确认 |
| 内容发现（目录/备份/source-map/配置/软 404） | ✅ 已实现并在靶场验证 |
| 有界爬取、JS 下载、URL+AST 任务、per-param 预算、campaign | ✅ |
| 提交包分族叙事 + 补天字段骨架 | ✅（人工补截图） |
| SPA/Playwright/HAR、DOM XSS | ❌ |
| 参数挖掘（param mining） | ❌ |
| 认证态（登录/双账号/IDOR/BOLA）、业务逻辑 | ❌（授权也未允许） |
| nuclei 模板（9k+ CVE/配置检查） | ❌（未接模板解释器） |
| 跨主机授权资产图、历史 URL（gau/wayback） | ❌ |
| 布尔 SQLi 双请求差分、OOB、反序列化、JWT | ❌/部分代码未接线 |
| 武器化/C2/横向 | ❌ 刻意不接（READ_ONLY 禁止） |

---

## 7. 当前瓶颈（不要泛泛而谈，围绕这些）

1. **输入广度不足**：3 个主机、www 219 URL、6 JS、4 个任务；旧版三工具管线曾有数百主机/数千 URL。
2. **任务粒度/预算**：per-param 已实现，但真实目标被 405 拦截，未完成验证。
3. **授权深度不足**：GET-only、无账号 → 越权/业务逻辑/上传/弱口令都不可测。
4. **SPA 不可见**：`yun` 首页 1 页/0 JS，当前无浏览器渲染。
5. **检查广度不足**：没有 nuclei 模板层；内容发现只覆盖配置/备份类。
6. **外部阻塞**：`www` 405 拦截；补天项目状态未知。

---

## 8. 请你输出什么

请给一份**分阶段重构方案**，必须包含：

1. **诊断**：哪些瓶颈是架构问题，哪些是配置/授权问题；不要重复"多扫点"这种空话。
2. **3 个阶段（P0/P1/P2）**：每阶段的目标、改动文件/接口、验收标准（可测量）、风险。
3. **接口设计**：例如"导入桥"如何把旧版 subfinder/httpx/katana/JS 产物变成 Axiom tasks，
   同时保证每条要下结论的请求仍经 `HttpTransport` 重放。
4. **优先级理由**：按"对可提交漏洞的贡献 / 授权风险 / 工程量"排序。
5. **明确不做什么**：列出你拒绝的诱人但违规/低价值方案（接二进制、自动提交、武器化等）。
6. **对现有代码的具体修改建议**：文件路径 + 函数/类级别，不要只给概念。

---

## 9. 随附代码包的阅读顺序

1. `HANDOFF.md` / `docs/STATUS.md`：当前事实与阻塞。
2. `docs/adr/0005`、`0009`、`0011`、`0012`、`0013`、`0015`、`0016`：单一出口、只读、精确主机、recon/派发、提交包、开源采用、真值链。
3. `docs/research/2026-10-REFACTOR-ROADMAP.md` + `PHASE0-D1-D12-PATCH-PLAN.md`：现行路线图、补丁与验收门。
4. `brain/scope.py`、`tools/transport.py`、`tools/curl_adapter.py`：门禁与出口。
5. `oracle/dispatch.py`、`brain/detector_audit.py`、`oracle/invariant.py`：检测/证据/复验。
6. `recon/*`、`scripts/campaign.py`：侦察与编排。
7. `reporting/*`：交付物与提交字段。

---

## 10. 术语对齐

- **侦察**：DNS/存活/爬取/内容发现，只产资产，不判漏洞。
- **检测算子**：对参数发 payload，按响应判定某类漏洞。
- **复验**：干净环境重放 PoC，排除缓存/偶发。
- **晋级**：证据 + 独立复核通过后，才允许 `CONFIRMED`。
- **武器化**：从发现走到取数/Shell；当前授权禁止。

---

## 11. 一句话背景

Axiom 已经"能跑、能复验、能出人工提交材料"，但**输入面窄 + 授权浅 + 被边缘拦截**，
导致真实目标产出为 0。请围绕"**宽进严出**"（离线生产者扩面，Axiom 门禁收口）给出方案。

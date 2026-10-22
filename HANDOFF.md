# Axiom 交接文档（HANDOFF）

> 更新时间：2026-10-22（UTC）
> **项目状态：PAUSED（2026-10-22）**；未来有精力再继续。
> 适用版本：当前工作树（未提交）
> 本文件替代旧的历史 `HANDOFF.md`（旧快照保留在 git 历史中）。
> 阅读顺序：§1 摘要 → §2 基线 → §3 授权与实测 → §12 恢复清单 → §17 收尾快照。

---

## 1. 交接摘要（TL;DR）

- Axiom 现在是一条**可运行、可复验、单物理出口**的授权安全审计管线：
  侦察（探针/爬取/内容发现/JS 下载）→ 任务构造 → 检测算子派发 → Fresh 双盲复验 →
  晋级门禁 → 8 类交付物 + 人工提交草稿。
- **能确认的漏洞类别**：反射型 XSS、错误型/时间型/闭合物量差分 SQLi、XXE（文件读取）、未授权数据暴露（JSON 端点）。
- **已用真靶场验证**：OWASP Juice Shop v20.3.0 上，内容发现 recall 4/4、软 404 零误报；
  SQLi 修复后 2 次探测即 CONFIRMED。
- **真实目标最新状态**：`www.ikuai8.com` 冷却后复测 200；随后两次低速率 campaign 均为
  **0 findings / 0 confirmed**，在 **9×405** 后触发 `WAF_OR_RATE_LIMIT` 停机。
  CMDi 静态 `Linux` 文本假阳性已修复，并在两次复跑中保持为零。
- **平台侧硬阻塞**：补天 cid 65526 的旧记录为「暂不收取漏洞」（2026-10-17 采集），
  当前状态未确认；无 confirmed、无提交、无积分。
- 当前基线：**1586 passed / 0 failed**，`g01` 架构审计 **100% PASS**。

---

## 2. 当前工程基线

| 项 | 值 |
|---|---|
| 测试 | `uv run --project python python -m pytest python/tests -q` → **1586 passed, 38 skipped, 5 xpassed** |
| 架构审计 | `python tools/audit/g01_static_audit.py` → **100% PASS**（零裸网络出口、单一晋级边、投影层只读） |
| 仓库体积 | ≈ 11 MB（不含 `.git` / `python/.venv` / `models`） |
| Python | 3.12（uv workspace） |
| 入口 | `python/scripts/` 下 7 个 CLI |
| 真实授权 | `configs/local/authorized_canary.json`（gitignored） |

---

## 3. 授权范围与真实目标实测

### 3.1 授权记录（`[SEEN]`）

| 字段 | 值 |
|---|---|
| authorization_id | `AUTH-BUTIAN-65526-20261019` |
| engagement_type | `READ_ONLY_CANARY` |
| target_domain | `ikuai8.com` |
| authorized_subdomains | `www.ikuai8.com`、`bbs.ikuai8.com`、`yun.ikuai8.com`（精确匹配，禁通配） |
| allowed_methods | `GET`、`HEAD` |
| 有效期 | 2026-10-19T10:00Z → 2026-11-19T23:59:59Z |
| 排除路径 | `/logout`、`/signout`、`/exit`、`/pay`、`/order/cancel`、`/delete`、`/reboot`、`/shutdown` |

`[SEEN]` RoE 实测：GET/HEAD 通过；POST/PUT 抛 `RoEBoundaryViolationError`；DELETE 抛 `DestructiveActionBlockedError`。
`[SEEN]` `is_valid_for('api.ikuai8.com') = False`（未授权子域不会被隐式覆盖）。

### 3.2 真实目标结果（按时间顺序）

| 目标 / 动作 | 结果 | 产物 |
|---|---|---|
| `www` 单请求冒烟 | `200`，`Server: Tengine`，标题《爱快 iKuai-商业场景网络解决方案提供商》，SHA-256 `f371490e…90f11` | `artifacts/recon/smoke-2026-10-20/` |
| `www` campaign（4 任务 / 25 探测/端点 / 1 rps） | 100 探测，**0 CONFIRMED**，0 次 403/429；4 个端点均 `budget_exhausted` | `artifacts/campaign-www-20261020/` |
| `www` 聚焦文章页 XSS（6 参数 / 200 探测） | 0 hit，仍 `budget_exhausted` → XSS **inconclusive** | `artifacts/focus-www-article-20261020/` |
| `yun` 首次探测 | HTTPS `curl (28) connection timed out`；HTTP `301 → https` | `artifacts/campaign-yun-bbs-20261020/` |
| `yun` 复测 | `200`（SPA 壳）；爬取 **1 页 / 0 JS / 1 任务**，22 探测，0 确认 | `artifacts/campaign-yun-20261020/` |
| `bbs` | HTTPS/HTTP 均 `curl (28)`（Kunlun CDN 不可达） | `artifacts/recon/diag-yun-bbs-20261020/` |
| `www` `id` 参数 SQLi（per-param 200） | **169×405 + 31×404**，0 hit | `artifacts/focus-www-sqli-id-20261020/` |
| `www` 首页复测（1 请求） | **405（3395B）** | 同上（证据在会话记录） |

`[INFERRED]` 405 是边缘/CDN 对出口 IP 或扫描行为的拦截（同一 URL 早前 200，首页也 405）。
**结论：当前出口已不可用于 `www` 实测，必须冷却或更换出口。**

### 3.3 平台状态（`[SEEN]`，可能已过期）

`artifacts/butian-cid-65526/01-program-rules.md`（2026-10-17 采集）记录：
> 项目收录状态：**暂不收取漏洞**；「非开放期提交视为无效」。

`[UNKNOWN]` 2026-10-20 当天是否已开放收录——必须由人工登录补天确认。

---

## 4. 系统架构

### 4.1 分层

```
CLI 层        campaign / recon_probe / recon_crawl / recon_discover /
              download_javascript / run_targeted_audit / ast_worker
   │
授权层        brain/scope.py
              CanaryAuthorizationRecord（精确主机匹配、时间窗、只读动词）
              ResearchScope + RoEEnforcementGate（越界/排除路径/动词一票否决）
   │
物理出口层    tools/transport.py（唯一 HTTP 门面，受限重定向逐跳门禁）
              tools/curl_adapter.py（唯一物理出口：RoE → 能力 → 限速 → 并发 → curl）
              tools/capability.py（canonical 技能 allowed-tools 溯源）
              tools/ratelimit.py（全局最小间隔 + 并发闸门）
   │
侦察层        recon/probe.py      存活确认（只读 GET，不跟重定向）
              recon/crawl.py      有界 BFS（depth/requests/pages 三重上限）
              recon/discovery.py  内容发现（词表 + 备份/source-map/配置 + 404 基线）
              recon/download.py   JS 物理下载 + SHA-256 存证
              recon/katana.py     资产归一化（URL / JS 分类）
              recon/tasks.py      URL query + AST → 任务面，按参数/价值排序
              recon/campaign.py   底账/指标/停机/汇总
   │
认知层        oracle/dispatch.py  算子派发 + 预算 + SQLi 体量差分 + unauth 差分
              oracle/detectors/    XSS/SQLi/SSTI/CMDi/LFI/SSRF/NoSQLi/CORS/XXE
              oracle/invariant.py  不变量裁决（auth_boundary / response_marker /
                                   response_time_floor / unauth_data_exposure）
   │
验证层        verifier/fresh_verifier.py        Fresh 双盲重放（独立 cURL）
              verifier/candidate_verification.py Candidate → PoC 接线
   │
门禁层        gates/verification.py   IndependentVerifier + PromotionGate（唯一 CONFIRMED 边）
              gates/bounty_eligibility.py  7-Question 赏金资格
              gates/false_positive_filter.py
   │
交付层        reporting/projector.py  8 类交付物
              reporting/models.py      BountySubmissionPackage（分族叙事）
              reporting/narratives.py  提交字段骨架 + 人工补证清单
   │
审计层        audit/checkpoint.py / audit/trace.py
              JSON 产物：findings / SARIF / OpenVEX / REPORT / NEEDS-VALIDATION /
              coverage / BOUNTY-SUBMISSION / detection-metrics
```

### 4.2 不变量（不得破坏）

1. **单一物理出口**：所有目标 HTTP 必须 `HttpTransport → CurlToolAdapter`；`g01` 必须 0 命中。
2. **授权精确匹配**：`authorized_subdomains` 禁通配；留空 ≠ 全子域（ADR 0011）。
3. **只读动词上限**：`READ_ONLY_CANARY` 只允许 GET/HEAD；写动词族显式跳过（ADR 0009）。
4. **无标记不确认**：`response_marker` / `response_time_floor` / `unauth_data_exposure`
   缺证据一律 `inconclusive`；检测算子命中只产生 Candidate。
5. **唯一晋级边**：只有 `PromotionGate.promote()` 能产生 `CONFIRMED`。
6. **预算/速率/并发**：`--max-probes`、`--probes-per-param`、`--rate-limit`、
   `--max-concurrency` 必须显式设定；耗尽即停，不把"没跑完"当"没漏洞"。
7. **边缘拦截即停**：主页 403/405/406/429 → `edge_blocked`；405 计入 `waf_hits`。

---

## 5. 数据流转

### 5.1 单主机 campaign

```
hosts.txt
  └─ HostProbeEngine
       ├─ 授权预检（未覆盖 → skipped_not_covered，零请求）
       ├─ GET https://host/（不跟重定向）
       └─ live / edge_blocked / no_live_host
            │
            ├─ Crawler（depth ≤2，跨主机不入队）
            │     └─ recon/crawl.jsonl + urls.jsonl + javascript.jsonl
            │
            ├─ ContentDiscovery（可选 --discover）
            │     ├─ 快速路径 + SecLists 词表 + 备份/source-map/配置变体
            │     ├─ 随机路径基线（软 404）
            │     └─ discovery.jsonl / discovery-hits.jsonl
            │
            ├─ JavaScriptDownloader
            │     └─ js/<host>/*.js + js-manifest.jsonl（SHA-256）
            │
            └─ tasks.py
                  ├─ URL query 参数（保序、去缓存击穿）
                  ├─ AST 提取（JSEndpointExtractor）
                  ├─ 合并/去重 + 价值排序（参数/API 优先）
                  └─ tasks.json（可按参数拆预算）
                       │
                       └─ run_targeted_audit.run_pipeline
                            ├─ ResearchScope + RoE
                            ├─ HttpTransport（能力溯源 + 限速/并发）
                            ├─ 基线请求 → DenialObservation
                            ├─ DetectorDispatcher
                            │    ├─ SQLi：体量差分 → 错误/时间/布尔/UNION
                            │    ├─ XSS / CORS / SSTI / CMDi / LFI / NoSQLi / SSRF / XXE
                            │    ├─ unauth_access：无凭据 2xx + PII/业务字段 + 404 控制
                            │    └─ 预算分组（每参数独立或共享）
                            ├─ DetectionHit → Candidate（携带证据引用）
                            ├─ FreshSandboxVerifier（干净环境重放 PoC）
                            ├─ IndependentVerifier（身份分立）
                            ├─ PromotionGate（唯一 CONFIRMED）
                            ├─ BountyEligibilityGate（7 问）
                            └─ ReportProjector（8 类交付物）
                                 └─ campaign 汇总 + 跨运行底账
```

### 5.2 证据链

```
CurlToolAdapter -> ToolResult.raw_bytes -> SHA-256(content_hash)
  -> TransportResponse.content_hash
  -> DetectionHit.evidence / PoC
  -> FreshVerificationResult.content_hash（复验物证）
  -> FindingRecord.evidence_refs / poc_code
  -> BountySubmissionPackage（分族叙事 + 提交字段 + 补证清单）
```

### 5.3 预算模型

| 模式 | 行为 |
|---|---|
| `--probes-per-param 0`（默认） | 所有参数共享 `--max-probes`（历史行为） |
| `--probes-per-param N` | 每参数独立预算 `min(N, 剩余总预算)`；总预算仍由 `--max-probes` 封顶 |
| 记录 | `DetectionBatch.param_usage` → `detection-metrics.json`（used/budget/exhausted） |
| 停机 | 预算耗尽 / 403·405·406·429 达 `--stop-on-waf` / 主页边缘拦截 |

---

## 6. 模块地图（主路线）

| 路径 | 职责 |
|---|---|
| `python/packages/core/src/axiom/brain/scope.py` | 授权记录、精确主机匹配、RoE 门禁 |
| `.../tools/transport.py` | HTTP 门面；受限逐跳重定向；失败原因透传 |
| `.../tools/curl_adapter.py` | 唯一物理出口；部分响应保留状态码 |
| `.../tools/capability.py` | `allowed-tools` 能力溯源 |
| `.../tools/ratelimit.py` | 全局最小间隔 + 并发闸门 |
| `.../recon/probe.py` | 存活探针 |
| `.../recon/crawl.py` | 有界爬取 |
| `.../recon/discovery.py` | 内容发现（词表/变体/软 404 基线） |
| `.../recon/download.py` | JS 下载 + 存证 |
| `.../recon/tasks.py` | 任务面构造/合并/排序 |
| `.../recon/campaign.py` | 底账/指标/停机/汇总 |
| `.../oracle/dispatch.py` | 算子派发、预算、SQLi 体量差分、unauth 差分 |
| `.../oracle/detectors/` | 9 族检测算子 |
| `.../oracle/invariant.py` | 不变量裁决 |
| `.../verifier/` | Fresh 双盲复验 |
| `.../gates/verification.py` | PromotionGate / IndependentVerifier |
| `.../gates/bounty_eligibility.py` | 7 问资格 |
| `.../reporting/` | 8 类交付物、分族叙事、提交字段 |
| `python/scripts/` | 7 个 CLI |
| `tools/audit/g01_static_audit.py` | 架构合规审计 |
| `configs/local/authorized_canary.json` | 真实授权（gitignored） |
| `third_party/` | 外部数据资产（SecLists，pin + LICENSE） |
| `docs/adr/` | 决策（0005–0016） |
| `docs/research/` | 重构路线图、Phase 0 补丁计划、P0 基准 |

---

## 7. 确证事实（`[SEEN]`）

1. 测试基线 **1586 passed / 0 failed**；`g01` **100% PASS**。
2. 授权记录：3 个精确子域、GET/HEAD、有效期至 2026-11-19。
3. `www` 冒烟 `200`（Tengine），内容哈希已存证。
4. `www` campaign：4 任务、100 探测、0 确认、4 次传输错误、全部预算耗尽。
5. `www` 文章页 XSS：200 探测、0 hit、预算耗尽（inconclusive）。
6. `www` `id` SQLi：200 探测、169×405、31×404、0 hit。
7. `www` 首页复测：405（3395B）→ 出口被边缘拦截。
8. `yun`：首次超时，复测 200；SPA 壳，爬取 1 页/0 JS。
9. `bbs`：HTTPS/HTTP 均 `curl (28)` 超时。
10. Juice Shop v20.3.0（md5 `29aefbb9…`）：内容发现 400 请求、8 命中、已知项 **4/4**、
    软 404 **0 误报**（`.git/config`/swagger/actuator 被正确排除）。
11. Juice Shop SQLi：`q=test` → 1 商品/744B；`q='))--` → **56 商品/34,254B**。
12. SQLi 修复前：218 探测 0 命中；修复后：**2 探测 1 命中**，`CONFIRMED/HIGH`，`volume_diff`。
13. 未授权负控：`/api/Products`（公开）2 探测 0 误报。
14. 首次真实 `unauth_access` 产生 5 条公开 HTML 营销页误报；加 HTML/结构化守卫后重跑 **0 误报**。
15. 按参数预算：`id` 单参数 `used=200 / budget=200 / exhausted=true`。
16. 平台规则快照（2026-10-17）：cid 65526「暂不收取漏洞」。

---

## 8. 推断结论（`[INFERRED]`）

1. `www` 的 405 是 CDN/边缘对出口 IP 或扫描行为的拦截，不是应用语义；
   依据：同一 URL 早前 200、首页随后也 405、405 响应体固定 3395B。
2. 之前 XSS 的 inconclusive 主因是**预算被多参数共享**；per-param 已实现，但尚未在真实目标复验。
3. SQLi 旧算子漏报 Juice Shop 的根因是闭合/注释载荷缺失 + 只依赖错误/时间信号；
   体量差分补上了"返回集变化"这一证据轴。
4. `yun` 是 SPA 壳，当前无 JS 渲染/跨主机资产图，目录词表无法触达其 API。
5. 补天历史 34 条漏洞大概率分布在认证态 API 越权、论坛（bbs）XSS/SQLi、CMS 配置/信息泄露、
   IoT 固件；与"GET-only + 4 个 www 端点"不是同一抽样空间。
6. 内容发现（GET-only）是当前授权下最可直接产出的类别（信息泄露/备份/配置暴露）。

---

## 9. 未知空白（`[UNKNOWN]`）

1. 补天 cid 65526 **当前**是否已开放收录（快照可能过期）。
2. 历史 34 条漏洞的具体类别/资产（提交页需登录，未能读取）。
3. `www` 的 `id` 参数是否存在 SQLi——请求被 405 拦截，未到达应用层。
4. 405 拦截的持续时间与解除条件（IP、UA、频率、行为指纹均未知）。
5. `yun` 的可达性是否稳定；其 API 路由与鉴权模型。
6. `bbs` 是否可从其他网络访问。
7. 客户端/DOM XSS 的检测召回（无浏览器渲染，未评分）。
8. 越权/IDOR/BOLA 的可测性（无测试账号/授权扩展）。
9. `volume_diff` 在真实目标上的误报率（仅 1 个实验室正例 + 1 个负控）。
10. 平台 QPS/WAF 阈值、可接受测试时段。

---

## 10. 本阶段修复的关键缺陷

| 缺陷 | 修复 |
|---|---|
| `fresh_verifier` 无能力溯源 → 永远无法 CONFIRMED | `capability.py` + 执行主体自带溯源；物理出口门禁未放宽 |
| 会话参数被静默吞掉（`allow_redirects`/`verify`） | 显式映射；未知参数 TypeError；逐跳 RoE 重定向 |
| 检测算子 `import requests`（潜在第二出口） | 全部移除；`g01` 由 FAIL → 100% PASS |
| 提交叙事硬编码"跨租户越权" | 分族叙事（ADR 0013）+ 提交字段骨架 + 补证清单 |
| 未授权访问把公开 HTML 页判为漏洞 | 仅结构化端点；HTML → `UNAUTH_HTML_PUBLIC_PAGE` |
| 内容发现把图片/缓存参数当输入面 | 静态扩展名/缓存参数过滤 + 任务价值排序 |
| SQLi 只认错误/时间 | 闭合/注释载荷 + 返回集体量差分；体量轴先于重型算子 |
| 多参数共享预算 | `--probes-per-param` + `param_usage` |
| 405 拦截不计数/不停止 | 405 计入 `waf_hits` + `edge_blocked` 预检 |
| 部分响应（超时但已收到头/体）丢状态码 | 保留观测状态，状态仍标记 TIMEOUT/FAILED |

---

## 11. 已知边界

- **未接线/未评分**：`sqli_oob`（需 OOB 监听）、`sqli_boolean`（无 true/false 载荷对）、
  `deserialization`、`jwt`（需凭据）、DOM XSS（需浏览器）。
- **无认证态测试**：IDOR/BOLA、登录后越权、上传、弱口令均未覆盖。
- **无浏览器**：Playwright/HAR 未接，SPA 只能看到壳。
- **无跨主机 JS 资产图**：爬取/下载严格同主机。
- **campaign 串行**：无跨主机并行、无断点恢复（有 state 文件但不 resume）。
- **人工提交**：不自动提交补天；需人工补截图/归属证明/权重。

---

## 12. 恢复清单（项目暂停，恢复时从这里开始）

1. **先确认平台**：人工登录补天确认 `cid=65526` 是否收录；不收录则不计分。
2. **确认授权**：POST/测试账号/双身份是否有书面授权；没有则不启动 Phase 3。
3. **单 GET 预检**：`recon_probe.py` 只发 1 请求；405/403/429 即停，不硬打。
4. **低速率复跑**：`--rate-limit <= 0.2 --max-concurrency 1 --stop-on-waf 3`；
   先复跑 `www` 确认 CMDi 假阳性仍为零。
5. **若目标恢复**：Phase 2 充分性/跨任务预算；Phase 1 header/cookie 检测族。
6. **若目标仍拦截**：停止真实目标，转离线/实验室能力建设，不换出口规避封禁。

### 未完成项
- Phase 1：header/cookie 实际检测族、form 业务流、OpenAPI 深度发现、GraphQL 真实 POST、route-level 覆盖比例。
- Phase 2：每族完整载荷集、跨任务/跨主机预算、无参组 reserve 调优。
- Phase 3：认证态/POST/双身份/SPA/OOB；需授权。
- Phase 4：真实 confirmed 报告、人工提交、积分反馈。

---

## 13. 运行手册

```bash
cd /home/zhz/Axiom

# 自检
uv run --project python python tools/audit/g01_static_audit.py
uv run --project python python -m pytest python/tests -q

# 单主机 campaign（含内容发现）
uv run --project python python python/scripts/campaign.py \
  --hosts hosts.txt --out-root artifacts/campaign-<date> \
  --authorization-record configs/local/authorized_canary.json \
  --max-tasks-per-host 40 --max-probes 600 --probes-per-param 120 \
  --rate-limit 0.2 --max-concurrency 1 --stop-on-waf 5 \
  --discover \
  --wordlist third_party/seclists/Discovery/Web-Content/raft-small-directories.txt \
  --discovery-max-requests 300

# 单步：探针 / 内容发现 / 爬取 / JS 下载 / 审计
uv run --project python python python/scripts/recon_probe.py --help
uv run --project python python python/scripts/recon_discover.py --help
uv run --project python python python/scripts/recon_crawl.py --help
uv run --project python python python/scripts/download_javascript.py --help
uv run --project python python python/scripts/run_targeted_audit.py --help
```

> 真实目标恢复前：确认补天收录状态；确认出口未被拦截；速率 ≤0.2 rps；
> 看到 405/403/429 立即停止，不要重试。

---

## 14. 产物目录

```
artifacts/
├── butian-cid-65526/                 # 授权/规则/阻断证据
├── recon/
│   ├── smoke-2026-10-20/             # www 单请求冒烟
│   └── diag-yun-bbs-20261020/        # yun/bbs 可达性诊断（含 curl 错误）
├── campaign-www-20261020/            # www 保守 campaign（0 确认）
├── campaign-yun-20261020/            # yun SPA 壳（1 任务）
├── campaign-yun-bbs-20261020/        # 首次 no_live_host
├── focus-www-article-20261020/       # 文章页 XSS（inconclusive）
├── focus-www-sqli-id-20261020/       # id SQLi（405 拦截，inconclusive）
└── benchmarks/juice-shop-20.3.0/
    ├── discovery/                    # 内容发现评分（recall 4/4）
    ├── campaign/                     # campaign + discovery 集成
    ├── sqli-recall/                  # SQLi 回归（CONFIRMED）
    └── unauth-negative/              # 未授权负控（0 误报）
```

---

## 14b. 外部评审包（给 GPT）

- `tools/repomix/1_.json` → `tmp/repomix/axiom-core.xml`（**115k tokens**，推荐）
- `tools/repomix/2_.json` → `tmp/repomix/axiom-full.xml`（170k tokens，深度源码）
- 说明：`tools/repomix/README.md`；核心简报：`docs/ai/GPT-PROJECT-BRIEF.md`
- **重构路线图（签署后执行）**：`docs/research/2026-10-REFACTOR-ROADMAP.md`

## 15. 外部资产与许可

| 资产 | 版本/commit | 许可 | 位置 |
|---|---|---|---|
| SecLists `raft-small-directories.txt` | `bdfc3d03`（20,115 行） | MIT | `third_party/seclists/` |
| OWASP Juice Shop（仅本地靶场） | v20.3.0（node22 linux x64，md5 `29aefbb9…`） | MIT `[VERIFY]` | `/tmp/juice-shop`（不随仓库） |

规则见 ADR 0015：**借数据与设计，不建第二出口**；GPL/AGPL 代码不进入 `axiom/`。

---

## 16. 交接注意事项

1. **不要**在未确认平台收录状态前对真实目标扩大扫描。
2. **不要**在出口被 405 拦截后继续重试；先冷却/换出口。
3. **不要**把 `budget_exhausted` 或 `405/404` 解释为"没有漏洞"。
4. **不要**绕过 `RoEEnforcementGate` 或把外部扫描器二进制接进出网链。
5. 任何 `CONFIRMED` 提交前，人工复核 PoC 语义、截图、归属证明与权重。
6. 真实授权文件在 `configs/local/`，已被 gitignore；不要提交或伪造。


---

## 17. 收尾快照（2026-10-22）

- **范围**：Phase 0 真值链、Phase 1 表面模型/执行接线、Phase 2 族顺序/配额/回收、真实目标低速率复跑、CMDi 假阳性修复。
- **测试**：1586 passed / 38 skipped / 5 xpassed；`g01` 100% PASS。
- **真实目标**：`www` 曾 200；两次复跑 0 findings/0 confirmed；9×405 后停机。
- **未提交**：无 confirmed、无补天提交、无积分。
- **未删除**：代码、测试、`artifacts/phase0..phase2` 证据全部保留；没有做破坏性 `/收尾`。
- **未提交 git**：当前工作树大量未提交变更；恢复开发前先审查并提交/打 tag，避免丢失。
- **外部实验室**：Juice Shop 在 `/tmp/juice-shop_20.3.0`，`/tmp` 可能被系统清理；需要时重新下载 v20.3.0。
- **恢复第一动作**：读本文件 §12，先确认平台/授权，再做单 GET 预检；不要直接全速扫描。

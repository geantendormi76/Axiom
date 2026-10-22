# Axiom 当前状态（唯一导航入口）

> **现行计划**：`docs/research/2026-10-REFACTOR-ROADMAP.md`（v1.1，Phase 0–4，签署后执行）
> **交接**：`HANDOFF.md`
> **决策**：`docs/adr/0005`–`0016`
> **项目状态**：PAUSED（2026-10-22）；未来继续。
> **最后整理**：2026-10-22

## 0. 收尾快照

- 已完成：Phase 0 真值链；Phase 1 表面模型/执行接线；Phase 2 族顺序/配额/回收；CMDi 假阳性修复。
- 真实目标：`www` 冷却后 200；两次低速率复跑 0 findings/0 confirmed；9×405 后停机。
- 未完成：header/cookie 检测族、Phase 3 认证态、Phase 4 提交/积分。
- 平台：补天 `cid=65526` 旧记录「暂不收取漏洞」，当前状态需人工确认。
- 当前：无 confirmed、无提交、无积分；测试 1586 passed，`g01` 100% PASS。
- 恢复：先读 `HANDOFF.md` §12；先确认平台/授权，再单 GET 预检，不硬打。

## 1. 项目定位

在**明确书面授权**范围内，对 Web 目标做低噪声、可复现、证据链闭合的安全审计：

`资产发现 → 存活确认 → 有界爬取 → JS 存证 → 任务 → 检测 → 独立复验 → 报告`

不做：未授权目标、破坏性动作、自动提交、第二物理出网通道、武器化。

## 2. 当前阶段

**Phase 0 真值链门技术通过；Phase 1 第三轮 + 执行接线完成；Phase 2 第五轮（参数语义排序 + SSTI/NoSQLi 基线差分负控）完成（2026-10-22）。剩余见 §2.1。**

D12 结果（`[SEEN]`）：

- Juice Shop `main.js`：修复前 11 个 `GET /`，修复后 **39 个端点**，包含 `GET /rest/products/search?q={t}`；Phase 1 物化为 `?q=test`；
- `tasks_from_js_files` 将该端点转为 `extracted_params=["q"]`（`t`/`this.hostServer` 不冒充参数）；
- 新增 D12 4 个、D1/D2/D4 3 个、D3/D6 4 个、D10/D11 4 个、Phase 1 surface 4 个、参数/表单 4 个、剩余表面 3 个、执行接线 5 个、Phase 2 预算 2 个；全量 **1586 passed / 38 skipped / 5 xpassed**；`g01` 100% PASS。

D1/D2/D4 结果（`[SEEN]`）：

- 零探测主循环 → `INCONCLUSIVE/ZERO_PROBES`，不再 `REJECTED`；
- `REJECTED` 不再映射 `confirmed`；改为 `no_signal` + `boundary_verdict=not_assessed`；
- trace 增加 `boundary_verdict/finding_verdict/reason_code`；旧 `decision_status` 保留一版；
- 策略拒绝与目标边界分离；405/零请求不得推出 `held_by_target`。

D3/D6 结果（`[SEEN]`）：

- detector 未运行/异常/无信号/候选/确认写入 `execution.detector`；trace 不再只看 `loop_res`；
- 物理请求在 `CurlToolAdapter` 计数；`request_metrics` 记录 baseline/loop/detector/extra/unattributed；
- 实测对账：`baseline=1, detector=3, requests=4, completed=4, failed=0, unattributed=0, verified=true`；
- 无 detector 时：`requests=1`（仅 baseline）、`reason=ZERO_PROBES`；detector 3 探测时：`reason=DETECTOR_NO_SIGNAL`，不再误判零探测。

D10/D11 结果（`[SEEN]`）：

- `CoverageCheck(method/result/evidence_ref)` 接入；`COVERED` 必须有真实 check；`CANDIDATE` 不再算 covered；
- `www/yun` 式虚假 100% 已消除；`coverage-summary.md` 不再显示加权百分比 headline；
- `RunStatus.INCOMPLETE` + `completion_reason` + `coverage_claim`；有 blocked task 时不再自动 `COMPLETED`；
- 本地 fixture：detector 3 探测 → `COMPLETED/declared_scope_complete`；无探测 → `INCOMPLETE/partial`。

A/B/C + N/N（`[SEEN]`，Juice Shop v20.3.0）：

- A：自动任务 `T-006 GET /rest/products/search?q={t}`，参数 `q`，来自 `main.js:6404`；
- B：由 `tasks_from_js_files` 自动生成，未手写 `JS-SQLI`；
- C：`--detector-families sqli` 隔离下 2 探测命中，Fresh 复验 1 次，`CONFIRMED HIGH`；`requests=4, verified=true`；
- N/N：`available=23, sampled=20`，`trace-20.md/json`，负控缺失如实记录；
- 证据：`artifacts/phase0/ABC-REPORT.md`、`artifacts/phase0/juice-sqli/`。

Phase 1 首轮（`[SEEN]`）：

- 新增 `recon/surface.py`：`route_id`、`path_template`、`route_key_params`、`parameter_id`、`location`、`sample_values`；
- 同 route 的 query 值变体合并：Joomla 3 条文章 URL → 1 个 route，`content_id` 样本 `[1,10,100]`；
- Juice Shop q：任务路径 `?q=test`，finding endpoint 已是具体 URL；`route_id/parameter_id` 稳定；
- Phase 1 campaign：21 任务（Phase 0 为 23，合并生效），SQLi-only 仍 1 条 `CONFIRMED HIGH`，`requests=4/verified=true`；
- 证据：`artifacts/phase1/SURFACE-REPORT.md`、`artifacts/phase1/juice/`。

Phase 1 第二轮（`[SEEN]`）：

- body/header：JS `fetch/axios` 的 body 字段与 `headers` key 进入 `location=body/header`；Juice Shop `/rest/2fa/verify` 等已建模；
- form：HTML form 解析（action/method/fields），GET→query、POST→form；Juice Shop SPA 无 `<form>`，本次 `form_tasks=0`；
- mining：SecLists `burp-parameter-names.txt`（pin `bdfc3d03`）；Phase 1b `mined_tasks=3`，`source=wordlist/confidence=0.3`，route_id 不变；
- AST 过滤：Juice Shop 任务 39→20，`/(`、`//`、`${...}` 噪声清零，q 任务保留；
- A/B/C 复跑：20 任务，SQLi-only 1 条 `CONFIRMED HIGH`，endpoint `?q=test`；
- 证据：`artifacts/phase1b/PARAMETERS-REPORT.md`、`artifacts/phase1b/juice/`。

Phase 1 第三轮（`[SEEN]`）：

- 覆盖计数：`surface modeled/eligible/executed/blocked = 21/8/7/14`；`params 36/15/9/21`；run `INCOMPLETE / partial`；
- OpenAPI：本地 JSON/YAML 解析，Phase 1c `openapi_tasks=1`；
- GraphQL：SDL/introspection 字段解析，建模 `POST /graphql`（body: query/variables/operationName），`graphql_fields=['products']`；不执行；
- cookie：从 JS `Cookie` 头提取 cookie 名，location=cookie，不进入 executable params；
- 挖掘过滤：仅 API-like、非根 GET；Phase 1c `mined_tasks=2`（根路径已过滤）；
- 证据：`artifacts/phase1c/REMAINING-REPORT.md`、`artifacts/phase1c/juice/`。

Phase 2 首轮（`[SEEN]`）：

- `DEFAULT_FAMILY_ORDER` 改为 SQLI 先于 XSS；SQLi 体量轴 ~2 probes 先跑；
- 参数组优先；无参组 CORS/UNAUTH 最多保留 5 probes，避免吃光参数预算；
- Juice Shop q 默认全族：60 probes / 1 hit / `CONFIRMED HIGH`，`requests=62, verified=true`（此前 122 probes、SQLi 被饿死、0 hit）；
- 证据：`artifacts/phase2/FAMILY-BUDGET-REPORT.md`、`artifacts/phase2/q-run-quota/`。

Phase 2 第二轮（`[SEEN]`）：

- per-family 最小配额：SQLI=2，其余=1；剩余按权重分配（SQLI=3、XSS=4、SSTI/CMDI/LFI/NOSQLI/SSRF=2）；
- 每族独立 `BudgetedSession`；`DetectionBatch.family_usage` 记录 budget/used/exhausted；
- Juice Shop q 默认全族：50 probes / 3 hits（SQLI confirmed + SSTI/NOSQLI needs_validation），`requests=52, verified=true`；
- XSS 18、SQLI 10、其余 7；SQLi 只用 2/10，回收的 8 probes 按剩余族重新分配（XSS 15→18，其他 6→7）。
- 证据：`artifacts/phase2/q-run-recovery/`；跨参数回收：q budget 10 used 2 → 下一参数 budget 18。

Phase 2 第五轮（`[SEEN]`，2026-10-22）：

- 新增 `oracle/semantics.py`：参数语义 → 族顺序（file→LFI、template→SSTI、q→XSS/SQLi、id→SQLi/LFI、option/view 垫底）；只重排、不增删族、不因参数名升级 SSRF/OOB；
- `dispatch.py`：参数组按语义优先级排序、组内按语义重排、`param_usage.family_order` 写入产物可审计；`FAMILY_MIN_PROBES` 对 SSTI/CMDI/NOSQLI 提到 2（基线 1 次 + 载荷 1 次）；
- 负控暴露并修复 SSTI/NoSQLi 回显假阳性：命中必须"基线不含 + 响应不是原样回显"，基线失败 fail-closed；
- 爬虫 `html.unescape()` 修复 `&amp;id` 假参数（同一 Joomla 路由不再被拆成 3 个参数）；
- 本地回环 fixture 三次 campaign（各 5 tasks / 115 probes）：未转义回显 → 3 XSS 真命中；转义负控 → 3 条假阳性（SSTI `{{config}}` ×1、NoSQLi 布尔 ×2）；修复后 **0 findings / 0 confirmed**，5 端点全 `no_signal`；
- 证据：`artifacts/phase2/SEMANTIC-ORDER-REPORT.md`、`artifacts/phase2/semantic-order-20261022/`。

真实目标（`[SEEN]`/`[UNKNOWN]`）：

- `www.ikuai8.com` 探测 200，真实 campaign 12 tasks/153 probes/0 confirmed/2 CMDI needs_validation；
- 2 条 CMDI 线索为静态 `Linux` 文本假阳性；已加基线差分（`cmdi_detector._probe_output`），无基线 Fail-Closed；
- 修复后曾出现 `no_live_host/NO_HTTP_RESPONSE`；冷却后恢复 200，完成两次复跑；
- 复跑 2 次（2026-10-22）：12 tasks/148 probes/0 findings/0 needs_validation；均 9×405 后停机；CMDi 假阳性保持清零；仍无 confirmed。
- 证据：`artifacts/phase2/REAL-WWW-CMDI-REPORT.md`、`artifacts/phase2/real-www-cmdi-verify/`。

Phase 1 执行接线（`[SEEN]`）：

- form：`BudgetedSession(form_mode=True)` 发送 `application/x-www-form-urlencoded`；
- header/cookie：`param_locations` 驱动，显式 `LOCATION_NOT_EXECUTABLE` 阻断，不再伪装 query；
- OpenAPI auto：常见 spec 路径经统一 GET 自动发现；
- GraphQL auto：经统一 POST 执行 introspection；READ_ONLY 下失败并记录，不伪造任务；
- 证据：`artifacts/phase1d/EXECUTION-WIRING-REPORT.md`。

- 零探测不得写成 `confirmed`；
- `REJECTED` 不得映射成 `confirmed`；
- trace 必须合并 detector 结果；
- `COVERED` 必须有真实 checks/evidence；
- `COMPLETED` 必须由任务终态计算；
- 旧产物 `legacy_schema` 只读，不回填。

通过门：Juice Shop A/B/C 全过；零探测永不 confirmed；`N/N` 任务可追溯；D6/D10–D12 测试通过；全量测试 + `g01` 通过。技术门已满足；**不等于默认全族检测已完备**。

### 2.1 Phase 2 待办（本轮暴露）

已做（`[SEEN]`）：SQLi 饥饿修复；per-family 最小配额 + 参数间回收；参数语义排序；CMDi/SSTI/NoSQLi 基线差分与反射判别；`&amp;` 假参数修复；本地负控 campaign 0 findings。

剩余：

- 每族完整载荷集（配额仍是公平性而非充分性：语义排序后对 `?q=` 只给 SQLi 2–3、XSS 5–6 次，跑不完各自载荷目录）；
- N/N 负控样本库：目前只有手工回环 fixture 负控，尚未进入 campaign 产物与指标；
- fresh 失败原因分类：UNREACHABLE / EDGE_BLOCKED / RATE_LIMITED / EVIDENCE_INSUFFICIENT；
- 信号质量指标：signal_rate / reproduce_rate / false_positive_rate（无分母不比率）；
- 跨任务/跨主机全局预算封顶（`--max-probes` 现在是每端点预算，逐主机调用 pipeline 会重置）；
- 无参端点收敛（`/` 白吃 cors 5 + unauth 11，对真实漏洞无产出）；
- Phase 1 剩余：header/cookie 实际检测算子、GraphQL 真实授权下执行、OpenAPI 深度发现、route-level 覆盖比例；
- 真实目标恢复后复跑：CMDi + SSTI/NoSQLi 假阳性是否清零、语义排序是否提升真实命中率。

## 3. 主链（固定顺序）

### 3.1 一键 campaign（多主机，推荐）

```bash
cd /home/zhz/Axiom

# 1) 外部资产枚举；人工核对授权物证后，把具体主机名写入
#    configs/local/authorized_canary.json 的 authorized_subdomains（禁通配）
subfinder -d <domain> -all -silent > hosts.txt

# 2) 探针 → 爬取 → JS 下载 → 任务 → 检测 → 汇总
uv run --project python python python/scripts/campaign.py \
  --hosts hosts.txt \
  --out-root artifacts/campaign-<date> \
  --authorization-record configs/local/authorized_canary.json \
  --max-tasks-per-host 40 --max-probes 600 --probes-per-param 120 \
  --rate-limit 1.5 --max-concurrency 2 --stop-on-waf 5
```

产物：

```text
artifacts/campaign-<date>/
├── campaign-summary.md          # 每主机结果 + CONFIRMED 索引
├── campaign-state.json          # 每主机指标/原因
├── campaign-ledger.json         # 跨运行去重底账
└── <host>/
    ├── recon/                   # probe / live_hosts / crawl / urls / javascript
    ├── js/ + js-manifest.jsonl  # JS 文件 + SHA-256
    ├── tasks.json               # URL query + AST 合并任务面
    └── audit/                   # 交付物 + detection-metrics.json
```

未覆盖主机在任何请求前标记 `skipped_not_covered`；累计 403/406/429 触发 `--stop-on-waf`。

### 3.2 单步调试（可选）

```bash
# 存活确认
uv run --project python python python/scripts/recon_probe.py \
  --hosts hosts.txt --out-dir artifacts/recon/<host> \
  --authorization-record configs/local/authorized_canary.json --rate-limit 1.0

# 有界爬取
uv run --project python python python/scripts/recon_crawl.py \
  --seeds artifacts/recon/<host>/live_hosts.txt --target-domain <host> \
  --authorization-record configs/local/authorized_canary.json \
  --out-dir artifacts/recon/<host> --max-depth 2

# JS 存证下载
uv run --project python python python/scripts/download_javascript.py \
  --input artifacts/recon/<host>/javascript.jsonl --target <host> \
  --authorization-record configs/local/authorized_canary.json \
  --output-dir tmp/raw_js/<host> --manifest artifacts/recon/<host>/js-manifest.jsonl

# 单主机检测（campaign 内部就是它）
uv run --project python python python/scripts/run_targeted_audit.py \
  --tasks <tasks.json> --base-url https://<host> --target-domain <host> \
  --authorization-record configs/local/authorized_canary.json \
  --detectors --skip-mutation --max-probes 300 \
  --rate-limit 1.0 --max-concurrency 4 --output-dir artifacts/<host>
```

审计产物：`findings.json` / `sarif.json` / `openvex.json` / `REPORT.md` /
`FINDINGS-DETAIL.md` / `NEEDS-VALIDATION.md` / `coverage-summary.md` /
`BOUNTY-SUBMISSION.md` / `detection-metrics.json`。

提交包为**人工上传**准备：按攻击类分族叙事（ADR 0013），给出补天字段骨架与人工补证清单；不自动提交。

## 4. 目录地图（只看这些）

| 路径 | 职责 |
|---|---|
| `python/packages/core/src/axiom/brain/scope.py` | RoE：授权记录、精确主机、只读动词上限 |
| `.../tools/transport.py` | 唯一 HTTP 门面（逐跳门禁重定向） |
| `.../tools/curl_adapter.py` | 唯一物理出口（能力门禁 + 节流 + 并发） |
| `.../tools/capability.py` | 能力溯源 |
| `.../recon/probe.py` | 原生存活探针 |
| `.../recon/crawl.py` | 原生有界爬取 |
| `.../recon/download.py` | JS 下载 + SHA-256 |
| `.../recon/tasks.py` | URL query + AST → 任务面 |
| `.../recon/campaign.py` | campaign 底账 / 指标 / 停机 / 汇总 |
| `.../oracle/dispatch.py` | 检测派发 + 预算 |
| `.../oracle/detectors/` | XSS/SQLi/SSTI/CMDi/LFI/SSRF/NoSQLi/CORS/XXE |
| `.../oracle/invariant.py` | 不变量裁决 |
| `.../verifier/` | Fresh 双盲复验 + Candidate 接线 |
| `.../gates/verification.py` | `PromotionGate` + 独立复核 |
| `.../reporting/projector.py` | 交付物投影（只读） |
| `.../brain/detector_audit.py` | 信号 → 候选 → 复验 → 晋级 |
| `python/scripts/` | 5 个 CLI |
| `configs/local/authorized_canary.json` | 真实授权记录（gitignored） |
| `docs/adr/0005–0016` | 当前决策与契约 |
| `docs/research/2026-10-REFACTOR-ROADMAP.md` | 现行 Phase 0–4 路线图 |
| `docs/research/PHASE0-D1-D12-PATCH-PLAN.md` | Phase 0 补丁与测试计划 |
| `docs/research/P0-BENCHMARK-2026-10.md` | Juice Shop 基准 |
| `docs/ai/GPT-PROJECT-BRIEF.md` | 外部评审简报 |
| `docs/ai/TEST-INVENTORY.md` | 测试覆盖地图 |
| `docs/补天规则/` | 授权截图 + 平台提交规则 |
| `tools/audit/g01_static_audit.py` | 架构合规审计（100% PASS） |

## 5. 不得破坏的不变量

1. **单一物理出口**：所有出网必须 `HttpTransport → CurlToolAdapter`；`g01` 0 命中。
2. **授权精确匹配**：`authorized_subdomains` 禁通配；留空 ≠ 全子域。
3. **只读上限**：`READ_ONLY_CANARY` 仅 GET/HEAD；POST 类族显式跳过。
4. **无标记不确认**：缺证据一律 `inconclusive`；`not_vulnerable` 不作全局结论。
5. **确认与晋级分离**：当前实现由 `PromotionGate` 写 `CONFIRMED`；Phase 0 将拆分 confirmation/promotion（见路线图 §6）。
6. **预算与速率**：`--max-probes` / `--rate-limit` / `--max-concurrency` 必须显式设定。
7. **假覆盖禁止**：`COVERED` 必须有真实 checks/evidence；`COMPLETED` 必须有任务终态。

## 6. 当前阻塞（人工项）

- **收录状态**：补天 `cid=65526` 记录为「暂不收取漏洞」；状态改为收录前，产出无法计分。
- **全子域授权物证**：扩展 `authorized_subdomains` 前必须留存厂商资产范围截图/链接。现有截图只覆盖 `www`。
- **QPS 策略**：平台未公开阈值，操作者自行设定 `--rate-limit` / `--max-concurrency`。
- **未接线族**：`sqli_oob`（需受控 OOB 监听）、`sqli_boolean`（算子无 true/false 载荷对）、`deserialization`、`jwt`（需凭据样本）。
- **`www` 边缘拦截**：聚焦 `id` SQLi 出现 169×405 + 31×404；首页复测 405。判定 `inconclusive`，已停止。
- **`yun` SPA 壳**：首次 200 但无 JS/路由；静态爬取 1 页。Phase 1 标 `surface_completeness=unknown`。
- **`bbs` 不可达**：HTTPS/HTTP 均 `curl (28)`（Kunlun CDN）。

## 7. 真实目标基线（2026-10-20，只读）

| 目标 | 事实 |
|---|---|
| `www.ikuai8.com` | 200，`Server: Tengine`，SHA-256 `f371490e…90f11` |
| `www` campaign | 4 任务（同一 `/index.php` 路由的 4 个对象值）；100 探测：73×200、17×405、6×404、4 传输错误；0 confirmed；4 端点 `budget_exhausted` |
| `www` 聚焦 `id` SQLi | 169×405 + 31×404，0 hit → `inconclusive`，已停止 |
| `www` 首页复测 | 405（3395B）→ 出口/边缘状态变化；不当作应用响应 |
| `yun.ikuai8.com` | 复测 200（SPA 壳），1 页/0 JS/1 任务 `/`；覆盖不可称 100% |
| `bbs.ikuai8.com` | 超时（Kunlun CDN） |
| Juice Shop 定向 | 2 探测确认 `q`（`volume_diff`）；但任务为手写 `JS-SQLI`，未证明自动发现 |
| Juice Shop campaign | 6 个任务均无参数，不含 `/rest/products/search?q=` |
| 覆盖产物 | `www` 100%/4 units、`yun` 100%/1 unit → 虚假覆盖，Phase 0 修复 |

## 8. 自检命令

```bash
uv run --project python python tools/audit/g01_static_audit.py     # 必须 100% PASS
uv run --project python python -m pytest python/tests -q           # 必须 0 failed

# 快速迭代（跳过 ~6 分钟 CMDi 时间型迁移测试）
uv run --project python python -m pytest python/tests -q \
  --ignore=python/tests/test_aimy_a4_next3_cmdi_migration.py

uv run --project python ruff check python/packages/core/src/axiom  # 新增代码零告警
```

## 9. 文档收尾记录（2026-10-21）

**删除（已跟踪文件可从 git 历史回溯；未跟踪的新文件无历史）**：

- `docs/adr/ai/`：12 份 Phase-6 历史契约/快照。
- `docs/adr/0002`–`0004`：早期审计叙事，已被 0005–0016 与现行路线图取代。
- `docs/adr/AXIOM-ROADMAP.md`：旧 Phase 0–7 路线图，已被 `docs/research/2026-10-REFACTOR-ROADMAP.md` 取代。
- `docs/adr/Invar 黄金标准源码附件配对与代码清理基线.md`：旧基线。
- `docs/adr/防偏航铁律.md`：规则已并入路线图 §14。
- `docs/research/2026-10-OSS-ADOPTION-PLAN.md`（未跟踪）：采用计划已被 ADR 0015 + 路线图取代。
- `docs/research/PIPELINE-AND-AIMY-EXPLAINED.md`（未跟踪）：背景解析，已由 HANDOFF/路线图覆盖。

**保留（当前主线）**：

- `docs/STATUS.md`（本文件）
- `docs/research/2026-10-REFACTOR-ROADMAP.md`
- `docs/research/PHASE0-D1-D12-PATCH-PLAN.md`
- `docs/research/P0-BENCHMARK-2026-10.md`
- `docs/ai/GPT-PROJECT-BRIEF.md`、`docs/ai/TEST-INVENTORY.md`
- `docs/adr/0005`–`0016`
- `docs/补天规则/`（授权与平台规则证据）

## 10. 开源资产

- 采用边界：ADR 0015（借数据与设计，不建第二出口）。
- 资产落点：`third_party/` + `THIRD_PARTY_NOTICES.md`。
- 基准：`docs/research/P0-BENCHMARK-2026-10.md`（Juice Shop v20.3.0）。
- 当前不引入 nuclei/ffuf/dalfox 运行时；模板解释器待 Phase 1/2 评估。

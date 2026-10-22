# Axiom 重构路线图（2026-10，Phase 0–4）

- **状态**：Draft for sign-off（外部审计修订版）
- **版本**：v1.1
- **日期**：2026-10-21
- **执行**：Pi + DeepSeek
- **交叉审查**：外部 GPT
- **批准人**：人类操作者（授权、账号、提交）
- **适用范围**：明确书面授权的 Web 目标；单一物理出口；只读/主动能力按授权档位执行

---

## 0. 目标与完成定义

**一句话目标**：在授权范围内，把可测试攻击面稳定转化为：

`发现 → 建模 → 任务 → 执行 → 信号 → 独立复验 → 可提交报告`

**项目级 Definition of Done**：

1. 在至少一个真实授权目标上，产出 1 条 `confirmed` 且可独立复现的发现。
2. 该发现能生成符合补天规则的报告材料，并完成人工提交。
3. 同一流程能在第二个目标/漏洞族上复现，而不是只对 Juice Shop 有效。
4. 真值不变量成立：零探测不确认、`covered` 有检查证据、`completed` 有终态。
5. 指标带明确分母，按目标/漏洞族/授权档位分组报告。

**不是目标**：

- 不做通用扫描器、武器化、自动提交、第二出网通道。
- 不以代码行数、模块数、测试数、覆盖率百分比作为进度。
- 不为治理而治理；不把状态机做成主产品。

---

## 1. 证据边界

- `[SEEN]`：本轮实际读取的源码/产物，附路径或行号。
- `[INFERRED]`：由证据推出的工程结论。
- `[UNKNOWN]`：未核验，不得当成事实。

外部 GPT 未读取当前工作树；其结论是设计审查，不是独立源码审计。所有 `[SEEN]` 以本文件附录 E 为准。

---

## 2. 当前基线（2026-10-20/21）

| 项目 | 事实 | 含义 |
|---|---|---|
| 测试 | `[SEEN]` 1553 passed / 0 failed；`g01_static_audit.py` 100% PASS | 契约测试稳定，但不等于研究有效 |
| `www` 任务 | `[SEEN]` `tasks.json` 4 条，均为 `/index.php?option=com_content&view=article&id=648...`，仅 `content_id/model` 不同 | **1 个路由 × 4 个对象样本**，不是 4 个攻击面 |
| `www` 检测 | `[SEEN]` 100 probes；73×200、17×405、6×404、4 transport errors；0 confirmed | 不是“全站 405”；部分载荷被边缘/应用拒绝 |
| `www` 覆盖 | `[SEEN]` `coverage-summary.md` 写 **100.0% / 4 units** | 0 发现却 100%，覆盖语义失真 |
| `yun` | `[SEEN]` 1 页、0 JS、1 个任务 `/`、无参数；覆盖仍写 100.0% / 1 unit | SPA 表面不可见，覆盖率无意义 |
| Juice Shop 定向 | `[SEEN]` `sqli-recall` 2 probes 确认 `q`；任务为手写 `JS-SQLI` | 证明“确认链”可用，未证明“自动发现→任务”可用 |
| Juice Shop campaign | `[SEEN]` 6 个任务全部无参数，不含 `/rest/products/search?q=` | 自动表面管线漏掉真正漏洞参数 |
| 零探测 | `[SEEN]` `execution.jsonl`：`attempts_count=0`、`probes_dispatched=0`、`decision_status=confirmed` | **未测试被写成已防守** |
| 完成状态 | `[SEEN]` `run_targeted_audit.py:795` 无条件 `run.status = RunStatus.COMPLETED` | 虚假完成 |
| 覆盖检查 | `[SEEN]` `run_targeted_audit.py:504` 写入静态 `CHK-{ATTACK_CLASS}`，随后置 `COVERED` | `check_refs` 非空不等于有检查证据 |
| Finding 校验 | `[SEEN]` `FindingRecord.validate()` 的 `confirmed` 只要求 severity/root_cause/trace/evidence，不要求 verification/execution；`ReportProjector:47` 会调用 | 校验是活的，但确认约束不足 |
| 治理/检测投入 | `[SEEN]` `brain/canary_*` 50 文件/10,004 行；detectors 23 文件/6,287 行 | 治理偏重，但不是 0 发现的直接原因 |
| 外部阻断 | `[SEEN]` `bbs` 超时；`www` 后续首页 405；补天 cid 65526 快照“暂不收取漏洞” | 收益与可达性约束，需单独处理 |

---

## 3. 根因排序

1. **R1 真值链断裂**（P0）：零探测→confirmed、无条件 COMPLETED、静态 check_refs→COVERED、trace 忽略 detector。  
2. **R2 表面模型缺失**（P1）：没有 `Route` 身份、`Parameter(location)`、路径/表单/JSON/Header 参数；任务键包含 query 值，重复计费。  
3. **R3 输入广度/可达性**（P1/P2）：www 只有 1 个真实路由；yun SPA 不可见；bbs 超时；405 边缘态。  
4. **R4 授权能力**（P3）：GET-only、无账号；POST/认证/双身份/浏览器/OOB 不可执行。  
5. **R5 平台与交付**（P4）：补天收录状态、报告规则、人工提交。  

**不是根因**：安全内核本身。Juice Shop 在同一内核下 2 probes 确认；问题在表面与真值，不在“有门禁”。

---

## 4. 设计原则（十条）

1. **真值优先于覆盖**：未执行不得写成 confirmed/covered/completed。
2. **证据优先于状态**：状态由检查/请求/复验事实产生，不由默认值产生。
3. **表面优先于检测器**：没有 `(param, location)`，不接新检测器。
4. **能力优先于执行**：任务先声明所需能力，授权不足则 `blocked`，不静默消失。
5. **单一物理出口**：所有出网仍走 `HttpTransport → CurlToolAdapter`，逐请求过 RoE。
6. **精确授权**：仅 `www/bbs/yun.ikuai8.com`；禁通配符；方法按授权档位。
7. **无标记不确认**：缺证据一律 `inconclusive`；`not_vulnerable` 禁用全局结论。
8. **confirmed ≠ promoted**：确认是研究事实；晋级是治理决定；允许已确认未晋级。
9. **run complete ≠ research coverage complete**：完成计划不等于审计完目标。
10. **无分母不比率**：没有可靠分母，只报状态计数与 `coverage_claim`，不报百分比。

---

## 5. 目标架构（最小）

```text
Surface (Route/Parameter)
   → Planner (Task: route+param+family+capability+budget)
   → Gate (scope / method / capability / rate)
   → Execution (single egress; request facts)
   → Signal (detector; no confirmation)
   → Verification (fresh + independent; evidence bound to run)
   → Delivery (finding/report; promotion separate)
```

**Phase 0 不新建上述层**，只在现有文件里修真值：

- `confirmed` 由验证+证据产生；`promoted` 由 `PromotionGate` 产生。
- `covered` 由真实 checks/evidence 产生；`completed` 由任务终态计算。
- 事件日志**不是 Phase 0 交付物**；先在现有 `execution.jsonl`/`findings.json`/`coverage-summary` 中落事实字段。Phase 1 再评估是否需要事件源。

---

## 6. Phase 0：修真值链（5 个工作日）

**目标**：让已有能力说真话；不新增表面来源。

允许的**最小发现修复**：只修现有 AST→task 路径（已下载 JS 的 query/template literal 提取），不建立 Route/Parameter 模型。若 A/B/C 必须依赖新模型才能发现 `q`，则 A 标 `BLOCKED`，Phase 0 不通过；不得把 Phase 1 偷塞进来。

### P0.1 一页合同（≤2 页）

只固定以下语义，不扩六域/20 原因码：

```text
I1  finding_verdict=confirmed
    ⇒ verification.status=reproduced
    ∧ verification.independent_verified=true
    ∧ verifier_id 与产生候选的组件 ID 不同（现有 originator/verifier 契约）
    ∧ verification.evidence_refs != [] 且绑定 current_run_id
    ∧ evidence_refs 含独立执行的请求/响应事实，并与候选一致
    ∧ execution.status=executed
    ∧ response_observed=true
    ∧ response_origin=application
    ∧ origin_evidence_refs 能具体支持 application 归因
    ⇒ promotion 不是必要条件
    （origin unknown/edge → 不得 confirmed；转 needs_validation + RESPONSE_ORIGIN_UNKNOWN）

I2  execution.status ∈ {not_executed, attempted_unknown}
    ⇒ finding_verdict != confirmed
    ∧ boundary_verdict = not_assessed

    boundary_verdict 只表示**目标控制边界**：
      held_by_target ⇒ execution.status=executed ∧ control_evidence_refs != []
      breached       ⇒ 现有不变量击穿证据
      unknown / not_assessed ⇒ 其余情况
    授权拒绝单独记：execution.status=denied
      ∧ authorization_decision.allowed=false
      ∧ policy_evidence_refs != []
      （不得写 boundary_verdict=held_by_target）

D10 COVERED
    ⇒ checks[] 非空
    ∧ 每个 check 有 method ∈ {source,http,manual}/result/evidence_ref
    ∧ check_refs 能解析到这些 checks
    （静态分析单元可用 source check；HTTP 单元必须有执行+证据）

RUN run_status ∈ {COMPLETED, INCOMPLETE, BLOCKED}
    COMPLETED ⇒ 所有 planned task 有终态
              ∧ 所有 candidate 已处置
              ∧ 无 in_progress / attempted_unknown
    INCOMPLETE ⇒ incomplete_reason != []
    BLOCKED    ⇒ 整个 run 在执行前被策略/边缘/授权停止 + reason
                 （单个 task 的 denied 不得升级为 run BLOCKED）
    coverage_claim ∈ {none, partial, declared_scope_complete, unknown}
    COMPLETED 不蕴含 declared_scope_complete
```

补充：

- `response_origin ∈ {application, edge, unknown}`，默认 `unknown`；405 本身不能证明来源。
- 旧产物 `legacy_schema` 只读；旧 `confirmed` 缺新证据 → `legacy_unverified`，不删除、不回填。

### P0.2 补丁与测试计划（D1–D4、D6、D10–D12）

| ID | 修复点 | 生产者/消费者/投影 | 回归测试 |
|---|---|---|---|
| D1 | 零探测 → `INCONCLUSIVE/ZERO_PROBES`，不得 `REJECTED` | `research_loop.py` → trace/findings | 零队列任务不得 confirmed |
| D2 | `REJECTED` 不得映射 `confirmed`；零探测时 `boundary_verdict=not_assessed`（授权拒绝另行记录） | `run_targeted_audit.py` → trace | 无漏洞任务不产生 confirmed；策略拒绝不冒充目标边界 |
| D3 | trace 合并 `detector_outcome`，不能只看 `loop_res` | dispatch → trace | 有 detector 命中的任务不得写“boundary held” |
| D4 | 拆 `boundary_verdict` / `finding_verdict`，旧字段兼容一版 | trace/reporting | 字段不冲突；旧消费者不崩 |
| D6 | 统一 per-task 请求计数：loop + detector；或指定并测试一个现有可靠数据源 | dispatch/trace/metrics | 0 探测任务不得显示有请求；有 detector 请求不得显示 0 |
| D10 | `COVERED` 需真实 checks/evidence；静态 `CHK-*` 不算 | coverage ledger/projector | www/yun 不再 100%；source check 可通过 |
| D11 | `COMPLETED` 条件计算；未终态/未处置候选 → `INCOMPLETE` + reason | run_targeted_audit | blocked 任务不再自动 COMPLETED |
| D12 | 修复 AST template literal/query 提取（只对已下载 JS）；不建 Route/Parameter 模型 | ast/extractor → tasks | main.js 能提取 `/rest/products/search?q=`；不误收噪声 |

**兼容性**：新 run 严格；旧 artifacts `legacy_schema`；`FindingSchemaValidator` 已在 `ReportProjector` 调用，扩约束前先定义 legacy 分支，避免历史报告消失。

### P0.3 Juice Shop A/B/C + 20 任务追溯

- **A 自动发现**：使用现有 crawl/JS 下载 + AST；若 AST 漏掉 `q`（当前 `[SEEN]`: main.js 只提 11 个 `GET /`），允许**最小修复** template literal/query 提取，不建 Route/Parameter 模型。验收必须保留真实 method/path/query 参数（`q`，不是 JS 变量名 `t`），不能把所有表达式降级为 `GET /`；提取成功 ≠ 请求执行 ≠ 漏洞确认。证据用 `source_file/url/line`；尚无 `route_id/parameter_id` 时写 `not_modeled`，不得编造。
- **B 自动任务**：planner 生成 `(method,path,q,sqli)`；确定性 `task_id`；`capability=http_get`；`auth=anonymous`；`source_ref` 指向 A 的现有证据（不强制 `source_event`）。
- **C 端到端**：执行→信号→candidate→fresh 复验→独立验证→confirmed→报告字段；负控 `q=test` 无信号；干净参数无信号；重复 3 次**仅在授权/速率允许且未被阻断时**执行；被阻断则记录 reason，不硬刷。
- **抽样**：`N=min(20, available)`。预注册配额：confirmed/candidate ≤5；executed-no-signal 5；blocked/denied 5；parameterless/SPA 5；负控 1。类别不足按 Q2→Q3→Q4→Q1 补位；超配额用 `task_id` 哈希确定性选取；所有 confirmed 单独追溯，不因抽样隐藏。`N<20` 时报告 `N/N` + 缺口原因，不制造样本。`available` 在抽样前固定：in-scope、有真实 source_ref、有唯一 task_id；不得执行后改分母。记录各层原始数量、补位来源与最终数量；`N/N` 只表示追溯完整性，不是成功率/覆盖率。字段见附录 C。

### P0.4 Cloudflare 一页对照

只写“三借三拒”，不安装、不移植、不建新 Ledger；详见附录 D。

### Phase 0 通过门

1. A/B/C 全过（干净运行，无手写 SQLi 任务）。
2. 零探测永不 confirmed。
3. `N/N` 可追溯（N=min(20, available)）：为什么测/没测、请求数、结论、证据；请求数必须来自 P0.2 已验证的数据源。
4. D6/D10–D12 测试通过；www/yun 不再虚假 100%。
5. 全量测试通过；`g01` 100% PASS。

**时间盒 5 天，不因到期降低标准。** 失败则报告具体失败条件与证据，进入 Phase 1 前先修发现。

---

## 7. Phase 1：表面模型与覆盖扩展（10 个工作日）

**目标**：让真实攻击面进入任务，而不是产生更多重复 task。

### 工作项

1. **Route 身份**：`route_id = (host, method, path_template, route_key_params)`；保留原始 URL、模型版本、证据。
2. **Parameter(location)**：`query/path/body/form/header/cookie`；稳定位置优先（JSON Pointer、path 模板段、参数名）；`occurrence` 仅在必要时使用并标不确定。
3. **参数挖掘**：先稳定现有 AST/crawl 结果；SecLists、HTML 表单、OpenAPI/Swagger、GraphQL 按真实缺口逐步加入，不一次性作为必交付。保留 `source/confidence/evidence_refs`。
4. **任务去重/排序**：同一 route 的 query 值变体合并；值进入 `sample_values`（≤5）；按 route 新颖度、参数语义、能力满足度排序。
5. **覆盖计数**：`modeled / eligible / executed / blocked`，每个都有单元定义与分母；Phase 1 末才开始报比例。

### 验收

- `www`：4 条任务 → **1 个 route**（`GET /index.php`，route_key=`option/view`）+ 4 个参数（`id/content_id/type_name/model`），样本值保留。
- `Juice Shop`：`q` 已由 Phase 0 的 A 发现；Phase 1 验证其 route/param 身份稳定、去重、样本值保留，不重复要求“自动发现”。
- `yun`：若 JS/HTML 可得，列出 SPA 路由与来源；若不可得，标 `surface_completeness=unknown`，不得写 100%。
- 不再出现 `/(`、`//` 这类 AST 噪声任务。
- 覆盖报告有状态计数与 `coverage_claim`；无 headline 百分比；Phase 1 的比例只对“已发现表面”计算。

### 不做

- 不实现 POST/认证执行（Phase 3）。
- 不引入浏览器自动化（Phase 3；Phase 1 只做静态 JS/OpenAPI）。
- 不重写 `CoverageLedger`；只扩展数据与计数。

---

## 8. Phase 2：检测与复验效率（10 个工作日）

**目标**：把“能测的参数”转化为“有信号、可复验、低误报”的候选。

### 工作项

1. **按参数语义排序（不是检测授权）**：`id→SQLi/LFI/IDOR`；`q/search→XSS/SQLi`；`url/redirect→SSRF/open-redirect`；`file/path→LFI`；`template→SSTI`；`option/view→低优先级`。参数名只是弱信号；IDOR 需身份对照，SSRF/OOB 需 Phase 3 授权，不能因名字自动触发。
2. **预算**：每参数独立预算 + 全局封顶；记录 `param_usage`、`budget_exhausted`、`reason_code`。
3. **复验重试**：fresh 失败区分 `UNREACHABLE/EDGE_BLOCKED/RATE_LIMITED/EVIDENCE_INSUFFICIENT`；不得把失败写成 `not_vulnerable`。
4. **负控**：每个族至少 1 个干净样本；Phase 2 预先定义负控数量、样本来源与统计口径；同 payload 重放 3 次仅在授权/速率允许且未被阻断时执行。
5. **信号质量**：按族记录 `signal_rate`、`reproduce_rate`、`false_positive_rate`（以人工复核样本计）。

### 验收

- lab recall 不低于 Phase 0 基线；负控零误报只对**预定义样本集**成立，并报告样本量/环境/口径。
- 真实目标每个 `inconclusive` 都有 `reason_code`。
- `confirmed_per_1k_requests` 有基线，按目标/族/授权分组；只做趋势。
- 不新增检测器，除非它能消费已建模的 `(param,location)`。

---

## 9. Phase 3：授权能力与认证态（需书面授权后启动）

**目标**：在明确授权下，测试 POST、登录后、双身份、浏览器、OOB。

### 能力模型

| 能力 | 允许的动作 | 前置条件 |
|---|---|---|
| `CAP_HTTP_GET` | GET/HEAD | 当前只读授权 |
| `CAP_HTTP_WRITE` | POST/PUT/PATCH | 书面主动测试授权 + 排除项 |
| `CAP_AUTH_SESSION` | 单账号会话 | 测试账号 + 授权 |
| `CAP_DUAL_IDENTITY` | 双账号 IDOR/BOLA | 两个测试身份 + 数据边界 |
| `CAP_BROWSER` | Playwright/SPA | 浏览器流量过同一 RoE/证据层 |
| `CAP_OOB` | 带外交互 | 受控监听器 + 授权 |

任务声明 `required_capabilities`；授权记录声明 `granted_capabilities`；不足则 `blocked/CAPABILITY_NOT_GRANTED`，不静默消失。

### 验收

- 1 个授权目标、1 条认证态 confirmed。IDOR/BOLA 需**两个授权测试身份**及对象权限边界；只有 1 个账号时，选择单账号可验证的目标，不得降低 IDOR 标准。
- 每次允许/拒绝/停止都有 `authorization_decision` 与证据。
- 无越权到真实用户、无批量导出、无破坏性动作。

### 不做

- 没有书面授权，不启动 Phase 3。
- 不把“新增检测器”当成“获得授权”。
- 不通过换出口规避目标封禁。

---

## 10. Phase 4：报告交付与积分（持续）

**目标**：把 confirmed 变成可提交、可复核、可计分的报告。

### 工作项

1. **Report-ready 字段**：复现步骤、请求/响应、影响、范围、修复建议、证据 SHA-256、时间戳。
2. **平台规则**：补天收录状态、漏洞类别、重复性检查、敏感信息脱敏。
3. **人工提交**：不自动提交；提交记录与平台反馈入库。
4. **反馈闭环**：accepted/rejected/duplicate → 更新检测器与负控；不因一次拒绝改确认标准。

### 验收

- 系统交付：至少 1 条真实目标报告达到 `report_ready` 并完成人工提交。
- 外部结果：平台接受/计分单独追踪，不作为工程承诺。
- `report_ready_rate`、`time_to_submit`、`acceptance_rate` 有基线；被拒报告有原因与改进项。

---

## 11. 指标与报告口径

### Phase 0（只报状态计数）

- `coverage_claim ∈ {none, partial, declared_scope_complete, unknown}`
- `run_status ∈ {COMPLETED, INCOMPLETE, BLOCKED}`（定义见 §6；单任务 denied 不升级为 run BLOCKED）
- 各状态单元数、blocked 原因分布、zero-probe 任务数、legacy 记录数
- **不报** `modeled/eligible/executed` 精确比例（模型未就绪，避免假精度）

### Phase 1+

| 指标 | 分子 | 分母 | 分组 |
|---|---|---|---|
| `discovered_route_modeling_rate` | 已建模唯一 route | **已发现**且 in-scope 非静态 route | 目标 |
| `eligible_parameter_execution_rate` | 已执行 `(param,location)` | eligible `(param,location)` | 目标/族 |
| `execution_rate` | 有 request 的 task | planned task | 目标 |
| `block_rate_by_reason` | 各 reason 的 task | planned task | 目标/能力 |
| `signal_rate` | 有 signal 的 task | executed task | 族 |
| `reproduce_rate` | reproduced candidate | candidate | 族 |
| `confirmed_per_1k` | confirmed | requests×1000 | 目标/族/授权 |
| `report_ready_rate` | ready/submitted | confirmed | 系统 |
| `acceptance_rate` | accepted | submitted | 平台（外部结果） |
| `time_to_first_confirmed` | 首次 confirmed 时间差 | run 开始 | 目标 |

**禁止**合成健康分；禁止用单一百分比作为 headline；所有比例必须有单元定义与分母。

---

## 12. 时间表与责任

| 时间 | 交付 | 门 | 责任 |
|---|---|---|---|
| 第 0 周 | sign-off；P0.1 合同；P0.2 补丁计划 | 双方确认语义 | Pi/DeepSeek 写；外部 GPT 审 |
| 第 1 周 | D1–D4/D6/D10–D12 补丁+测试；A/B/C | Phase 0 门 | Pi/DeepSeek |
| 第 2–3 周 | Phase 1 表面模型 | 1 route/4 params；q 有稳定身份；覆盖计数 | Pi/DeepSeek |
| 第 4–5 周 | Phase 2 检测/复验 | recall 不降；inconclusive 有因；无误报 | Pi/DeepSeek |
| 授权后 | Phase 3 认证态 | 1 条 IDOR/BOLA confirmed | 需人类提供授权/账号 |
| 持续 | Phase 4 交付 | 1 条平台接受/计分 | 人类提交；Pi 生成材料 |

时间盒是上限，不是成功承诺。到期未达门：报告失败条件与证据，不降低标准。

---

## 13. 风险与缓解

| 风险 | 影响 | 缓解 |
|---|---|---|
| `www` 405/边缘拦截 | 无有效响应，结论不可信 | 停止重试；记录 origin=unknown；按授权冷却；换出口仅限授权明确允许且人类批准，不得用于绕过封禁 |
| `bbs` 超时 | 覆盖缺失 | 标 unreachable；不纳入覆盖分母；不伪造 |
| `yun` SPA 不可见 | 表面低估 | Phase 1 静态 JS；Phase 3 浏览器；标 `surface_completeness=unknown` |
| 补天暂不收录 | 积分恒 0 | 独立核验状态；换授权项目；不绕过平台 |
| 无测试账号/主动授权 | 认证态不可测 | Phase 3 不启动；继续 Phase 1/2/4 |
| 过度设计 | 时间被治理吃掉 | 2 页合同；5 天时间盒；反漂规则；无新模块 |
| 假阳性 | 报告被拒/信誉损失 | 负控；独立复验；证据绑定；人工复核 |
| 旧数据污染 | 新旧语义混淆 | `legacy_schema`/`legacy_unverified`；不回填 |
| 范围越界 | 授权风险 | 精确主机；单出口；g01；人类审批 |

---

## 14. 反漂规则（硬约束）

1. 新模块必须命名一个真实瓶颈和一条失败测试；否则不做。
2. 没有 `Parameter(location)`，不接新检测器。
3. 不扩张 `canary_*`；D8 先审计，只有证据证明的集成缺陷才修。
4. 不接第二出网通道；不接 nuclei/ffuf/dalfox 运行时。
5. 不写六域 ADR/完整事件溯源；合同 ≤2 页。
6. 不以 LOC、模块数、测试数、覆盖率百分比作为进度。
7. 每个 Phase 结束必须有真实运行产物；没有产物不算完成。
8. 没有可靠分母，只报计数与 `coverage_claim`。
9. 零探测不得 confirmed/covered/completed。
10. 授权扩展与提交必须人类书面批准。

**变更控制**：任何新增 Phase/交付物，必须说明“修复哪个瓶颈/解锁哪条研究路径”，并由双方确认；否则进入 backlog，不进当前计划。

---

## 15. ADR 与文档

- **ADR 0016（Phase 0）**：真值链合同（I1/I2/D10/Run）、执行/验证/覆盖/完成语义、`response_origin`、旧产物兼容；不建事件源。
- **ADR 0017（Phase 1 后）**：Route/Parameter 表面模型；仅在 Phase 1 证据充分后写。
- 不写六域状态机 ADR；不写完整事件溯源 ADR。
- 本路线图为唯一计划源；修改需版本号 + 理由 + 双方确认。

---

## 16. 外部依赖

1. 补天 cid 65526 当前是否收录（人工登录核验，记录时间）。
2. 是否可取得 POST/主动测试书面授权。
3. 是否可提供测试账号/双身份。
4. `www` 出口是否恢复；`bbs` 是否可达。
5. 目标是否允许低速率（建议 ≤0.2 rps；见 405/403/429 立即停）。

这些是**外部约束**，不通过改架构解决；未解决时调整目标优先级，不伪造覆盖。

---

## 17. 完成定义（阶段）

| 阶段 | 完成条件 |
|---|---|
| Phase 0 | A/B/C 过；零探测不确认；N/N 可追溯（N=min(20,available)）；D6/D10–D12 过；www/yun 不再假 100% |
| Phase 1 | 1 route 多参数；q 有稳定 route/param 身份；覆盖计数有分母；无重复任务 |
| Phase 2 | recall 不降；预定义负控集零误报；inconclusive 有因；confirmed_per_1k 基线 |
| Phase 3 | 授权目标 1 条认证态/IDOR confirmed；无越界 |
| Phase 4 | 1 条报告达到 report_ready 并提交；接受/计分单独追踪 |
| 项目 | 至少 1 条真实 confirmed + 提交；第二目标/族可复现；真值不变量成立 |

---

## 附录 A：D1–D11 索引

| ID | 问题 | 状态 |
|---|---|---|
| D1 | 零探测 → REJECTED | P0 |
| D2 | REJECTED → confirmed | P0 |
| D3 | trace 忽略 detector | P0 |
| D4 | decision_status 语义冲突 | P0 |
| D5 | 任务键含 query 值，重复计费 | P1 |
| D6 | probes 只统计 loop，不含 detector | P0（per-task 请求数必须可信） |
| D7 | crawl 20/7 标 budget_exhausted | `[UNKNOWN]` 核对参数 |
| D8 | canary 调用条件未审计 | P0 只审计；无证据不扩修 |
| D9 | AST `/(`、`//` 噪声 | P1 |
| D10 | 静态 check_refs → COVERED | P0 |
| D11 | 无条件 COMPLETED | P0 |
| D12 | AST 漏 template literal/query 端点（如 `q`） | P0 最小修复（不建 Route/Parameter 模型） |

---

## 附录 B：Juice Shop A/B/C 规格

**A 自动发现**：`surface` 有 `route=/rest/products/search`、`parameter=q`、`location=query`、`source`、`evidence_ref`；不得人工写入。  
**B 自动任务**：`tasks` 有 `(method,path,q,sqli)`、确定性 ID、`capability=http_get`、`auth=anonymous`、`source_ref`（现有证据）；尚无 route/parameter ID 时写 `not_modeled`。  
**C 端到端**：`request → signal → candidate → fresh → independent → confirmed → report`；负控 `q=test` 无信号；干净参数无信号；3/3 重复仅在授权/速率允许且未被阻断时执行。  
**禁止**：为通过测试硬编码端点/参数/特殊分支。

---

## 附录 C：20 任务追溯字段

`run_id, task_id, source_ref, route_id(或 not_modeled), parameter_id(或 not_modeled), location, capability, authorization_decision, execution_status, requests, response_origin, signal, verification, finding_verdict, promotion, evidence_refs, reason_code, state_transition_reason`

抽样：`N=min(20, available)`；`available` 抽样前固定（in-scope、真实 source_ref、唯一 task_id）。配额 confirmed/candidate ≤5、executed-no-signal 5、blocked/denied 5、parameterless/SPA 5、负控 1；不足按 Q2→Q3→Q4→Q1 补位，超配额用 task_id 哈希选取；记录原始分层数量、补位来源、最终数量。所有 confirmed 单独追溯；`N<20` 报告 N/N 与缺口原因，不制造样本。N/N 只表示追溯完整性，不是检测成功率或覆盖率。

---

## 附录 D：Cloudflare 3 借 / 3 拒

**借**：

1. `COVERED` 需 owner/check/evidence（Axiom 补 `checks[]`）。
2. verdict 字段集约束（扩展 `FindingRecord.validate()`）。
3. `run_status=COMPLETED|INCOMPLETE|BLOCKED` + reason（修 D11 + `coverage_claim`）。

**拒**：

1. 六阶段/多 Agent 编排。
2. 代码仓库 canonical refs/本地沙箱。
3. 完整 ledger/60KB 校验器移植。

**证据**：`coverage-ledger.json`、`validate-coverage-ledger.cjs`、`validate-findings.cjs`、`report-schema.json`；open issues #79/#80/#81/#78 证明账本本身也会漏/卡/误判。参考只读，不安装/不移植。

---

## 附录 E：证据索引

- `python/scripts/run_targeted_audit.py:504,748-753,795`
- `python/packages/core/src/axiom/brain/research_loop.py`（final_verdict）
- `python/packages/core/src/axiom/audit/trace.py:442-500`
- `python/packages/core/src/axiom/reporting/models.py:344-500`
- `python/packages/core/src/axiom/reporting/projector.py:47`
- `python/packages/core/src/axiom/findings/models.py:498-600`
- `python/packages/core/src/axiom/recon/tasks.py:105-162`
- `artifacts/campaign-www-20261020/www.ikuai8.com/{tasks.json,recon/crawl-summary.json,audit/coverage-summary.md,audit/detection-metrics.json,audit/execution.jsonl}`
- `artifacts/campaign-yun-20261020/yun.ikuai8.com/{tasks.json,audit/coverage-summary.md}`
- `artifacts/benchmarks/juice-shop-20.3.0/sqli-recall/{detection-metrics.json,findings.json}`
- `artifacts/benchmarks/juice-shop-20.3.0/campaign/127.0.0.1/tasks.json`

---

**签署**：

- Pi + DeepSeek：__________
- 外部 GPT：__________
- 人类操作者：__________

签署前不修改生产代码；签署后按 Phase 0 执行，任何范围变更回到本文件第 14 节。

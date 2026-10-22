# Phase 0 补丁与测试计划（D1–D4、D6、D10–D12）

- **状态**：Draft for sign-off
- **日期**：2026-10-21
- **关联**：`docs/adr/0016-truth-chain.md`、`docs/research/2026-10-REFACTOR-ROADMAP.md` v1.1
- **原则**：只修已有链路；不建事件源、Route/Parameter 模型、Agent、Ledger、canary 模块

## 1. 当前事实（`[SEEN]`）

| 事实 | 位置 |
|---|---|
| 零探测仍写 `decision_status=confirmed` | `artifacts/campaign-www-20261020/.../execution.jsonl`；`run_targeted_audit.py:748-753` |
| `REJECTED` → `ResearchDecision(status="confirmed")` | `run_targeted_audit.py:748-753` |
| trace 只看 `loop_res`，不看 `detector_outcome` | `run_targeted_audit.py:690-770` |
| `probes_dispatched` 只统计 loop | `research_loop.py` / `audit/trace.py` |
| `check_refs=[CHK-{ATTACK_CLASS}]` 是静态标签 | `run_targeted_audit.py:504` |
| `COVERED` 可在无真实检查时写入 | `run_targeted_audit.py:647/674/722` |
| `run.status = COMPLETED` 无条件写入 | `run_targeted_audit.py:795` |
| `confirmed` 不要求 verification/execution | `findings/models.py:539-562` |
| 校验器实际被调用 | `reporting/projector.py:47` |
| AST 漏 template/query 端点 | Juice Shop `main.js` → 11 个 `GET /` |

## 2. D1：零探测 → INCONCLUSIVE

**文件**：`python/packages/core/src/axiom/brain/research_loop.py`

- 在 `final_verdict` 判定前增加：
  - `probes_count == 0` 且无 `executed_status_codes` → `EvidenceVerdict.INCONCLUSIVE`，reason `ZERO_PROBES`。
  - 不得落入 `REJECTED`。
- 保留 `RATE_LIMITED / TRANSPORT_FAILED / INCONCLUSIVE` 现有分支。
- `ResearchLoopResult` 增加 `reason_code: str = ""`（或复用现有字段），供 trace 写入。

**测试**：

- 空 mutation 队列、无请求 → `INCONCLUSIVE`，`probes_dispatched=0`。
- 429/transport error → 原语义不变。
- 有请求且无信号 → 仍可 `REJECTED`（但仅作为“无信号”，不是“安全”）。

## 3. D2/D4：拆分 boundary 与 finding

**文件**：`python/scripts/run_targeted_audit.py`、`audit/trace.py`、`audit/checkpoint.py`

- `run_targeted_audit.py`：
  - `REJECTED` 分支不再 `ResearchDecision(status="confirmed")`。
  - 改为 `ResearchDecision(status="boundary_held")` 仅当有目标控制证据；否则 `status="inconclusive"`、`boundary_verdict=not_assessed`。
  - `decision` 不再写 `finding_verdict`；finding 由 detector/verifier 结果单独产生。
- `trace.py`：
  - 写 `execution.boundary_verdict`、`execution.finding_verdict`。
  - 保留 `decision_status` 一版兼容；新消费者只读新字段。
- `checkpoint.py`：
  - 将 `execution.get("decision_status") == "vulnerable"` 改为优先读 `finding_verdict == "confirmed"`，回退旧字段。
- `canary_human_authorization_integration.py` 若读 `decision.status`，只接受 `AUTHORIZATION_GRANTED`，不受影响；需测试。
- `independent_verified` 只能由 `IndependentVerifier.verify()` / `FreshSandboxVerifier` 的签名结果写入；报告层不得手填 true。

**测试**：

- 零探测任务：`boundary_verdict=not_assessed`、`finding_verdict=null/inconclusive`。
- 策略拒绝：`execution.status=denied`、`authorization_decision.allowed=false`、`boundary_verdict=not_assessed`。
- 有目标控制证据：`boundary_verdict=held_by_target`。
- 旧 `decision_status` 仍存在但不被新逻辑用作确认。

## 4. D3：trace 合并 detector

**文件**：`run_targeted_audit.py`、`audit/trace.py`

- 在 `detector_outcome` 产生后，把摘要挂到 `case.metadata["detector"]`：
  - `probes_used`、`vulnerable_hits`、`findings`、`budget_exhausted`、`param_usage`、`status_codes`。
- `trace.finalize_task` 读取该 metadata，写：
  - `execution.loop_probes`
  - `execution.detector_probes`
  - `execution.requests`
  - `execution.detector_signal`
  - `execution.finding_verdict`
- 若 `detector_outcome.findings` 非空，不得写 `boundary_verdict=held_by_target` 或无信号结论。

**测试**：

- 0 loop probes + 2 detector probes → `requests=3`（含 baseline 时明确口径），不得 0。
- detector 有 candidate → trace 不得写“boundary held”。
- 全部无信号 → `signal=none`，仍不写 `not_vulnerable`。

## 5. D6：per-task 请求计数

**文件**：`run_targeted_audit.py`、`audit/trace.py`、`recon/campaign.py`（读取指标）

- 计数口径固定，且三部分必须互斥、可对账：
  - `baseline_requests`：每条 task 的基线请求（0/1，按实际代码）。
  - `loop_probes`：`ResearchLoopResult.probes_dispatched`。
  - `detector_probes`：`DetectionBatch.probes_used`。
  - `requests = baseline_requests + loop_probes + detector_probes`。
- `execution.jsonl` 写上述四个字段；`detection-metrics.json` 保留全局聚合，并可按 task 增加记录。
- `campaign.read_execution_metrics` 与 `read_detection_metrics` 不重复累加；以 `execution.jsonl` 的 `requests` 为 per-task 真相，全局指标只做对账。
- 对账：`sum(task.requests)` 与 `detection-metrics` + baseline 总和一致；若无法证明互斥/无遗漏，标 `requests_verified=false`，Phase 0 门不过。

**测试**：

- 0/0/0 → 0；0/0/2 → 2；1/0/2 → 3。
- 所有 task 的 `requests` 之和 = `detection-metrics.total` + baseline 总和（容差 0）。
- `www` 旧数据：修复后不得再出现 “0 probes + confirmed”。

## 6. D10：COVERED 必须有真实 check

**文件**：`reporting/models.py`、`run_targeted_audit.py`、`reporting/projector.py`

- `CoverageUnit` 增加 `checks: List[CoverageCheck]`：
  - `CoverageCheck(method: source|http|manual, result: str, evidence_ref: str)`
  - `check_refs` 保留，但必须能解析到 `checks`。
  - `source` 只能证明源码已检查；`http` 必须有真实请求/响应；`manual` 必须有人工记录。抓取页面 ≠ 参数已检测。
- `run_targeted_audit.py`：
  - 删除 `check_refs=[CHK-...]` 作为覆盖依据。
  - 每个 task 执行后写入至少一个 check：
    - HTTP：`method=http`、`result=signal/no_signal/blocked/error`、`evidence_ref=execution:<task_id>`。
    - 静态：`method=source`、`result=...`、`evidence_ref=<artifact>`。
  - 只有 `checks` 非空且 evidence 可解析时才 `COVERED`；否则 `BLOCKED/DEFERRED/PLANNED`。
- `CoverageLedger.compute_metrics`：`covered` 只统计有 checks 的单元；新增 `checks_missing` 计数。
- `projector.py`：`coverage-summary.md` 显示 checks 数；无 checks 不得写 100%。

**测试**：

- `www`/`yun` 旧场景：无 checks → 不再 100%。
- 静态单元：1 个 source check → 可 `COVERED`。
- HTTP 单元：无请求 → 不得 `COVERED`。
- `CHK-DETECTOR_SWEEP` 单独存在 → 不算 covered。

## 7. D11：COMPLETED 条件计算

**文件**：`reporting/models.py`、`run_targeted_audit.py`

- `RunStatus` 增加 `INCOMPLETE = "INCOMPLETE"`。
- `ResearchRun` 增加 `completion_reason: str = ""`。
- `run_targeted_audit.py:795`：
  - 所有 task 有终态、candidate 已处置、无 `in_progress/attempted_unknown`、无未解决 blocked task → `COMPLETED`。
  - 有 blocked task / 未终态 / 未处置 → `INCOMPLETE` + `completion_reason`。
  - 整个 run 在执行前被策略/边缘/授权停止 → `BLOCKED` + reason。
- `coverage_claim` 单独计算：`partial / declared_scope_complete / unknown`；`COMPLETED` 不自动等于 `declared_scope_complete`。

**测试**：

- 1 个 blocked task + 其余完成 → `INCOMPLETE`（固定；不得写 `COMPLETED`）。
- 全部 task 终态、候选已处置 → `COMPLETED`。
- 主页 405 预检停止 → `BLOCKED`。

## 8. D12：AST 最小提取修复

**文件**：`python/packages/core/src/axiom/ast/extractor.py`、`recon/tasks.py`

**根因（`[SEEN]`）**：

- `http.get(\`${this.hostServer}/rest/products/search?q=${t}\`)` 被解析为
  `{this.hostServer}/rest/products/search?q={t}`。
- `_extract_call` 要求 `path.startswith("/")`，因此整条被丢弃；
  或参数被记成 `t`/`this.hostServer`，而不是 query key `q`。

**最小修复**：

1. `_resolve_path_expression` 的 `template_string`：
   - 若规范化结果以 `{...}` 基址前缀开头且后续含 `/`，去掉前缀到第一个 `/`。
   - 丢弃基址参数（含 `.` 的 member expression），保留路径/query 参数。
2. `_extract_call`：
   - 不再仅因前缀不是 `/` 就丢弃；用“首个 `/` 之后”的路径。
   - 保留 method；无 method 默认 GET。
3. `tasks_from_js_files`：
   - 从 `endpoint.path` 的 query 串提取真实 key（如 `q`），与 `extracted_params` 合并。
   - 过滤不是 query key 的模板变量（如 `t`）和基址变量（如 `this.hostServer`）。

**验收（D12 独立于 Phase 1）**：

- 正向：fixture `http.get(\`${host}/rest/products/search?q=${term}\`)` → `GET`、`/rest/products/search?q={term}`、参数 `q`。
- 正向：绝对路径 `axios.get('/api/users?page=1')` → 参数 `page`。
- 负向：普通无关函数调用、不可解析动态表达式 → 不产生 `GET /` 噪声。
- 去重：同一路径多次出现只保留一个端点。
- 提取成功 ≠ 请求执行 ≠ 漏洞确认。
- 若必须引入 Route/Parameter 模型才能通过，A 标 `BLOCKED`，Phase 0 不通过。

## 9. D8：只审计

- 跟踪 `canary_*` 的 import/调用，确认是否对每个 task 或仅对 confirmed finding 调用。
- 产出 `docs/research/PHASE0-D8-CALL-AUDIT.md`：调用链、输入、输出、失败模式。
- 没有证据证明影响真值链 → 不进 P0.2 修复。
- 有证据 → 单列补丁，双方确认后加入。

## 10. 兼容与发布

- 新 run 严格；旧 artifacts `legacy_schema`；旧 `confirmed` → `legacy_unverified`，不删除、不回填。
- `decision_status` 保留一版别名；新字段 `boundary_verdict/finding_verdict` 优先。
- `execution.jsonl` / `coverage-summary.md` schema_version 递增；旧消费者回退。
- 不新增第二出口、不改变授权/速率。

## 11. 执行顺序

1. D12（否则 A/B/C 无法开始）
2. D1/D2/D4（零探测与语义拆分）
3. D3/D6（trace 合并与请求计数）
4. D10/D11（覆盖与完成）
5. A/B/C + N/N 追溯
6. D8 审计报告

## 12. Phase 0 门

- D1–D4、D6、D10–D12 测试通过。
- 零探测永不 confirmed；策略拒绝不冒充目标边界。
- A/B/C 通过；`N/N` 可追溯；请求数来自已验证数据源。
- `www/yun` 不再虚假 100%；全量测试 + `g01` 通过。
- 任何一项不成立：Phase 0 不通过，报告失败条件与证据。

# ADR 0014 — 多主机 Campaign 编排与跨运行去重

- **状态**：ENFORCED（`python/tests/test_campaign_contract.py`）
- **关联**：ADR 0005（单一出口）、ADR 0011（精确主机）、ADR 0012（原生 recon/派发）、ADR 0013（提交包）
- **日期**：2026-10-20

## 1. 问题

主链各段（probe / crawl / JS / AST / audit）都能单独运行，但多主机执行需要人工串 5 条命令：
每个主机要改 `--base-url`、手工拼 tasks、手工比对上次结果，且没有统一的停机条件。
这直接导致：漏跑、重复上报、被 WAF 拦了还在继续打。

## 2. 决策

### D1 — 单命令、逐主机、确定性目录

`python/scripts/campaign.py`：

```
campaign.py --hosts hosts.txt --out-root artifacts/<campaign> [--authorization-record ...]
  → <out>/<host>/recon/*           (probe + crawl)
  → <out>/<host>/js/ + js-manifest.jsonl
  → <out>/<host>/tasks.json
  → <out>/<host>/audit/*           (8 个交付物 + findings.json)
  → <out>/campaign-summary.md / campaign-state.json / campaign-ledger.json
```

主机**串行**处理（不用多进程并发打同一目标），全局 `--rate-limit` / `--max-concurrency`
限制所有出网。

### D2 — 未覆盖主机零请求

授权记录存在且不覆盖某主机（且非回环）时，标记
`skipped_not_covered / HOST_NOT_COVERED_BY_AUTHORIZATION_RECORD`，
**在任何物理请求之前**返回。回环地址按既有 RoE 语义豁免。

### D3 — 任务面来自 URL query + AST，按 base path 合并

- URL 资产：参数名取自 query（保序去重），保留首个 query 串（使 unauth/CORS 能命中真实形态）；
- JS 资产：`JSEndpointExtractor` 提取方法/路径/参数；
- 合并键为 `(method, path_without_query)`，参数取并集，`task_id` 重新确定性编号；
- 每主机任务数受 `--max-tasks-per-host` 硬限制。

### D4 — 跨运行去重底账

`campaign-ledger.json`：`fingerprint -> {host,title,verdict,severity,run_id,recorded_at}`。
运行前把已知 fingerprint 传入 `run_pipeline(known_fingerprints=...)`，
`BountyEligibilityGate` 的 Q5（IsNovel）据此拒绝历史重复项；运行后把本次全部 findings 写回。
底账损坏时 **fail loud**（`ValueError`），不静默重置。

### D5 — 停机只看物理观测

`execution.jsonl`（研究循环）+ `detection-metrics.json`（检测阶段，由
`BudgetedSession` 统计状态码/传输异常）合并后判定：

- `403/406/429` 累计 ≥ `--stop-on-waf` → `WAF_OR_RATE_LIMIT`；
- `probes >= 10` 且无响应占比 ≥ 50% → `TRANSPORT_FAILURE_RATE`；
- 触发后剩余主机标记 `stopped`，不发起任何请求。

### D6b — 按参数独立预算（P0-3）

- `--probes-per-param N`：每个参数独立预算，总预算仍由 `--max-probes` 封顶；
- `DetectionBatch.param_usage` 记录 `used/budget/exhausted`，写入 `detection-metrics.json`；
- 405 与 403/406/429 一并视为拦截信号，触发 `--stop-on-waf`。
  真实目标实测：`id` 参数 200 探测中 169 次 405，说明 CDN 已拦截；此时必须停，不得继续。
- **边缘拦截预检**：探针拿到主页 403/405/406/429 → `edge_blocked`，不爬取、不建任务、不出请求。

### D6 — 不自动提交

Campaign 只产出人工提交材料（`audit/BOUNTY-SUBMISSION.md` + 补证清单）。
提交仍由操作者在平台完成。

## 3. 强制执行点

| 组件 | 位置 |
|---|---|
| 编排 | `python/scripts/campaign.py` |
| 主机解析 / 底账 / 指标 / 停机 / 汇总 | `axiom/recon/campaign.py` |
| 任务面构造 | `axiom/recon/tasks.py` |
| 检测指标 | `axiom/oracle/dispatch.py`（`BudgetedSession` / `DetectionBatch`） |
| 审计写入 | `python/scripts/run_targeted_audit.py`（`detection-metrics.json`） |

## 4. 不变量

1. 每个主机独立 `ResearchScope`，主机间不共享 transport；
2. 未覆盖主机零请求；
3. 检测阶段每次物理请求都进入状态码统计（预算耗尽不虚增）；
4. 底账只追加事实，不删除历史；
5. Campaign 永不产生 CONFIRMED —— 该权力仍只属于 `PromotionGate`。

## 5. 已知边界

- 主机串行，暂无跨主机并行调度；
- `campaign-state.json` 只用于审计，不支持从中断点恢复；
- 检测指标只覆盖检测阶段；研究循环的指标仍来自 `execution.jsonl`；
- 检测预算按**端点**共享：多参数端点上单个算子可能耗尽预算（真实目标实测：
  6 参数页面 XSS 200 次探测仍未完成），此时只能记 `budget_exhausted`，
  不得把"没跑完"解释为"没有漏洞"。后续增量：按参数拆任务 / 按族分配预算。

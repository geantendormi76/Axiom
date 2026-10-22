# ADR 0016 — 真值链合同（Phase 0）

- **状态**：Draft for sign-off
- **日期**：2026-10-21
- **范围**：Phase 0；不建事件源，不改 Route/Parameter 模型
- **关联**：`docs/research/2026-10-REFACTOR-ROADMAP.md` v1.1、ADR 0005/0006/0007/0009/0011/0012/0013

## 1. 目的

让已有能力说真话：未测试不得写成已确认；无检查不得写成已覆盖；无终态不得写成已完成；策略拒绝不得冒充目标边界。

## 2. 执行事实

```text
task_planned       任务进入计划，不代表执行
request_attempted  已进入发送阶段，不代表目标收到
request_completed  传输层返回（成功或失败）
response_observed  观察到响应，不代表来源是应用
```

- `execution.status ∈ {not_executed, attempted_unknown, denied, failed, executed, partial}`
- `attempted_unknown`：请求可能已发出但事件未落盘；不得计为 0 请求，也不得计为已执行。
- 请求计数 `requests` 必须包含 loop 与 detector 的实际请求；无法证明时不得宣称可追溯（D6）。

## 3. 确认（I1）

```text
finding_verdict=confirmed
  ⇒ verification.status=reproduced
  ∧ verification.independent_verified=true（由 IndependentVerifier/FreshVerifier 写入，不得报告层手填）
  ∧ verification.rationale/evidence_refs 含独立执行事实
  ∧ verifier_id 与产生候选的组件 ID 不同
  ∧ verification.evidence_refs != [] 且绑定 current_run_id
  ∧ evidence_refs 含独立执行的请求/响应事实，并与候选一致
  ∧ execution.status=executed
  ∧ response_observed=true
  ∧ response_origin=application
  ∧ origin_evidence_refs 能具体支持 application 归因
  ⇒ promotion 不是必要条件
```

- `response_origin ∈ {application, edge, unknown}`，默认 `unknown`。
- 405/403 本身不能证明来源或安全；`origin unknown` → 不得 `confirmed`，转 `needs_validation` + `RESPONSE_ORIGIN_UNKNOWN`。
- `confirmed` 与 `promoted` 解耦：允许已确认未晋级；禁止无确认依据晋级。
- 独立验证不接受“ID 不同但复述生产者结论”；必须有独立复验事实。

## 4. 边界（I2）

```text
execution.status ∈ {not_executed, attempted_unknown}
  ⇒ finding_verdict != confirmed
  ∧ boundary_verdict = not_assessed
```

`boundary_verdict` **只表示目标侧控制边界**：

| 值 | 含义 | 证据 |
|---|---|---|
| `held_by_target` | 目标侧控制实际阻止了相关行为 | 执行后的控制行为证据 |
| `breached` | 目标侧控制被突破 | 现有不变量击穿证据 |
| `unknown` | 证据不足 | 保留未知 |
| `not_assessed` | 尚未评估 | 默认 |

授权/策略拒绝单独记录：

```text
execution.status=denied
∧ authorization_decision.allowed=false
∧ policy_evidence_refs != []
```

禁止：从零请求、任务拒绝、`REJECTED`、HTTP 405 推导 `held_by_target`。

## 5. 覆盖（D10）

```text
COVERED
  ⇒ checks[] 非空
  ∧ 每个 check 有 method ∈ {source,http,manual} / result / evidence_ref
  ∧ check_refs 能解析到这些 checks
```

- `source` check 只能支撑“源码已检查”，不能支撑“HTTP 已执行”。
- `http` check 必须有真实请求/响应证据；`manual` check 必须有人工审查记录。
- 抓取到页面不等于页面内参数都已检测；静态标签（如 `CHK-DETECTOR_SWEEP`）不算 check。
- `BLOCKED`：`unresolved` 非空 + `reason_code`；`DEFERRED`：reason；`PLANNED`：无 checks/evidence。
- 禁止把“任务已生成、页面已抓取、收到 405”自动算 covered。

## 6. Run 完成

```text
run_status ∈ {COMPLETED, INCOMPLETE, BLOCKED}
COMPLETED  ⇒ 所有 planned task 有终态
           ∧ 所有 candidate 已处置
           ∧ 无 in_progress / attempted_unknown
           ∧ 无未解决的 blocked task
INCOMPLETE ⇒ 本次研究已开展，但存在 blocked task / 未完成任务 / 未知执行结果
           ∧ incomplete_reason != []
BLOCKED    ⇒ 整个 run 在正常研究执行前被策略/边缘/授权整体停止 + reason
coverage_claim ∈ {none, partial, declared_scope_complete, unknown}
```

- 单个 task 的 `denied` 不得升级为 run `BLOCKED`；但存在 blocked task 时 run 为 `INCOMPLETE`。
- `blocked` 是 task/unit 的终态，不是 run 的 `COMPLETED` 条件。
- `COMPLETED` 不蕴含 `declared_scope_complete`；计划完成 ≠ 目标审计完成。

## 7. 旧产物

- 新 run 严格校验；旧 artifacts 标 `legacy_schema`，只读。
- 旧 `confirmed` 缺新证据 → `legacy_unverified`；不删除、不回填、不自动转成新确认。
- `FindingSchemaValidator` 已由 `ReportProjector` 调用；扩约束前先定义 legacy 分支。

## 8. 非目标

- 不建事件源/事件总线；不建六域状态机。
- 不建 Route/Parameter 模型（Phase 1）。
- 不新增检测器、Agent、Ledger、canary 模块。
- 不改变授权范围/出口。

## 9. 验收

- D1–D4、D6、D10–D12 的测试通过。
- 零探测永不 `confirmed`；策略拒绝不冒充目标边界。
- `COMPLETED` 必须由任务终态计算；`COVERED` 必须有真实 checks。
- Juice Shop A/B/C 在干净运行下通过；`N/N` 可追溯。
- 全量测试 + `g01` 通过。

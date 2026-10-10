# ADR 0010 — RoE 生产外部授权类型白名单与失败关闭契约 (Authorization Engagement-Type Whitelist & Fail-Closed Contract)

- **关联决策**：AD-07 (D7) — Real Authorized Target MVP Slice & Live Canary Boundary
  （`docs/adr/0007-live-canary-boundary.md`、`docs/adr/AXIOM-ARCHITECTURE-DECISIONS.md`）
- **类型**：D7 补充契约 (Supplementary Conformance Contract)，非对 D1–D7 v1.0-FROZEN 正文的修订
- **状态**：PROPOSED → ENFORCED (生产 `load_authorization_record()` 与 `RoEEnforcementGate` 已落地)
- **基准日期**：2026-10-06

---

## 1. 背景与缺口 (Context & Gap)

AD-07 (D7) 确立了外部真实目标金丝雀必须具备法定书面授权记录
(`CanaryAuthorizationRecord`)，并在 `CanaryAuthorizationRecord` 数据模型中将
`engagement_type` 列为可选字段（缺省 `"READ_ONLY_CANARY"`）。但 D7 正文与判定矩阵
**未明确定义 `engagement_type` 的取值白名单**，也未规定当 `engagement_type` 为
非 `READ_ONLY_CANARY` 值时 RoE 门禁该如何判定。

生产实现中存在两处理论缺口：

- `load_authorization_record()`（`axiom.brain.scope`）仅把 `engagement_type` 原样透传
  给 `CanaryAuthorizationRecord`，**不校验其是否为受支持的生产外部授权类型**；调用方
  可传入 `"FULL_ACCESS"`、空串、大小写/拼写错误值乃至非字符串，加载器一律接受。
- `RoEEnforcementGate.assert_allowed()` 在 `engagement_type` 非 `"READ_ONLY_CANARY"` 时，
  完全退化为仅依赖 `ResearchScope.allowed_methods` 白名单成员判断——只要调用方把写方法
  （`POST`/`PUT`/`PATCH`/`DELETE`）写入 `allowed_methods`，外部目标的破坏性请求即可通过门禁，
  违反 Fail-Closed 底线。

后果：一条 `engagement_type="FULL_ACCESS"` 的授权记录，即便没有正式生产契约，也能凭
`allowed_methods` 配置放行外部目标的 DELETE 等破坏性动作。本 ADR 作为 D7 的**版本化
补充契约**落档，正式确立生产外部授权的 `engagement_type` 白名单与失败关闭契约，不重写
D1–D7 既有决策正文，保持可追溯关联。

## 2. 决策 (Decision)

### 2.1 唯一受支持的生产外部授权类型

对于**生产外部执行**（非本地回环目标），`engagement_type` 的受支持集合为且仅可为：

```
{"READ_ONLY_CANARY"}
```

`FULL_ACCESS` 及其他任何值（含空串、大小写/拼写错误、非字符串）**均无正式生产契约**，
不得用于生产外部执行。

### 2.2 加载器契约 (`load_authorization_record`)

- `engagement_type` **缺失**时，保持缺省值 `"READ_ONLY_CANARY"`（属白名单内，合法）。
- `engagement_type` **显式提供**但满足下列任一情形时，立即抛出 `ValueError`（Fail-Closed，
  不透传、不降级、不伪造）：
  - 非字符串类型（如 `int`、`None`、`list` 等）；
  - 不在 `_SUPPORTED_ENGAGEMENT_TYPES` 白名单内（含 `""`、`"read_only_canary"`、
    `"READ_ONLY_CANARYY"`、`"FOO"`、`"FULL_ACCESS"` 等）。

### 2.3 门禁契约 (`RoEEnforcementGate.assert_allowed`)

在**最终**外部目标校验路径（步骤 4，非本地回环目标、记录存在性之后），新增
`engagement_type` 白名单校验，且**必须优先于 `allowed_methods` 成员判断**：

- 若 `scope.authorization_record is not None` 且
  `scope.authorization_record.engagement_type not in _SUPPORTED_ENGAGEMENT_TYPES`：
  - 无论 `allowed_methods` 是否包含写方法、无论授权时间窗口是否有效、无论域名是否覆盖，
    一律抛出 `AuthorizationPrerequisiteError` Fail-Closed，拒绝外部目标执行。
- 该校验**不得被调用方配置绕过**：即使调用方把 `POST`/`PUT`/`PATCH`/`DELETE` 全部写入
  `allowed_methods` 且 `allow_destructive=True`，非白名单的 `engagement_type` 也必须拒绝。
- 本地回环目标（`127.0.0.1` / `localhost` / `::1`）仍按原有策略免授权，本校验不影响之。

### 2.4 既有不变量保持

- `READ_ONLY_CANARY` 的 `GET`/`HEAD` 硬上限（ADR 0009）保持不变。
- 授权有效期窗口铁律（ADR 0008，闭区间 `[authorized_at, valid_until]`）保持不变。
- 域名作用域、排除路径、破坏性动作与本地回环策略保持不变。

## 3. 强制执行点 (Enforcement)

- 组件 `axiom.brain.scope.load_authorization_record()`：新增模块级白名单
  `_SUPPORTED_ENGAGEMENT_TYPES` 与 `_DEFAULT_ENGAGEMENT_TYPE`；在构造
  `CanaryAuthorizationRecord` 前校验 `engagement_type`。
- 组件 `axiom.brain.scope.RoEEnforcementGate.assert_allowed()`：在步骤 4 外部目标校验
  中、`allowed_methods` 成员判断之前，新增 `engagement_type` 白名单 Fail-Closed 校验。

单一实现点：不在 `HttpTransport`、`CurlToolAdapter` 或检测器中重复此业务规则。

## 4. 不变量与测试 (Invariants & Tests)

- `test_K_unsupported_engagement_types_fails_closed`
  （`python/tests/test_authorization_loader_contract.py`）：显式提供 `""`、
  `"read_only_canary"`、`"READ_ONLY_CANARYY"`、`"FOO"`、`"FULL_ACCESS"` 时，
  `load_authorization_record` 必须抛 `ValueError`。
- `test_J_missing_engagement_type_defaults_to_read_only_canary`：缺失 `engagement_type`
  时仍为 `"READ_ONLY_CANARY"`，且只读硬上限不放宽。
- `test_gate_rejects_unknown_engagement_type_for_external_target`
  （`python/tests/test_d6_live_canary_negative_contract.py`）：直接构造
  非白名单 `engagement_type` 且 `allowed_methods` 包含全部写方法的范围，门禁仍须抛
  `AuthorizationPrerequisiteError` 拒绝外部执行。
- `test_roe_allowed_destructive_when_authorized`（`gate-1-04`，
  `python/tests/test_aimy_a4_next7_reasoning_mapping.py`）：外部 `FULL_ACCESS` + `DELETE`
  必须被规划器 RoE 一票否决（`len(plans) == 0`）。
- `test_destructive_risk_penalty_orders_lower`（`gate-1-07`）：在**本地回环**主机上验证
  规划层风险排序不变量，将规划排序与外部授权分离，不以测试替身证明真实授权通过。

## 5. 影响 (Impact)

- 仅影响附带授权记录的**外部（非本地回环）**目标路径；本地回环
  (`127.0.0.1`/`localhost`/`::1`) 仍按原有策略免授权。
- 原有 `READ_ONLY_CANARY` 只读硬上限、授权有效期窗口、域名范围、排除路径、破坏性动作
  与本地回环策略保持不变。
- 不修改 HTTP 传输层，不产生任何网络请求。

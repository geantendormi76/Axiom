# ADR 0008 — RoE 授权有效期窗口铁律 (Authorization Effectiveness Window)

- **关联决策**：AD-07 (D7) — Real Authorized Target MVP Slice & Live Canary Boundary
  （`docs/adr/0007-live-canary-boundary.md`、`docs/adr/AXIOM-ARCHITECTURE-DECISIONS.md`）
- **类型**：D7 补充契约 (Supplementary Conformance Contract)，非对 D1–D7 v1.0-FROZEN 正文的修订
- **状态**：PROPOSED → ENFORCED (生产 `RoEEnforcementGate` 已落地)
- **基准日期**：2026-10-06

---

## 1. 背景与缺口 (Context & Gap)

AD-07 (D7) 确立了外部真实目标金丝雀的"五个定海神针"，并要求物理发包前必须具备
法定书面授权记录（`CanaryAuthorizationRecord`）。`CanaryAuthorizationRecord` 数据模型
将 `authorized_at`（签发/生效时刻）与 `valid_until`（失效时刻）列为**必填字段**，但 D7
正文与判定矩阵**未明确定义这两个时间字段的语义与强制执行点**。

生产实现 `RoEEnforcementGate.assert_allowed()` 在补全前仅校验：① 域名作用域 ② 动词
白名单/破坏性 ③ 排除路径 ④ 记录存在性与 `is_valid_for(host)` 覆盖性，**完全未解析或
比较任何时间字段**。即：一条已过期或尚未生效的授权仍可通过门禁——违反 Fail-Closed 底线。

本 ADR 作为 D7 的**版本化补充契约**落档，不重写 D1–D7 既有决策正文，保持可追溯关联。

## 2. 决策 (Decision)

在外部授权校验路径（非本地回环目标、记录存在性与域名覆盖性验证之后），正式引入
**授权有效期窗口铁律**：

- 授权生效必须满足闭区间约束：`authorized_at <= now <= valid_until`。
- 时间比较统一以 **UTC** 为基准。
- 生效时刻与失效时刻**均包含**在合法窗口内（闭区间两端合法）。
- 时间字段必须是**可解析、具明确 UTC 时区语义的 ISO-8601 时间**。
- 下列情形一律 **Fail-Closed**，抛出 `AuthorizationPrerequisiteError`，**不得降级为通过**：
  - 时间格式非法；
  - 缺少时区信息；
  - 非 UTC 时区；
  - 窗口自身无效（`authorized_at > valid_until`）；
  - 当前 UTC 时间位于窗口之外（过期 `valid_until < now` 或尚未生效 `now < authorized_at`）。
- 不生成、补全或伪造授权记录。

## 3. 强制执行点 (Enforcement)

组件：`axiom.brain.scope.RoEEnforcementGate.assert_allowed()`
在步骤 4（记录存在性 + `is_valid_for(host)`）之后新增**步骤 5**：
调用 `_assert_authorization_in_effect_window(record)`。
新增纯函数 `_parse_authorization_timestamp()` 负责严格 ISO-8601/UTC 解析。

## 4. 不变量与测试 (Invariants & Tests)

- `test_07_expired_authorization_record_is_strictly_rejected`：`valid_until` 已过期，
  其余门禁条件均合法 → 必须拒绝。
- `test_08_future_authorized_at_record_is_strictly_rejected`：`authorized_at` 未到，
  其余门禁条件均合法 → 必须拒绝。
- 测试使用静态、确定的 UTC 时间值（历史/未来锚点），不依赖真实时钟、真实目标或
  脆弱短时间窗口。

## 5. 影响 (Impact)

- 仅影响外部（非本地回环）目标的路径；本地回环 (`127.0.0.1`/`localhost`/`::1`) 仍按
  原有策略免授权。
- 原有域名范围、HTTP 方法、排除路径、破坏性动作与本地回环策略保持不变。
- 不修改 HTTP 传输层，不产生任何网络请求。

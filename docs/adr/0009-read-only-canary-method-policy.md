# ADR 0009 — READ_ONLY_CANARY 只读授权方法硬上限 (Read-Only Canary Method Policy)

- **关联决策**：AD-07 (D7) — Real Authorized Target MVP Slice & Live Canary Boundary
  （`docs/adr/0007-live-canary-boundary.md`、`docs/adr/AXIOM-ARCHITECTURE-DECISIONS.md`）
- **类型**：D7 补充契约 (Supplementary Conformance Contract)，非对 D1–D7 v1.0-FROZEN 正文的修订
- **状态**：PROPOSED → ENFORCED (生产 `RoEEnforcementGate` 已落地)
- **基准日期**：2026-10-06

---

## 1. 背景与缺口 (Context & Gap)

AD-07 (D7) 准则 3（只读优先与破坏性硬拦截）在文字上确立外部金丝雀默认**只读优先**，
"仅允许 `GET` / `HEAD` 或只读探针"。但生产实现 `RoEEnforcementGate.assert_allowed()` 的
HTTP 方法判定**仅依赖 `ResearchScope.allowed_methods` 白名单成员命中**：

- `ResearchScope.is_method_allowed()`（`axiom.brain.scope`）只做 `method.upper() in allowed_methods`
  的成员判断；
- `RoEEnforcementGate.assert_allowed()` 在命中白名单后直接放行，**从不读取
  `CanaryAuthorizationRecord.engagement_type`**；
- `ResearchScope.allowed_methods` 可由调用方**任意显式配置**（`__post_init__` 仅做 `.upper().strip()`
  归一，不注入语义约束）。

后果：一条 `engagement_type="READ_ONLY_CANARY"` 的有效授权记录，只要调用方在 `allowed_methods`
中列出 `POST`/`PUT`/`PATCH`/`DELETE`（乃至 `OPTIONS`），这些写方法即被门禁放行——
"只读优先"语义被白名单配置静默绕过。本 ADR 作为 D7 的**版本化补充契约**落档，
明确 READ_ONLY_CANARY 的方法硬上限，不重写 D1–D7 既有决策正文，保持可追溯关联。

## 2. 决策 (Decision)

对于 `authorization_record.engagement_type == "READ_ONLY_CANARY"` 的范围，正式确立
**只读方法硬上限 (Read-Only Hard Method Cap)**：

- **硬上限集合**：仅 `GET` 与 `HEAD` 满足 READ_ONLY_CANARY 的方法层面要求。
- **白名单只能缩小、不能扩大**：`allowed_methods` 只能进一步**缩小**允许范围，
  不得把硬上限之外的方法（`POST`/`PUT`/`PATCH`/`DELETE`/`OPTIONS` 及其他）变成合法研究方法。
- **写方法强制拒绝**：`POST`、`PUT`、`PATCH`、`DELETE` 以及其他不在硬上限内的方法，
  即使出现在 `allowed_methods` 中，也**必须被拒绝**。
- **不得通过其他配置获得写权限**：READ_ONLY_CANARY 不得通过 `allow_destructive`
  或其他任何调用方配置获得写方法权限（硬上限仅由 `engagement_type` 决定，与
  `allow_destructive` 无关）。
- **HTTP 层限制 ≠ 业务无副作用**：`GET`/`HEAD` 仅表示满足 HTTP 方法层面的限制，
  **不等于**证明对应业务操作绝无副作用；具体路径仍须遵循授权范围、排除项与任务策略
  （即 GET/HEAD 仍须通过通用白名单校验，且可能因排除路径被拒）。
- **其他 engagement_type 不变**：本硬上限仅适用于 READ_ONLY_CANARY；其他
  `engagement_type` 的现有行为不在本契约内任意重定义。

异常体系保持兼容：

- `DELETE` 违反硬上限 → 抛出 `DestructiveActionBlockedError`（继承自
  `RoEBoundaryViolationError`），与现有破坏性动作异常体系兼容；
- 其余违反硬上限的方法（`POST`/`PUT`/`PATCH`/`OPTIONS` 等）→ 抛出
  `RoEBoundaryViolationError`。

## 3. 强制执行点 (Enforcement)

组件：`axiom.brain.scope.RoEEnforcementGate.assert_allowed()`
在步骤 2（动词白名单与破坏性动作硬校验）**的通用 `allowed_methods` 成员判断放行之前**，
新增 READ_ONLY_CANARY 硬上限校验：

- 若 `scope.authorization_record is not None` 且
  `scope.authorization_record.engagement_type == "READ_ONLY_CANARY"`：
  - `GET`/`HEAD` → 放行至后续通用白名单校验（若其不在 `allowed_methods` 仍必须被拒）；
  - 其他方法 → 按第 2 节异常体系直接拒绝。
- 该校验不改变已有域名检查、排除路径检查、授权时间窗口校验、本地回环策略、scheme
  限制及凭据隔离；不影响非 READ_ONLY_CANARY 授权类型的现有策略。
- 单一实现点：不在 `HttpTransport`、`CurlToolAdapter` 或检测器中重复此业务规则。

## 4. 不变量与测试 (Invariants & Tests)

- `test_read_only_canary_rejects_write_verbs_even_when_whitelisted`
  （`python/tests/test_d6_live_canary_negative_contract.py`）：
  构造其余条件完全合法（域名在范围内、窗口有效、路径未排除）且
  `allowed_methods` 显式包含 `POST/PUT/PATCH/DELETE` 的 READ_ONLY_CANARY 范围，
  逐方法（独立 `subTest`）断言 `POST`/`PUT`/`PATCH`/`DELETE` 均被拒绝，
  `GET` 仍允许；并验证 `HEAD` 在白名单内时允许。直接调用
  `RoEEnforcementGate.assert_allowed()`，不发送任何 HTTP 请求。

## 5. 影响 (Impact)

- 仅影响附带 `engagement_type == "READ_ONLY_CANARY"` 授权记录的范围；
  未附带该记录的范围（如本地回环 `127.0.0.1`/`localhost`/`::1` 常见免授权场景）行为不变。
- 原有域名范围、排除路径、破坏性动作与本地回环策略保持不变。
- 不修改 HTTP 传输层，不产生任何网络请求。

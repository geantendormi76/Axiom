# Canary Authorization Boundary Contract Audit

> **Document Status**: `CONTRACT-DEFINITION / READ-ONLY`
> **Generated**: 2026-10-10 (Asia/Tokyo)
> **Repository**: `/home/zhz/Axiom`
> **Predecessor**: `docs/ai/PHASE6-CANARY-READINESS.md` (Phase 6 readiness decision prep)
> **Constraint**: 本文档**仅定义授权契约**，**不生成真实授权**、**不修改任何生产代码 / 测试 / ADR**、
> **不访问网络**、**不执行 Canary**、**不自动批准**、**不新增 Atomic Task 编号**。

---

## 0. Authority Source (本契约依据)

```text
优先级 1  物理代码与测试证据（ADR 0007/0008/0009/0010/0011 强制执行点）
优先级 2  ADR Register：
          - 0007 Live Canary Boundary（双轨分立 / 七个一 / 只读优先 / 公网保鲜 / 法律否决）
          - 0008 Authorization Effectiveness Window（有效期闭区间 [authorized_at, valid_until]）
          - 0009 Read-Only Canary Method Policy（GET/HEAD 硬上限）
          - 0010 Engagement-Type Whitelist Fail-Closed（仅 {READ_ONLY_CANARY}）
          - 0011 Host Scope Exact-Match（精确匹配 + authorized_subdomains 显式清单）
优先级 3  已认证阶段退出证据（A0–A17 封板；47 项核心联合回归）
优先级 4  `docs/ai/PHASE6-CANARY-READINESS.md`（Phase 6 准入 / 退出 / 开放决策）
优先级 5  `HANDOFF.md`（Phase 6 状态 `[BLOCKED]`，授权 A–D 条件）
```

> 约束要点：本契约**定义**未来人工授权产物 `configs/local/authorized_canary.json` 的形状与语义，
> 但**不创建该文件**——它属于未来人工授权产物，当前只定义契约、不生成授权。

---

## 1. Authorization Artifact Definition

未来人工授权产物 `configs/local/authorized_canary.json` **必须**包含以下字段（契约形状，非真实实例）：

```jsonc
{
  // --- operator identity ---
  "authorization_id":   "STR-<uuid-or-manual-label>",   // 唯一授权标识
  "operator_identity":  {                                // 谁发起 / 谁操作
    "human_operator_id":  "<研究员 ID>",
    "role":               "canary_operator",
    "tenant_id":          "<低权限 / 匿名租户>"
  },

  // --- target scope ---
  "target_domain":      "ikuai8.com",                    // 授权根主机（精确匹配）
  "authorized_subdomains": [],                           // 显式授权子域清单（默认空，不隐式授权）
  "included_subdomains":  [],                            // 运行时范围（取交集，只能收紧）
  "excluded_paths":     ["/logout", "/pay", "/admin"],   // 强制排除路径

  // --- allowed methods ---
  "allowed_methods":    ["GET", "HEAD"],                 // 只读硬上限（ADR 0009）
  "allow_destructive":  false,                           // 破坏性动词默认否决

  // --- expiration ---
  "engagement_type":    "READ_ONLY_CANARY",              // 白名单 Fail-Closed（ADR 0010）
  "authorized_at":      "<ISO-8601 UTC>",                // 有效期起点
  "valid_until":        "<ISO-8601 UTC>",                // 有效期终点（闭区间，ADR 0008）

  // --- human approval reference ---
  "approved_by":        "<人工安全研究员 ID>",            // 谁批准
  "approved_at":        "<ISO-8601 UTC>",                // 何时批准
  "approval_reference": "<审计 / 平台授权单号>",          // 批准什么范围的引用
  "scope_statement":    "<明确目标 / 子域 / 方法 / 排除路径 / 速率 / 停止条件>"
}
```

### 字段契约约束（不落地代码，仅定义语义）
- `engagement_type` 必须 `∈ {READ_ONLY_CANARY}`；非白名单值 Fail-Closed（ADR 0010）。
- `allowed_methods` 受 `GET`/`HEAD` 硬上限约束（ADR 0009）；`allow_destructive` 默认 `false`。
- `authorized_at ≤ now ≤ valid_until` 闭区间判定（ADR 0008）。
- `authorized_subdomains` 默认空集合，**不隐式授权任何子域**；每个条目为完整规范化主机名、禁止通配符（ADR 0011）。
- `target_domain` 与 `included_subdomains` 在外部目标上**取交集**：运行时范围只能收紧不能扩大（ADR 0011 §2.2）。
- 主机名规范化为纯字符串运算（小写 / 去首尾空白 / 去尾随点），**不做 DNS 查询**（ADR 0011 §2.3）。

---

## 2. Authority Boundary (权限边界)

```text
┌──────────────────────────────────────────────────────────────────┐
│  Pi (研究方向 / Control Plane)                                     │
│  - 接受人类研究员方向性提示词（如 `/canary [target]`）              │
│  - 派发生命周期受控的单步金丝雀任务（--max-tasks 1）               │
│  - 职责：思考 / 猜想 / 生成实验方案 / 激活特定 Skill               │
│  - 地位：LLM proposal ≠ technical fact（假说不是事实）            │
│  - 边界：不自行授权、不扩大范围、不自动提交                        │
└────────────────────────────┬─────────────────────────────────────┘
                             │ 方向性指令（非授权）
                             ▼
┌──────────────────────────────────────────────────────────────────┐
│  Axiom (受限执行 / Data Plane)                                     │
│  - 仅在有显式授权记录 (CanaryAuthorizationRecord) 时执行           │
│  - 强制执行：D2 能力门禁 → RoE 交战门禁 → CurlToolAdapter          │
│  - 单一物理出口：POSIX curl（-K 凭据隔离），无裸 Socket             │
│  - 职责：决定「能不能发包、发什么包、记录什么真值」                 │
│  - 边界：无凭证 / 过期 / 越界 / 非白名单 engagement_type →         │
│          Fail-Closed 拦截（不降级、不伪造、不旁路）                 │
└────────────────────────────┬─────────────────────────────────────┘
                             │ 物证 (raw_bytes + SHA256)
                             ▼
┌──────────────────────────────────────────────────────────────────┐
│  Human (最终授权 / Human-in-the-Loop)                              │
│  - 最终授权签字：确认目标 / 子域 / 方法 / 排除路径 / 速率 / 停止   │
│  - 独立复验签署（originator != verifier）                          │
│  - BOUNTY-SUBMISSION.md 草稿物理复现后手动提交                     │
│  - 地位：系统定位为「证据固化与草稿准备机架」，非自动化提交机器人   │
│  - 边界：技术确权 (CONFIRMED) ≠ 赏金资格 (ELIGIBLE) ≠ 自动提交      │
└──────────────────────────────────────────────────────────────────┘
```

**三层职责铁律**：
- **Pi**：研究方向。可发起任务，但**不授权**——授权由人工与显式记录赋予。
- **Axiom**：受限执行。无显式授权记录即 Fail-Closed；不自行决定范围、不旁路门禁。
- **Human**：最终授权。签字确认范围并执行独立复验与手动提交。

---

## 3. Missing Authorization Behavior (缺失授权行为)

```text
输入：Canary 执行请求
校验：是否存在有效 CanaryAuthorizationRecord
      （记录存在 ∧ engagement_type 白名单 ∧ 方法只读 ∧ 有效期生效 ∧
       主机精确匹配 ∧ 运行时范围⊆授权范围 ∧ 排除路径命中）
      │
      ├─ 全部为真 ───────────────► ALLOW（进入执行）
      │
      └─ 任一为假 / 记录缺失 ─────► BLOCKED（禁止执行）
```

### 没有授权记录（或记录无效）时的状态
- **状态**：`BLOCKED`
- **禁止**：`execution`（不发包、不触网、不记录物理物证）。
- **强制行为**：RoE 门禁在触网前一毫秒抛出 `AuthorizationPrerequisiteError` / `OutOfScopeError`，
  Fail-Closed——**不降级、不伪造、不旁路**（ADR 0010 §2.3 / ADR 0011 §2.2）。
- **无效情形覆盖**（任一即 `BLOCKED`）：
  - `configs/local/authorized_canary.json` 不存在；
  - 仅有示例模板 `configs/examples/authorized_canary.example.json`（自注「非真实授权证明」且已过期 `2026-01-02`）；
  - `engagement_type` 非 `READ_ONLY_CANARY`；
  - `now` 不在 `[authorized_at, valid_until]` 闭区间；
  - 目标主机未精确匹配 `target_domain` 且未列入 `authorized_subdomains`；
  - 请求方法超出 `GET`/`HEAD` 硬上限或 `allow_destructive=true` 且无二级书面许可；
  - 请求路径命中 `excluded_paths`。

### 纪律（本契约期间未违反）
- **[COMPLIANCE]** 未创建 `configs/local/authorized_canary.json`（仅定义契约，不生成授权）。
- **[COMPLIANCE]** 未以示例模板 / 过期记录 / 未确认网页信息推断或升格为真实授权。
- **[COMPLIANCE]** 未触发任何网络、DNS、扫描或实弹请求；未执行 Canary。

---

## 4. Canary Entry Gate (准入门禁)

```text
┌──────────────────────────────────────────────────────────────────┐
│  Canary Entry Gate 输入                                            │
│  ┌────────────────┐  ┌──────────────┐  ┌───────────────────────┐  │
│  │ Artifact       │  │ Scope        │  │ RoE                   │  │
│  │ Authorization  │  │ ResearchScope│  │ RoEEnforcementGate    │  │
│  │ Record         │  │              │  │                       │  │
│  │ (canonical)    │  │ target_domain│  │ 步骤1 运行时范围精确   │  │
│  │                │  │ included_    │  │   匹配 + 规范化        │  │
│  │ engagement_    │  │ subdomains   │  │ 步骤4 授权记录覆盖     │  │
│  │ type / methods │  │ excluded_    │  │   is_valid_for()      │  │
│  │ / validity     │  │ paths        │  │                       │  │
│  └────────────────┘  └──────────────┘  └───────────────────────┘  │
│                                                                  │
│  ┌──────────────────────────────────────────────────────────┐    │
│  │ Verifier Readiness                                        │    │
│  │ • FreshSandboxVerifier 全新会话重放能力                    │    │
│  │ • IndependentVerifier 身份隔离 (originator != verifier)    │    │
│  │ • PromotionGate single promotion edge                      │    │
│  └──────────────────────────────────────────────────────────┘    │
└───────────────────────────────┬──────────────────────────────────┘
                                │ 全部校验为真
                                ▼
                     ┌──────────────────────┐
                     │  ALLOW  → 执行 Canary │
                     │  BLOCK  → Fail-Closed │
                     └──────────────────────┘
                                │
                                ▼
                     物证 → 双盲复验 → 晋级 → 人工终审提交
```

### 输入 / 输出契约
- **输入**：`Authorization Artifact` + `Scope` + `RoE` + `Verifier readiness`。
- **判定**：四项输入**同时**满足 → `ALLOW`；任一缺失或校验失败 → `BLOCK`。
- **输出**：
  - `ALLOW`：进入执行（受 `--max-tasks 1`、Rate ≤ 1 req/s 约束）。
  - `BLOCK`：Fail-Closed 拦截，记录阻断原因（`block_reason`），**不执行、不触网**。

---

## 5. Audit Evidence (审计证据)

Phase 6 放行（ROADMAP Phase 6 Exit Gate）必须留存以下审计证据；本契约**定义证据要素**，
**不伪造、不生成真实批准记录**：

```text
[ ] 谁批准 (Who)
      approved_by = <人工安全研究员 ID>
      operator_identity.human_operator_id = <操作员 ID>
      独立复验签署者 verifier_id ≠ originator（ADR 0007 准则 4）

[ ] 何时批准 (When)
      approved_at = <ISO-8601 UTC>
      授权有效期窗口 authorized_at … valid_until 闭区间生效（ADR 0008）

[ ] 批准什么范围 (What scope)
      target_domain = <根主机，精确匹配>
      authorized_subdomains = <显式子域清单，默认空>
      included_subdomains = <运行时范围，⊆ 授权范围>
      allowed_methods = [GET, HEAD]（只读硬上限，ADR 0009）
      excluded_paths = <强制排除路径>
      engagement_type = READ_ONLY_CANARY（白名单 Fail-Closed，ADR 0010）
      scope_statement = <目标 / 子域 / 方法 / 排除路径 / 速率 / 停止条件>
```

### 证据核验门槛（ROADMAP Phase 6 Exit Gate）
1. Explicit authorization record 存在且有效（人工批准 A–D 条件全真）。
2. Zero out-of-scope requests（零越界物理出网记录）。
3. Fresh verification reproduced on live wire（公网全新会话稳定复现）。
4. Human review record certified（人工复核记录获认证）。

> 当前状态：`configs/local/authorized_canary.json` **不存在**；唯一示例已过期且自注
> 「非真实授权证明」——**不满足门槛 1**，Phase 6 维持 `[BLOCKED]`。

---

### 本契约纪律核对
- ✅ 仅新增 `docs/ai/CANARY-AUTHORIZATION-CONTRACT.md`。
- ✅ 未修改 `python/packages/core/**`、`python/tests/**`、`docs/adr/**`、`HANDOFF.md`、`AXIOM-ROADMAP.md`。
- ✅ 未创建 `configs/local/authorized_canary.json`（仅定义契约形状，不生成授权）。
- ✅ 不执行代码重构；不新增 Atomic Task 编号。
- ✅ 不访问网络；不做 live target；不执行 Canary；不自动批准。

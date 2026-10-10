# Canary Gate Verification Contract Audit

> **Document Status**: `CONTRACT-DEFINITION / READ-ONLY`
> **Generated**: 2026-10-10 (Asia/Tokyo)
> **Repository**: `/home/zhz/Axiom`
> **Predecessors**:
> - `docs/ai/CANARY-AUTHORIZATION-CONTRACT.md` (Authorization Artifact + boundary + missing-auth BLOCKED)
> - `docs/ai/PHASE6-CANARY-READINESS.md` (Phase 6准入 / 退出 / 开放决策)
> **Constraint**: 本文档**仅定义 Gate 验证契约**，**不生成授权文件**、**不执行 Canary**、**不访问网络**、
> **不自动批准**、**不修改任何生产代码 / 测试 / ADR**、**不新增 Atomic Task 编号**。

---

## 0. Authority Source (本契约依据)

```text
优先级 1  物理代码与测试证据（ADR 0007/0008/0009/0010/0011 强制执行点）
优先级 2  ADR Register：
          - 0007 Live Canary Boundary（双轨分立 / 七个一 / 只读优先 / 公网保鲜 / 法律否决）
          - 0008 Authorization Effectiveness Window（有效期闭区间）
          - 0009 Read-Only Canary Method Policy（GET/HEAD 硬上限）
          - 0010 Engagement-Type Whitelist Fail-Closed（仅 {READ_ONLY_CANARY}）
          - 0011 Host Scope Exact-Match（精确匹配 + authorized_subdomains 显式清单）
优先级 3  已认证阶段退出证据（A0–A17 封板；47 项核心联合回归）
优先级 4  CANARY-AUTHORIZATION-CONTRACT.md（授权物形 + 边界 + 缺失授权 BLOCKED）
优先级 5  PHASE6-CANARY-READINESS.md（Phase 6 准入/退出/开放决策）
优先级 6  HANDOFF.md（Phase 6 状态 [BLOCKED]，授权 A–D 条件）
```

> 核心命题：**Authorization Artifact 不是放行唯一条件**。任何 Canary 执行前必须顺序通过
> **Scope Validator → RoE Enforcement → Independent Verification** 三重验证，任一失败即 Fail-Closed。

---

## 1. Gate Chain Definition (门禁链)

```text
Authorization Artifact
        |
        |  canonical CanaryAuthorizationRecord
        |  (engagement_type 白名单 ∧ 方法只读 ∧ 有效期生效 ∧ 审批引用存在)
        v
Scope Validator
        |
        |  target_domain 精确匹配 ∧ included_subdomains ⊆ authorized_subdomains
        |  excluded_paths 命中校验 ∧ 主机名规范化（纯字符串，不做 DNS）
        v
RoE Enforcement
        |
        |  步骤1 运行时范围精确匹配 + 规范化
        |  步骤4 授权记录覆盖 is_valid_for() == True
        |  取交集：运行时范围只能收紧不能扩大
        v
Independent Verification
        |
        |  FreshSandboxVerifier 全新会话重放能力就绪
        |  IndependentVerifier 身份隔离 (originator != verifier)
        |  PromotionGate single promotion edge 就绪
        v
Canary Execution Permission
        |
        ├─ 四步全部为真 ───────► ALLOW（受 --max-tasks 1 / Rate ≤ 1 req/s 约束）
        │
        └─ 任一为假 ─────────► BLOCK（Fail-Closed，记录 block_reason）
```

### 门禁链判定（布尔合取）
```text
ALLOW = ArtifactValid ∧ ScopeValid ∧ RoEValid ∧ VerifierReady
BLOCK = ¬ALLOW  （即任一因子为假 → 整体 BLOCK）
```
- **Authorization Artifact** 为必要非充分条件——提供"谁批准 / 何时 / 范围"，但**不直接放行**。
- **Scope / RoE / Verifier** 为独立的三重验证，任何一重失败均使 `ALLOW = false`。

---

## 2. Fail Closed Rules (失败关闭)

```text
任何一步失败 ──► ALLOW = false ──► 状态 BLOCKED
```

### 强制语义（Fail-Closed，不降级 / 不伪造 / 不旁路）
- **任一因子缺失或校验失败** → `ALLOW = false`，进入 `BLOCKED`，**不发包、不触网、不记录物证**。
- **RoE 门禁**在触网前一毫秒拦截，抛 `AuthorizationPrerequisiteError` / `OutOfScopeError`。
- **非白名单 `engagement_type`** 不得被 `allowed_methods` 配置绕过（ADR 0010 §2.3）。
- **主机未精确匹配** 且未列入 `authorized_subdomains` → 拒绝（ADR 0011 §2.2）。
- **运行时范围 > 授权范围** → 拒绝（取交集，只能收紧不能扩大）。
- **验证器未就绪**（新鲜会话重放不可用 / 独立验证身份未隔离 / 晋级边不唯一）→ 拒绝。
- **任何不明确情况** 一律 Fail-Closed（无默认放行）。

### 不变量
```text
ALLOW ⇒ 四步全真
BLOCK ⇐ 任一为假
无授权 ⇧ BLOCK
```

---

## 3. Negative Cases (反向用例)

以下任一情形必须触发 `BLOCK`（`ALLOW = false`）：

| # | 用例 | 触发闸门 | 判定依据 | 结果 |
|---|---|---|---|---|
| N1 | **authorization missing**（`configs/local/authorized_canary.json` 不存在） | Artifact | 记录缺失 | `BLOCK` |
| N2 | **expired authorization**（`now ∉ [authorized_at, valid_until]`；示例模板已过期 `2026-01-02`） | Artifact | 有效期区间 | `BLOCK` |
| N3 | **scope mismatch**（目标主机未精确匹配 / 子域未显式列出 / 运行时范围超出授权范围） | Scope / RoE | ADR 0011 精确匹配 | `BLOCK` |
| N4 | **method violation**（请求方法超出 `GET`/`HEAD` 硬上限；`allow_destructive=true` 无二级书面许可） | Artifact / RoE | ADR 0009 | `BLOCK` |
| N5 | **verifier unavailable**（`FreshSandboxVerifier` 全新会话重放不可用 / `IndependentVerifier` 身份未隔离 / 晋级边不唯一） | Verifier | ADR 0007 准则 4 | `BLOCK` |

### 附加反向覆盖（继承前置契约）
- N6 `engagement_type` 非 `READ_ONLY_CANARY`（含空串 / 拼写错误 / 非字符串）→ `BLOCK`（ADR 0010）。
- N7 请求路径命中 `excluded_paths`（如 `/logout` / `/pay` / `/admin`）→ `BLOCK`。
- N8 相似域名（`evil-ikuai8.com`、`ikuai8.com.evil.test`）或大小写 / 尾随点差异 → `BLOCK`（ADR 0011 §2.3 字符串规范化区分）。
- N9 仅存在示例模板 `configs/examples/authorized_canary.example.json`（自注「非真实授权证明」）→ `BLOCK`（不升格为真实授权）。

---

## 4. Human Boundary (人工边界)

```text
┌──────────────────────────────────────────────────────────────────┐
│  Pi (request / 研究方向)                                           │
│  - 接受研究员方向性提示词（如 `/canary [target]`）                 │
│  - 派发生命周期受控的单步金丝雀任务（--max-tasks 1）               │
│  - 职责：思考 / 猜想 / 生成实验方案 / 激活特定 Skill               │
│  - 边界：只发起请求，**不批准**、不授权、不扩大范围                │
└────────────────────────────┬─────────────────────────────────────┘
                             │ request（方向性指令，非授权）
                             ▼
┌──────────────────────────────────────────────────────────────────┐
│  Axiom (validate / 受限执行)                                      │
│  - 顺序执行 Gate Chain：Artifact → Scope → RoE → Verifier         │
│  - 职责：物理验证四步是否为真，Fail-Closed 判定                    │
│  - 边界：**验证**不替代**批准**；无显式授权记录即 BLOCK            │
│  - 单一物理出口：HttpTransport → CurlToolAdapter → POSIX curl     │
└────────────────────────────┬─────────────────────────────────────┘
                             │ 物证 (raw_bytes + SHA256)
                             ▼
┌──────────────────────────────────────────────────────────────────┐
│  Human (approve / 最终授权)                                       │
│  - approve：签字确认目标 / 子域 / 方法 / 排除路径 / 速率 / 停止   │
│  - 独立复验签署（originator != verifier）                          │
│  - BOUNTY-SUBMISSION.md 草稿物理复现后手动提交                    │
│  - 地位：技术确权 (CONFIRMED) ≠ 赏金资格 (ELIGIBLE) ≠ 自动提交     │
└──────────────────────────────────────────────────────────────────┘
```

**三层职责铁律**：
- **Pi**：`request`（发起请求）。只方向性引导，不授权。
- **Axiom**：`validate`（验证门禁）。物理验证四步，不替代人工批准。
- **Human**：`approve`（最终授权）。签字确认范围 + 独立复验 + 手动提交。

> 纪律：**批准 ≠ 验证**。Human 批准提供 Artifact；Axiom 仍须独立通过 Scope/RoE/Verifier 三重验证方可放行。

---

## 5. Audit Record (审计记录)

**每一次 `ALLOW` / `BLOCK` 必须落盘审计记录**，要素如下（契约形状，不伪造真实记录）：

```jsonc
{
  "timestamp":        "<ISO-8601 UTC>",   // 门禁判定时间
  "decision":         "ALLOW | BLOCK",     // 门禁判定结果
  "reason":           "<阻断原因 / 放行依据>",
  "scope": {
    "target_domain":      "ikuai8.com",
    "authorized_subdomains": [],
    "included_subdomains": [],
    "excluded_paths":     ["/logout", "/pay", "/admin"],
    "allowed_methods":    ["GET", "HEAD"],
    "engagement_type":    "READ_ONLY_CANARY"
  },
  "authorization_reference": "<批准引用 / 授权单号>",
  "gate_factors": {
    "artifact_valid":     true,
    "scope_valid":        true,
    "roe_valid":          true,
    "verifier_ready":     true
  },
  "operator_identity":  "<操作员 ID>",
  "approved_by":        "<人工安全研究员 ID>"
}
```

### 记录约束
- **`decision`** 恒为 `ALLOW` 或 `BLOCK`，无第三种状态。
- **`BLOCK`** 时 `reason` 必须可追溯（命中哪个 Gate 因子、依据哪个 ADR）。
- **`gate_factors`** 四布尔全真 ⇔ `decision == ALLOW`；任一为假 ⇔ `decision == BLOCK`。
- **`authorization_reference`** 关联 Human `approve` 的批准引用（AUDIT Evidence §5）。
- 记录随 `execution.jsonl` 实时落盘（`run_targeted_audit.py` 断点自愈 + 原子检查点）。

---

### 本契约纪律核对
- ✅ 仅新增 `docs/ai/CANARY-GATE-VERIFICATION-CONTRACT.md`。
- ✅ 未修改 `python/packages/core/**`、`python/tests/**`、`docs/adr/**`、`HANDOFF.md`、`AXIOM-ROADMAP.md`。
- ✅ 未创建 `configs/local/authorized_canary.json`（不生成授权文件）。
- ✅ 不执行 Canary；不访问真实目标；不访问网络；不自动批准授权。
- ✅ 不执行代码重构；不新增 Atomic Task 编号。

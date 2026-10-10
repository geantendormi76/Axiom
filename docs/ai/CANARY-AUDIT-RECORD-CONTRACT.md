# Canary Audit Record Contract

> **Document Status**: `CONTRACT-DEFINITION / READ-ONLY`
> **Generated**: 2026-10-11 (Asia/Tokyo)
> **Repository**: `/home/zhz/Axiom`
> **Predecessors**:
> - `docs/ai/PHASE6-CANARY-READINESS.md` (Phase 6 准入 / 退出 / 开放决策)
> - `docs/ai/CANARY-AUTHORIZATION-CONTRACT.md` (Authorization Artifact + 边界 + 缺失授权 BLOCKED)
> - `docs/ai/CANARY-GATE-VERIFICATION-CONTRACT.md` (四阶段 Gate 链 + Fail-Closed + 反向用例)
> **Constraint**: 本文档**仅定义审计记录契约**，**不生成授权文件**、**不执行 Canary**、**不访问网络**、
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
优先级 4  CANARY-GATE-VERIFICATION-CONTRACT.md（每次 ALLOW/BLOCK 必须落盘的审计记录契约）
优先级 5  CANARY-AUTHORIZATION-CONTRACT.md（Human approve / Axiom validate / Pi request 边界）
优先级 6  PHASE6-CANARY-READINESS.md（Phase 6 Exit Gate：人工复核记录获认证）
```

> 核心命题：**每一次 ALLOW / BLOCK 都是不可篡改的审计事件**，必须按 Append-only 规则落盘，
> 携带 Decision Record Schema 定义的完整字段，使 Phase 6 Exit Gate 第 4 条（Human review record
> certified）可被独立核验。

---

## 1. Decision Record Schema (决策记录结构)

每次 Gate 判定（ALLOW / BLOCK）生成一条 **Audit Record**，结构如下（契约形状，不伪造真实记录）：

```jsonc
{
  // --- 事件标识 ---
  "record_id":        "<单调递增审计序列号 / UUID>",
  "event_type":       "CANARY_GATE_DECISION",
  "timestamp":        "<ISO-8601 UTC>",          // 门禁判定时间（UTC）

  // --- 判定结果 ---
  "decision":         "ALLOW | BLOCK",           // 恒为二者之一，无第三态

  // --- 判定依据 ---
  "reason":           "<阻断原因 / 放行依据，BLOCK 时须可追溯至 Gate 因子>",

  // --- Gate 因子（四布尔，全真 ⇔ ALLOW） ---
  "gate_factors": {
    "artifact_valid":     true,                   // ArtifactValid：白名单 ∧ 方法只读 ∧ 有效期生效 ∧ 审批引用存在
    "scope_valid":        true,                   // ScopeValid：精确匹配 ∧ 子域显式 ∧ 排除路径
    "roe_valid":          true,                   // RoEValid：运行时范围∩授权范围 ∧ is_valid_for()==True
    "verifier_ready":     true                    // VerifierReady：新鲜会话重放 ∧ 身份隔离 ∧ 唯一晋级边
  },

  // --- 范围 ---
  "scope": {
    "target_domain":      "ikuai8.com",
    "authorized_subdomains": [],
    "included_subdomains": [],
    "excluded_paths":     ["/logout", "/pay", "/admin"],
    "allowed_methods":    ["GET", "HEAD"],
    "engagement_type":    "READ_ONLY_CANARY"
  },

  // --- 授权引用 ---
  "authorization_reference": "<批准引用 / 授权单号>",

  // --- 主体 ---
  "operator_identity":  "<操作员 ID>",
  "approved_by":        "<人工安全研究员 ID>",

  // --- 物证锚点（ALLOW 时关联） ---
  "evidence_anchor":    null,                      // raw_bytes SHA256 / EvidenceRecord id（BLOCK 时为 null）

  // --- 不变量签名 ---
  "invariant_checksum": "<gate_factors 四布尔的确定性哈希，防篡改>"
}
```

### Schema 约束
- **`decision`** 恒为 `ALLOW` 或 `BLOCK`，无第四态。
- **`gate_factors` 四布尔全真 ⇔ `decision == ALLOW`**；任一为假 ⇔ `decision == BLOCK`。
- **`BLOCK`** 时 `reason` 必须显式点名命中的 Gate 因子与依据的 ADR 条款。
- **`invariant_checksum`** 为 `gate_factors` 四布尔的确定性哈希，用于检测记录是否被篡改。

---

## 2. ALLOW Evidence Contract (放行证据契约)

当且仅当四因子全真时签发 `ALLOW`，**必须**留存以下证据：

```text
[ ] artifact_valid 为真
      engagement_type ∈ {READ_ONLY_CANARY}（ADR 0010）
      allowed_methods ⊆ {GET, HEAD}（ADR 0009）
      authorized_at ≤ now ≤ valid_until（ADR 0008 闭区间）
      approval_reference 存在（Human approve）

[ ] scope_valid 为真
      target_domain 精确匹配（ADR 0011 §2.1）
      included_subdomains ⊆ authorized_subdomains（ADR 0011 §2.2）
      请求路径 ∩ excluded_paths == ∅

[ ] roe_valid 为真
      is_valid_for(host) == True（ADR 0011 §2.2）
      运行时范围 ∩ 授权范围 == 运行时范围（只能收紧不能扩大）

[ ] verifier_ready 为真
      FreshSandboxVerifier 全新会话重放能力就绪（ADR 0007 准则 4）
      IndependentVerifier 身份隔离 (originator != verifier)
      PromotionGate single promotion edge 就绪（ADR 0006）

[ ] 物证锚点
      evidence_anchor 关联即将采集的 raw_bytes SHA256 / EvidenceRecord id
```

### ALLOW 不变量
```text
ALLOW ⇒ artifact_valid ∧ scope_valid ∧ roe_valid ∧ verifier_ready
ALLOW ⇒ evidence_anchor ≠ null（即将产生物证）
```

---

## 3. BLOCK Evidence Contract (阻断证据契约)

任一因子为假即签发 `BLOCK`，**必须**留存以下证据：

```text
[ ] decision == "BLOCK"
[ ] gate_factors 中至少一个因子为 false，且被显式点名
[ ] reason 可追溯：
      - 命中哪个 Gate 因子（artifact / scope / roe / verifier）
      - 依据哪个 ADR 条款（0007/0008/0009/0010/0011）
      - 具体失效值（如过期时间、越界主机、非法 method、白名单外 engagement_type）
[ ] evidence_anchor == null（未采集物证）
[ ] 状态记录为 BLOCKED（不发包、不触网、不记录物理物证）
```

### BLOCK 反向用例覆盖（继承 CANARY-GATE-VERIFICATION-CONTRACT §3）
```text
N1 authorization missing      → artifact_valid == false
N2 expired authorization      → artifact_valid == false
N3 scope mismatch             → scope_valid == false
N4 method violation           → artifact_valid / roe_valid == false
N5 verifier unavailable       → verifier_ready == false
N6 engagement_type 非白名单    → artifact_valid == false
N7 excluded_paths 命中         → scope_valid == false
N8 相似域名 / 规范化差异        → scope_valid / roe_valid == false
N9 仅示例模板（非真实授权）     → artifact_valid == false
```

### BLOCK 不变量
```text
BLOCK ⇐ ¬(artifact_valid ∧ scope_valid ∧ roe_valid ∧ verifier_ready)
BLOCK ⇒ evidence_anchor == null
BLOCK ⇒ 状态 BLOCKED（Fail-Closed：不降级 / 不伪造 / 不旁路）
```

---

## 4. Append-only Audit Rule (追加优先审计规则)

```text
RULE-1  Append-only：每条 Audit Record 一旦落盘即不可改写、不可删除、不可重放。
RULE-2  单调序列：record_id 单调递增，禁止复用与乱序。
RULE-3  实时落盘：Gate 判定后立即追加至 execution.jsonl（fsync 持久化）。
RULE-4  原子检查点：AuditCheckpoint.save_atomic() 原子固化断点，防部分写入。
RULE-5  防篡改：invariant_checksum 绑定 gate_factors，任何改写使校验失败。
RULE-6  可核验：完整审计链支持事后独立复核（谁批准 / 何时 / 批准什么范围）。
RULE-7  跨阶段留存：A0–A17 封板基线与 Phase 6 Canary 审计链共同构成可追溯证据。
```

### 落盘位置（契约，不落地代码）
```text
<run>/execution.jsonl        # 每次 ALLOW/BLOCK 追加一条 Audit Record
<run>/audit_checkpoint.json  # 原子检查点快照（invariant_checksum 聚合）
```

### Append-only 语义图
```text
[Gate 判定] ──append──► execution.jsonl (fsync) ──atomic──► audit_checkpoint.json
   │
   ├─ ALLOW ─► 记录物证锚点，继续执行 Canary（--max-tasks 1 / Rate ≤ 1 req/s）
   └─ BLOCK ─► 记录阻断原因，Fail-Closed 拦截，不触网
```

---

## 5. Human Approval Boundary (人工审批边界)

```text
┌──────────────────────────────────────────────────────────────────┐
│  Pi (request / 研究方向)                                           │
│  - 接受研究员方向性提示词（如 `/canary [target]`）                 │
│  - 派发生命周期受控的单步金丝雀任务（--max-tasks 1）               │
│  - 边界：只发起请求，**不批准**、不授权、不扩大范围                │
└────────────────────────────┬─────────────────────────────────────┘
                             │ request（方向性指令，非授权）
                             ▼
┌──────────────────────────────────────────────────────────────────┐
│  Axiom (validate + record / 受限执行)                             │
│  - 顺序执行 Gate Chain：Artifact → Scope → RoE → Verifier         │
│  - 职责：物理验证四步是否为真 + 每次判定 Append-only 落盘           │
│  - 边界：**验证**不替代**批准**；无显式授权记录即 BLOCK            │
└────────────────────────────┬─────────────────────────────────────┘
                             │ 物证 (raw_bytes + SHA256) + Audit Record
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
- **Axiom**：`validate` + `record`（验证门禁并 Append-only 落盘审计记录），不替代人工批准。
- **Human**：`approve`（最终授权）。签字确认范围 + 独立复验 + 手动提交。

> 纪律：**批准 ≠ 验证 ≠ 记录**。Human 批准提供 `authorization_reference`；Axiom 独立验证四因子；
> 每次判定由 Axiom 按 Append-only 规则落盘，使 Human approval 可被事后核验（Phase 6 Exit Gate 第 4 条）。

---

### 本契约纪律核对
- ✅ 仅新增 `docs/ai/CANARY-AUDIT-RECORD-CONTRACT.md`。
- ✅ 未修改 `python/packages/core/**`、`python/tests/**`、`docs/adr/**`、`HANDOFF.md`、`AXIOM-ROADMAP.md`。
- ✅ 未创建 `configs/local/authorized_canary.json`（仅定义契约形状，不生成授权）。
- ✅ 不执行 Canary；不访问真实目标；不访问网络；不自动批准授权。
- ✅ 不执行代码重构；不新增 Atomic Task 编号。

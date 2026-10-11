# Phase 6 Canary Minimal Vertical Slice Design

> **Document Status**: `DESIGN-ONLY / NO-IMPLEMENTATION`
> **Generated**: 2026-10-11 (Asia/Tokyo)
> **Repository**: `/home/zhz/Axiom`
> **Predecessors**（Phase 6 Canary 契约链 + 实现缺口 + 编排边界 + 审计对齐）:
> - `CANARY-AUTHORIZATION-CONTRACT.md`（Authorization Artifact + 边界 + 缺失授权 BLOCKED）
> - `CANARY-GATE-VERIFICATION-CONTRACT.md`（四阶段 Gate 链 + Fail-Closed + 反向用例）
> - `CANARY-AUDIT-RECORD-CONTRACT.md`（Decision Record Schema + Append-only + 人工边界）
> - `CANARY-EXECUTION-LIFECYCLE-CONTRACT.md`（8 状态机 + 转移规则 + 安全停止 + 最终证据包）
> - `PHASE6-ORCHESTRATION-BOUNDARY-DESIGN.md`（CanaryController 职责边界 + 依赖方向 + PARTIAL）
> - `PHASE6-AUDIT-RECORD-RUNTIME-ALIGNMENT.md`（Audit Record Schema 缺口 + PARTIAL）
> **Constraint**: 本文档**仅设计最小垂直切片**，**不实现 runtime**、**不修改任何生产代码 / 测试 / ADR**、
> **不生成授权文件**、**不执行 Canary**、**不访问网络**、**不新增 Atomic Task 编号**。

---

## 0. Authority Source (本设计依据)

```text
优先级 1  物理代码与测试证据（现有构建块：scope gates / verifiers / promotion / bounty / audit checkpoint）
优先级 2  ADR Register：0007/0008/0009/0010/0011
优先级 3  前置 6 份 Phase 6 契约 / 审计 / 设计文档
优先级 4  已认证阶段退出证据（A0–A17 封板；47 项核心联合回归）
```

> 核心命题：最小垂直切片 = **一次最小成功 Canary 生命周期**（REQUESTED→AUTHORIZED→VALIDATED→
> RUNNING→COMPLETED/FAILED）贯通所有既有构建块，**不引入新构建块**，仅新增薄编排层
> `CanaryController` 负责状态转移与门禁调用排序。切片纵向贯通，不做横向扩展（不补全所有
> 反向用例、不实现 Safety Stop 全部条件、不实现 Final Evidence Package 全部字段）。

---

## 1. Vertical Slice Goal (垂直切片目标)

### 一次最小成功 Canary 生命周期
```text
REQUESTED  ──Pi request（方向性指令，非授权）─────────────►
AUTHORIZED ──load_authorization_record 返回 canonical 记录────►
VALIDATED  ──Gate Chain 四因子全真（Fail-Closed）──────────►
RUNNING    ──进入执行窗口（--max-tasks 1 / GET·HEAD 只读）─►
COMPLETED  ──执行窗口耗尽且无异常（verdict=CONFIRMED）────►
           └─ 追加 Final Evidence Package ──► TERMINAL

（任一分支）:
AUTHORIZED ──gate 因子为假 ──► BLOCKED
VALIDATED  ──verifier 失败 ──► FAILED
RUNNING    ──人工/自动停止 ──► STOPPED  （不自动恢复）
RUNNING    ──越界/异常 ─────► FAILED   （不自动重试）
           └─ 追加 Final Evidence Package ──► TERMINAL
```

### 切片成功判据（最小）
```text
MIN-1  一次请求完整走完 REQUESTED→AUTHORIZED→VALIDATED→RUNNING→COMPLETED，且
       期间零越界、零假阳性、公网新鲜复现。
MIN-2  每次门禁判定 Append-only 追加 Audit Record（decision ∈ {ALLOW, BLOCK}）。
MIN-3  COMPLETED 时关联 Final Evidence Package（authorization_reference / audit_record /
       verification_result / scope_snapshot）。
MIN-4  任一失败分支（BLOCKED/FAILED/STOPPED）均落盘且不可回退。
```

---

## 2. Component Responsibility (组件职责)

> 薄编排层 `CanaryController` 调用既有构建块，**不实现任何构建块逻辑**。

### 2.1 CanaryController（新，薄编排）
```text
负责:
  - state transition（维护 8 状态机，执行转移规则，保证不可回退）
  - gate invocation ordering（按固定顺序调用构建块）
  - audit append（每次门禁判定后 Append-only 追加 Audit Record）
  - stop handling（接收停止信号，置 STOPPED，追加停止记录）
禁止:
  - 直接探测目标（探测由 Execution Runner 完成）
  - 修改 finding（修改须走 PromotionGate.promote）
  - 绕过 verifier（晋级须 IndependentVerifier.VERIFIED/CORRECTED）
  - 自动提交 bounty（仅固化证据 + 生成草稿）
  - 扩大 scope / 新增目标 / 放宽方法
```

### 2.2 Authorization Loader（既有：scope.py）
```text
负责:
  - load_authorization_record（读取 configs/local/authorized_canary.json）
  - 文件缺失返回 None（Fail-Closed）；JSON 非法/必填缺失抛 ValueError
禁止:
  - 伪造 / example / 默认授权记录
  - 创建 authorized_canary.json（由人工落地）
  - 远程 URL 读取（仅本地路径）
```

### 2.3 Gate Chain（既有：RoEEnforcementGate）
```text
负责:
  - RoEEnforcementGate.assert_allowed（步骤1-5：主机精确匹配 / 只读硬上限 /
    动词白名单 / 排除路径 / 授权记录覆盖 / 有效期窗口）
  - 触网前一毫秒 Fail-Closed（抛错）
禁止:
  - 被 allowed_methods 绕过（非白名单 engagement_type 硬拒绝，scope.py:L436-441）
  - 扩大运行时范围（取交集，只能收紧不能扩大）
  - 降级 / 旁路（任一因子假即抛错）
```

### 2.4 Audit Writer（既有：AuditCheckpoint + TraceRecorder + execution.jsonl）
```text
负责:
  - Append-only 追加 per-ALLOW/BLOCK decision record（execution.jsonl，trace.py fsync）
  - save_atomic 原子检查点（checkpoint.py temp + fsync + atomic replace）
禁止:
  - 改写 / 删除 / 重放已落盘记录（append-only 不可变）
  - 伪造 gate_factors / invariant_checksum
  - 在门禁之外写入 decision 字段
```

### 2.5 Execution Runner（既有：run_targeted_audit.py 管线）
```text
负责:
  - 既有限定执行管线（FreshSandboxVerifier.verify_poc / PromotionGate.promote /
    BountyEligibilityGate.evaluate / projector.project_all）
  - 物理触网（CurlToolAdapter / HttpTransport），产出 raw_bytes + SHA256
禁止:
  - 直接受 CanaryController 调用（controller 只排序，不触网）
  - 绕过 PromotionGate 直接盖章 verdict
  - 跨切片广谱扫描 / 破坏性动词（默认一票否决）
```

### 2.6 Evidence Finalizer（既有：BountySubmissionPackage + AuditCheckpoint）
```text
负责:
  - BountySubmissionPackage.compose_from_finding / render_markdown（固化证据 + 草稿）
  - 终态打包 Final Evidence Package（authorization_reference / audit_record /
    verification_result / scope_snapshot）
禁止:
  - 自动提交 bounty（仅草稿，提交由人工完成）
  - 改写 evidence（物证不可变）
  - 跳过 verification_result（无独立复核不得 COMPLETED）
```

---

## 3. Data Flow (数据流)

```text
┌──────────────────────────────────────────────────────────────────────┐
│  Authorization                                                          │
│  load_authorization_record                                              │
│  configs/local/authorized_canary.json ──► CanaryAuthorizationRecord     │
│          (缺失 → None → Fail-Closed)                                    │
└──────────────────────┬───────────────────────────────────────────────┘
                       │ artifact_valid
                       ▼
┌──────────────────────────────────────────────────────────────────────┐
│  Gate Chain (RoEEnforcementGate.assert_allowed, 步骤1-5)               │
│  host exact-match ∧ GET/HEAD cap ∧ verb whitelist ∧                    │
│  excluded paths ∧ is_valid_for ∧ effect-window                         │
│  ──► 四因子全真 / 任一抛错(Fail-Closed)                                 │
└──────────────────────┬───────────────────────────────────────────────┘
                       │ scope_valid ∧ roe_valid
                       ▼
┌──────────────────────────────────────────────────────────────────────┐
│  Audit Decision (Append-only)                                          │
│  CanaryController 追加 Audit Record:                                   │
│  {decision: ALLOW|BLOCK, reason, gate_factors[4bool],                  │
│   authorization_reference, operator_identity, approved_by,            │
│   evidence_anchor, invariant_checksum}                                 │
│  ──► execution.jsonl (fsync) + audit_checkpoint.json (save_atomic)     │
└──────────────────────┬───────────────────────────────────────────────┘
                       │ verifier_ready (FreshSandboxVerifier +            │
                       │ IndependentVerifier.VERIFIED/CORRECTED)          │
                       ▼
┌──────────────────────────────────────────────────────────────────────┐
│  Execution (PromotionGate.promote 唯一晋级边)                          │
│  NEEDS_VALIDATION ──► CONFIRMED（仅经 PromotionGate）                   │
│  物理触网 ──► raw_bytes + SHA256                                      │
└──────────────────────┬───────────────────────────────────────────────┘
                       │ verification_result (verdict)
                       ▼
┌──────────────────────────────────────────────────────────────────────┐
│  Evidence Package (Evidence Finalizer)                                 │
│  COMPLETED ⇒ {authorization_reference, audit_record,                  │
│               verification_result{CONFIRMED}, scope_snapshot}         │
│  └─► BountySubmissionPackage.compose/render + TERMINAL                 │
└──────────────────────────────────────────────────────────────────────┘
```

### 失败旁路（任一分支 Fail-Closed）
```text
authorized 失败 ──► BLOCKED（不触网）
validated 失败 ──► FAILED（不盖章）
running 失败 ──► FAILED / STOPPED（追加记录 + Final Evidence Package）
```

---

## 4. First Implementation Boundary (第一阶段实现边界)

### 4.1 第一阶段**必须**实现（MUST）
```text
- CanaryController 状态机核心：REQUESTED → AUTHORIZED → VALIDATED → RUNNING →
  COMPLETED / BLOCKED / FAILED / STOPPED（最小转移集，含不可回退）
- gate invocation ordering：load → RoEEnforcementGate → FreshSandboxVerifier →
  PromotionGate → BountyEligibilityGate（固定顺序，任一失败转入对应终态）
- Audit Writer per-ALLOW/BLOCK decision record 追加（对齐 CANARY-AUDIT-RECORD-CONTRACT §2
  的最小字段集：decision / reason / gate_factors 四布尔 / invariant_checksum）
- Final Evidence Package 最小集（authorization_reference / audit_record /
  verification_result / scope_snapshot）
- Safety Stop 最小集：人工停止信号 + --max-tasks 边界（STOPPED）
```

### 4.2 第一阶段**不要**实现（MUST-NOT）
```text
- 不实现全部 9 个反向用例（N1–N9）的独立测试矩阵（复用既有 ADR 强制点）
- 不实现 Safety Stop 全部自动停止条件（仅人工停止 + max-tasks 边界）
- 不实现 Final Evidence Package 全部字段（仅最小四关联）
- 不实现 multi-run / coverage ledger 横向扩展
- 不重写 ExecutionRecord / ResearchExecutionResult 语义
- 不新增任何构建块（复用 scope.py / verifier / gates / reporting 既有实现）
- 不实现自动重试 / 自动恢复（回退须人工裁决）
```

---

## 5. Security Invariants (安全不变量)

```text
INV-AUTH  no authorization no run
         load_authorization_record 返回 None（或文件缺失）⇧ BLOCKED ⇧ 不触网
         （scope.py:L224-245 Fail-Closed）

INV-VERIF no verifier no promotion
         PromotionGate.promote 须 IndependentVerifier.VERIFIED/CORRECTED
         （verification.py:L290-299）；否则不盖章，转入 FAILED

INV-SCOPE no scope expansion
         运行时范围 ∩ 授权范围 == 运行时范围（只能收紧不能扩大）
         主机精确匹配 + authorized_subdomains 显式清单（ADR 0011）
         非白名单 engagement_type 不被 allowed_methods 绕过（scope.py:L436-441）

INV-SUBMIT no automatic submission
         BountySubmissionPackage 仅固化证据 + 生成 BOUNTY-SUBMISSION.md 草稿
         提交由人工完成（ADR 0007 Human-in-the-Loop）

INV-VERDICT no verdict mutation
         FindingRecord.verdict 唯一跃迁边 = PromotionGate.promote
         生产主链严禁门禁盖章（verification.py:L273-280）
         Audit Record 仅观测，不改写 verdict（AUDIT-3）
```

### 不变量推论
```text
INV-AUTH ⇒ authorized 失败 ⇧ BLOCKED
INV-VERIF ⇒ verifier 失败 ⇧ FAILED（不盖章）
INV-SCOPE ⇒ 越界 ⇧ BLOCKED（Fail-Closed）
INV-SUBMIT ⇒ COMPLETED ⇧ 不自动提交
INV-VERDICT ⇒ verdict ⇧ 仅 PromotionGate 可改
```

---

## 6. Readiness Decision (就绪度决策)

### 判定：`IMPLEMENTABLE`

```text
IMPLEMENTABLE — 既有构建块齐备且已接入管线，仅需新增薄编排层 CanaryController 贯通最小切片；
                唯一外部阻塞为授权 artifact 缺失（人工落地即可消除）。
```

### 原因
```text
已实现（可直接调用）:
  - CanaryAuthorizationRecord / load_authorization_record（scope.py）
  - RoEEnforcementGate.assert_allowed（scope.py，步骤1-5 全落地）
  - FreshSandboxVerifier / IndependentVerifier（fresh_verifier.py / verification.py）
  - PromotionGate single promotion edge（verification.py）
  - BountyEligibilityGate（bounty_eligibility.py）
  - AuditCheckpoint.save_atomic + execution.jsonl（fsync + 原子写）
  - BountySubmissionPackage.compose/render（reporting/models.py）
  - run_targeted_audit.py 管线接线确认（L144/146/281/289/297/365）

仅需新增（薄编排层，无新构建块）:
  - CanaryController 状态机 + gate invocation ordering + audit append + stop handling

唯一外部阻塞:
  - configs/local/authorized_canary.json 不存在（人工核验授权 A–D 条件后落地即可消除）

风险（可控）:
  - Audit Writer 当前 decision record 字段 PARTIAL（ALERT-RECORD-RUNTIME-ALIGNMENT §2）
    ⇒ 第一阶段须补 gate_factors / invariant_checksum（最小字段集，非全量）
```

### 实现顺序（契约驱动，非本次实现）
```text
STEP-1  人工落地 configs/local/authorized_canary.json（外部输入）
STEP-2  实现 CanaryController 最小状态机（REQUESTED→AUTHORIZED→VALIDATED→RUNNING→COMPLETED）
STEP-3  接入门禁调用顺序（load → RoE → verifier → PromotionGate → BountyEligibilityGate）
STEP-4  Audit Writer 补最小 decision record 字段（decision / reason / gate_factors / invariant_checksum）
STEP-5  Evidence Finalizer 最小 Final Evidence Package（四关联）
STEP-6  验证 MIN-1~MIN-4 切片成功判据；重跑 PHASE6-IMPLEMENTATION-GAP-AUDIT
STEP-7  通过 Phase 6 Exit Gate（零越界 / 公网新鲜复现 / 人工复核认证）
```

---

## 7. 保持人工决策边界 (Human-in-the-Loop)

> **本文档不实现 runtime，不进入 Canary。**

```text
[ ] 是否采用本最小垂直切片（6 组件职责切分）
    → 架构决策，需人工评审安全不变量（INV-AUTH~INV-VERDICT）。
[ ] 是否落地 configs/local/authorized_canary.json
    → 需人工核验授权 A–D 条件，不得以示例模板/过期记录推断。
[ ] Phase 6 是否放行
    → 依赖 STEP-1~STEP-7 完成，且通过 Phase 6 Exit Gate。
```

**纪律核对**：
- ✅ 仅新增 `docs/ai/PHASE6-CANARY-MINIMAL-VERTICAL-SLICE-DESIGN.md`（只读设计，未实现 runtime）。
- ✅ 未修改 `python/packages/core/**`、`python/tests/**`、`docs/adr/**`、`HANDOFF.md`、`AXIOM-ROADMAP.md`。
- ✅ 未创建 `configs/local/authorized_canary.json`。
- ✅ 不实现 CanaryController；不执行 Canary；不访问真实目标；不访问网络；不自动批准授权。
- ✅ 不落地任何 runtime 实现；不新增 Atomic Task 编号。

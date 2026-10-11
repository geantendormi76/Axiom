# Phase 6 Orchestration Boundary Design

> **Document Status**: `DESIGN-ONLY / NO-IMPLEMENTATION`
> **Generated**: 2026-10-11 (Asia/Tokyo)
> **Repository**: `/home/zhz/Axiom`
> **Predecessors**（Phase 6 Canary 契约链）:
> - `PHASE6-CANARY-READINESS.md`（准入 / 退出 / 开放决策）
> - `CANARY-AUTHORIZATION-CONTRACT.md`（Authorization Artifact + 边界）
> - `CANARY-GATE-VERIFICATION-CONTRACT.md`（四阶段 Gate 链 + Fail-Closed）
> - `CANARY-AUDIT-RECORD-CONTRACT.md`（Decision Record Schema + Append-only）
> - `CANARY-EXECUTION-LIFECYCLE-CONTRACT.md`（8 状态机 + 转移规则 + 安全停止 + 最终证据包）
> - `PHASE6-IMPLEMENTATION-GAP-AUDIT.md`（契约→实现映射；RUNNING 编排层 MISSING）
> **Constraint**: 本文档**仅设计编排层模块边界**，**不实现 runtime**、**不修改任何生产代码 / 测试 / ADR**、
> **不生成授权文件**、**不执行 Canary**、**不访问网络**、**不新增 Atomic Task 编号**。

---

## 0. Authority Source (本设计依据)

```text
优先级 1  物理代码与测试证据（本次审计只读确认的现有结构）
优先级 2  ADR Register：0007/0008/0009/0010/0011（Canary boundary / 有效期 / 只读 / 白名单 / 主机精确匹配）
优先级 3  已认证阶段退出证据（A0–A17 封板；47 项核心联合回归）
优先级 4  PHASE6-IMPLEMENTATION-GAP-AUDIT.md（RUNNING 编排层 MISSING 结论）
优先级 5  前置 5 份 Phase 6 契约文档（状态机 / 门禁 / 审计 / 边界）
```

> 核心命题：所有**构建块**（scope gates / verifiers / promotion / bounty / audit checkpoint）
> 已实现并接入 `run_targeted_audit.py` 线性管线；**缺失的是编排层**——一个负责状态转移、
> 门禁调用排序、审计追加、停止处理的 `CanaryController / ExecutionCoordinator`。本文设计其
> 模块边界与依赖方向，**不落地任何代码**。

---

## 1. Current Runtime Boundary (当前运行时边界)

> 依据本次只读审计（全部行级确认）：

### 1.1 已存在能力（IMPLEMENTED）
```text
- CanaryAuthorizationRecord (scope.py:L66) / load_authorization_record (L224)
- RoEEnforcementGate.assert_allowed (scope.py:L359) 步骤1-5（主机/只读/排除路径/覆盖/有效期）
- FreshSandboxVerifier (fresh_verifier.py:L74) session_fingerprint / verify_poc (L92)
- IndependentVerifier (verification.py:L63) 自验证拒绝 (L83)
- PromotionGate (verification.py:L203) promote (L273) 唯一晋级边
- BountyEligibilityGate (bounty_eligibility.py:L90) evaluate (L94)
- BountySubmissionPackage (reporting/models.py:L18) compose_from_finding (L41) / render_markdown (L93)
- ExecutionRecord (findings/models.py:L99) status_code/method/url/observed_payload/response_summary/evidence_ref
- ResearchExecutionResult (brain/hypothesis.py:L308) evidence/research_case/evidence_history
- AuditCheckpoint (audit/checkpoint.py:L83) save_atomic (L149) / execution.jsonl (run_targeted_audit.py:L346)
- TraceRecorder.finalize_task (audit/trace.py:L420) 任务级 trace 落盘
- run_targeted_audit.py main() (L380) → run_pipeline(args) → 线性 pipeline（--max-tasks default 1, L72）
```

管线接线确认（run_targeted_audit.py）：
```text
L144 FreshSandboxVerifier  L146 IndependentVerifier  L281 verify_poc
L289 PromotionGate.promote  L297 BountyEligibilityGate.evaluate  L365 projector.project_all
```

### 1.2 缺失能力（MISSING — 见 PHASE6-IMPLEMENTATION-GAP-AUDIT §2）
```text
- ✗ 8 状态机（REQUESTED/AUTHORIZED/VALIDATED/RUNNING/STOPPED/COMPLETED/FAILED）无代码入口
- ✗ State Transition Rules（不可回退语义）无实现
- ✗ Safety Stop Contract（自动停止条件 / 谁可停止 / 停止后记录）无实现
- ✗ Final Evidence Package（终态四关联）无生成器
- ✗ per-gate ALLOW/BLOCK decision record 未落盘（Audit Record Contract PARTIAL）
```

### 1.3 不应新增的位置（Do-Not-Touch）
```text
- ✗ 不得在 scope.py 之外新增 authorization / scope / roe gate 逻辑（边界已固化于 scope.py）
- ✗ 不得在 verifier/fresh_verifier.py 之外新增 verifier 绑定逻辑
- ✗ 不得在 gates/verification.py 之外新增 PromotionGate 晋级边（唯一晋级边不变量）
- ✗ 不得在 reporting/models.py 之外新增 BountySubmissionPackage 编排（compose/render/to_dict 已固化）
- ✗ 不得改写 ExecutionRecord / ResearchExecutionResult 语义（微观物理事实摘要，非编排状态）
- ✗ 不得绕过 verifier 直接盖章 FindingRecord.verdict（须走 PromotionGate.promote）
```

---

## 2. Proposed Orchestration Layer (拟议编排层)

> **仅设计，不实现**。定义 `CanaryController / ExecutionCoordinator` 的职责边界。

### 2.1 模块定位
```text
CanaryController 是运行在「构建块之上」的薄编排层，位于 run_targeted_audit.py 管线
与既有 gates/verifiers 之间。它不探测、不验证、不盖章、不提交——只编排。
```

### 2.2 负责（Responsible）
```text
[state transition]  维护 8 状态机（REQUESTED→AUTHORIZED→VALIDATED→RUNNING→
                    STOPPED/COMPLETED/FAILED），执行 §3.2 转移规则，保证不可回退。
[gate invocation]  按固定顺序调用既有门禁：
                    (1) load_authorization_record → (2) RoEEnforcementGate.assert_allowed →
                    (3) FreshSandboxVerifier.verify_poc → (4) PromotionGate.promote →
                    (5) BountyEligibilityGate.evaluate
                    任一返回假/抛错 → 转入 BLOCKED/FAILED（不降级）。
[audit append]    每次门禁判定后 Append-only 追加 Audit Record（对齐
                    CANARY-AUDIT-RECORD-CONTRACT Decision Record Schema：
                    decision/reason/gate_factors 四布尔/invariant_checksum）。
[stop handling]   接收人工停止信号 / 触发自动停止条件，置 STOPPED，追加停止记录，
                    不自动恢复执行。
```

### 2.3 禁止（Not Responsible）
```text
- ✗ 直接探测目标（探测由 CurlToolAdapter / HttpTransport 完成，非 orchestrator）
- ✗ 修改 FindingRecord（修改须在 PromotionGate.promote 内，唯一晋级边）
- ✗ 绕过 verifier（晋级必须 IndependentVerifier.VERIFIED/CORRECTED）
- ✗ 自动提交 bounty（仅固化证据 + 生成 BOUNTY-SUBMISSION.md 草稿，提交由人工完成）
- ✗ 读取/创建授权文件（read 由 load_authorization_record 负责；创建由人工落地）
- ✗ 扩大 scope / 新增目标 / 放宽方法（须人工重授权）
```

### 2.4 与既有结构的边界
```text
CanaryController (新，薄编排)
   │ 调用（只读调用，不改写其语义）
   ▼
scope.py  CanaryAuthorizationRecord / RoEEnforcementGate / load_authorization_record   （不改）
verifier  FreshSandboxVerifier / IndependentVerifier                                    （不改）
gates     PromotionGate / BountyEligibilityGate                                         （不改）
reporting BountySubmissionPackage.compose/render/to_dict                                （不改）
audit     AuditCheckpoint / TraceRecorder.finalize_task / ExecutionRecord               （不改，仅追加 Audit Record）
```

---

## 3. Dependency Direction (依赖方向)

> **必须单向向下，禁止反向**。证明如下。

### 3.1 依赖链
```text
Pi
 ↓  request（方向性指令，非授权）
Axiom Orchestrator（CanaryController）
 ↓  gate invocation ordering（调用既有门禁，不实现门禁）
Existing Gates（scope.py / verifier / PromotionGate / BountyEligibilityGate）
 ↓  enforce + verify（返回真/假，不改写门禁语义）
Research Execution（run_targeted_audit.py 管线：TraceRecorder / HttpTransport / CurlToolAdapter）
 ↓  raw_bytes + SHA256（物理物证）
Evidence（ExecutionRecord / EvidenceRecord / AuditRecord）
 ↓  compose + render（固化证据，不自动提交）
Submission（BountySubmissionPackage → BOUNTY-SUBMISSION.md 草稿）
```

### 3.2 依赖方向证明（不变量）
```text
INV-1  Orchestrator 依赖 Gates（调用其 API），Gates 不依赖 Orchestrator。
INV-2  Gates 依赖 Research Execution（触网事实），Research Execution 不依赖 Gates。
INV-3  Research Execution 依赖 Evidence（落盘事实），Evidence 不依赖 Research Execution。
INV-4  Evidence 依赖 Submission（物证锚点），Submission 不依赖 Evidence 的采集过程。
INV-5  任何一层不得反向 import / 调用其下层的编排语义。
INV-6  Orchestrator 不得绕过 Gates 直接访问 Research Execution（晋级须走 PromotionGate）。
```

### 3.3 反向依赖反例（禁止出现）
```text
✗ PromotionGate import CanaryController（门禁依赖编排 → 循环）
✗ HttpTransport 调用 load_authorization_record（执行层读取授权 → 越界）
✗ BountySubmissionPackage 触发 PromotionGate.promote（提交层盖章 → 绕过唯一晋级边）
✗ FreshSandboxVerifier 改写 FindingRecord.verdict（验证层盖章 → 违反唯一晋级边）
```

---

## 4. Failure Boundary (失败边界)

> 映射契约状态（CANARY-EXECUTION-LIFECYCLE-CONTRACT §2/§3）。

| 失败类型 | 触发 | 对应状态 | 处置 |
|---|---|---|---|
| **Gate failure** | RoEEnforcementGate.assert_allowed 抛错 / 任一 gate 因子为假 | `BLOCKED` | Fail-Closed，不触网，Append-only 追加 BLOCK 记录（reason 点名因子 + ADR 条款） |
| **Execution failure** | 触网后越界 / 验证器不可用 / 进程异常 / 假阳性误判 | `FAILED` | 停止执行，Append-only 追加 FAILED 记录，关联最终证据包（verdict ∈ {BLOCK, ERROR}） |
| **Verifier failure** | FreshSandboxVerifier 重放失败 / IndependentVerifier 身份未隔离 / PromotionGate 晋级被拒 | `FAILED` | 不盖章，回退 NEEDS_VALIDATION，追加 FAILED 记录（reason 点名 verifier 因子） |
| **Human stop** | 人工停止信号 / 自动停止条件（速率 / max-tasks / 越界） | `STOPPED` | 停止执行，Append-only 追加 STOPPED 记录，关联最终证据包（verdict ∈ {BLOCK, ERROR}），不自动恢复 |

### 4.1 处置不变量
```text
BLOCKED ⇐ 任一 gate 因子为假（Fail-Closed：不降级 / 不伪造 / 不旁路）
FAILED  ⇐ 触网后异常 / verifier 失败（不自动重试，需人工裁决重放）
STOPPED ⇐ 人工/自动停止信号（不自动恢复，需重新走完整 Gate Chain）
所有终态 ⇒ 追加最终证据包（authorization_reference / audit_record / verification_result / scope_snapshot）
```

---

## 5. Implementation Readiness (实现就绪度)

### 判定：`PARTIAL`

```text
PARTIAL — 构建块就绪，编排层缺失，授权 artifact 缺失。
```

### 原因
```text
已就绪（支持实现）:
  - 全部构建块（scope gates / verifiers / promotion / bounty / audit checkpoint）已实现并接入管线
  - 5 份 Phase 6 契约文档齐备，可作为实现验收基准
  - Audit 落盘基础设施（execution.jsonl + save_atomic）存在，仅需对齐 Decision Record Schema

缺失（实现前必须补齐）:
  - 编排层本身：CanaryController / ExecutionCoordinator（状态机 + 门禁排序 + 审计追加 + 停止处理）
  - per-gate decision record 落盘（对齐 CANARY-AUDIT-RECORD-CONTRACT）
  - Final Evidence Package 生成器（终态四关联）
  - Safety Stop 自动触发逻辑（当前仅 --max-tasks 硬切片）

外部阻塞（非代码可自决）:
  - configs/local/authorized_canary.json 不存在（需人工核验授权 A–D 条件后落地）
```

### 实现顺序（契约驱动，非本次实现）
```text
STEP-1  人工落地 configs/local/authorized_canary.json（外部输入）
STEP-2  实现 CanaryController 状态机（8 状态 + 转移规则 + 不可回退）
STEP-3  接入门禁调用顺序（load → RoE → FreshSandboxVerifier → PromotionGate → BountyEligibilityGate）
STEP-4  对齐 Audit Record Contract 的 per-gate decision record 追加
STEP-5  实现 Safety Stop + Final Evidence Package
STEP-6  重跑 PHASE6-IMPLEMENTATION-GAP-AUDIT（RUNNING 由 MISSING → IMPLEMENTED）
STEP-7  通过 Phase 6 Exit Gate（零越界 / 公网新鲜复现 / 人工复核认证）
```

---

## 6. 保持人工决策边界 (Human-in-the-Loop)

> **本文档不实现 runtime，不进入 Canary。**

```text
[ ] 是否采用 CanaryController / ExecutionCoordinator 这一模块切分
    → 架构决策，需人工评审依赖方向不变量（INV-1~INV-6）。
[ ] 是否落地 configs/local/authorized_canary.json
    → 需人工核验授权 A–D 条件，不得以示例模板/过期记录推断。
[ ] Phase 6 是否放行
    → 依赖 STEP-1~STEP-7 全部完成，且通过 Phase 6 Exit Gate。
```

**纪律核对**：
- ✅ 仅新增 `docs/ai/PHASE6-ORCHESTRATION-BOUNDARY-DESIGN.md`（只读审计 + 设计，未实现 runtime）。
- ✅ 未修改 `python/packages/core/**`、`python/tests/**`、`docs/adr/**`、`HANDOFF.md`、`AXIOM-ROADMAP.md`。
- ✅ 未创建 `configs/local/authorized_canary.json`。
- ✅ 不执行 Canary；不访问真实目标；不访问网络；不自动批准授权。
- ✅ 不落地任何 runtime 实现；不新增 Atomic Task 编号。

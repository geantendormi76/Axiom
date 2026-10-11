# Phase 6 Audit Record Runtime Alignment Audit

> **Document Status**: `AUDIT-ONLY / NO-IMPLEMENTATION`
> **Generated**: 2026-10-11 (Asia/Tokyo)
> **Repository**: `/home/zhz/Axiom`
> **Audit Method**: 只读审计 audit 包源码（行级确认）；**不实现 CanaryController / Audit runtime**、
> **不修改任何生产代码 / 测试 / ADR**、**不生成授权文件**、**不执行 Canary**、**不访问网络**。
> **Contract Under Audit**: `CANARY-AUDIT-RECORD-CONTRACT.md`（Decision Record Schema + Append-only + 人工边界）

---

## 0. Authority Source (本审计依据)

```text
优先级 1  物理代码与测试证据（本次只读确认的 audit 包结构）
优先级 2  契约：CANARY-AUDIT-RECORD-CONTRACT.md（Decision Record Schema + Append-only Rule + Human Boundary）
优先级 3  前置：PHASE6-IMPLEMENTATION-GAP-AUDIT.md（Audit Record Contract → PARTIAL 结论）
优先级 4  前置：PHASE6-ORCHESTRATION-BOUNDARY-DESIGN.md（编排层 PARTIAL 结论）
```

> 核心命题：当前 audit 基础设施（execution.jsonl + AuditCheckpoint.save_atomic + fsync + lock）
> 具备 **append-only / integrity / replay** 能力；但 **Decision Record Schema 的多数字段**
> （gate_factors 四布尔 / authorization_reference / operator_identity / approved_by /
> evidence_anchor / invariant_checksum）在当前架构 **无法生成**——它们依赖尚未实现的
> CanaryController 门禁编排层。故对齐度为 **PARTIAL**。

---

## 1. Existing Audit Capability (现有审计能力)

> 逐项标记（依据 `audit/trace.py` / `audit/checkpoint.py` / `findings/models.py` 行级确认）。

| 字段 (CANARY-AUDIT-RECORD-CONTRACT §2) | 标记 | 证据 |
|---|---|---|
| `timestamp` | PARTIAL | `AuditCheckpoint.updated_at` (checkpoint.py:L91, `datetime.now(timezone.utc)`) + `verified_at` (FindingProvenance) 存在；但**无 per-ALLOW/BLOCK 决策时间戳** |
| `decision` | PARTIAL | `decision_status` / `decision_sufficiency` / `decision_rationale` 在 task-level execution.jsonl (trace.py:L500-502) 存在；但**非 ALLOW/BLOCK 决策字段**（case 级，非门禁决策级） |
| `reason` | PARTIAL | `decision_rationale` (trace.py:L502) 存在（case 级）；但**非 gate-specific 阻断原因** |
| `gate_factors` | MISSING | 无 `artifact_valid` / `scope_valid` / `roe_valid` / `verifier_ready` 四布尔（trace.py / checkpoint.py 均无） |
| `scope` | PARTIAL | `coverage` / `endpoint` 存在 (trace.py:L490-491)；但**非 scope_snapshot 契约形**（无 target_domain/authorized_subdomains/excluded_paths/allowed_methods/engagement_type 完整集） |
| `authorization_reference` | MISSING | 无（trace.py / checkpoint.py 均无授权引用字段） |
| `operator_identity` | MISSING | 无（ResearchRun 无 operator/principal 字段；trace.py 无 operator_id） |
| `approved_by` | MISSING | 无（trace.py / checkpoint.py 均无批准者字段） |
| `evidence_anchor` | MISSING | 无（ExecutionRecord.evidence_ref 仅引用物证，非 ALLOW 证据锚点） |
| `invariant_checksum` | MISSING | 无（trace.py / checkpoint.py 均无 gate_factors 确定性哈希） |

### 小结
```text
PARTIAL (部分存在):  timestamp / decision / reason / scope
MISSING (完全无):    gate_factors / authorization_reference / operator_identity /
                     approved_by / evidence_anchor / invariant_checksum
```

---

## 2. Schema Gap (Schema 缺口)

### 2.1 已有字段（task-level execution trace）
```text
execution.jsonl 每条记录含（trace.py:L490-560）:
  endpoint / execution{elapsed_ms, runner_status, decision_status, decision_sufficiency,
                        decision_rationale, attempts, attempts_count, agent_turns_executed,
                        agent_breakthrough, evidence_history_count} / responses / denial /
  hypotheses / coverage / finding / llm / mutation / events / case_metadata / run_id
AuditCheckpoint 含（checkpoint.py:L83-98）:
  schema_version / status / updated_at / plan_digest / total_tasks / completed_task_keys /
  last_completed_index / run / ledger / findings
```

### 2.2 缺失字段（CANARY-AUDIT-RECORD-CONTRACT §2 Decision Record Schema）
```text
- gate_factors（四布尔）: 完全缺失 — 当前管线不计算 per-gate ALLOW/BLOCK 决策
- authorization_reference: 完全缺失 — load_authorization_record 返回 None（文件不存在），无引用落盘
- operator_identity: 完全缺失 — 无 operator/principal 字段
- approved_by: 完全缺失 — 人工 approve 引用无落盘点
- evidence_anchor: 完全缺失 — 无 ALLOW 证据锚点（raw_bytes SHA256 / EvidenceRecord id）
- invariant_checksum: 完全缺失 — 无 gate_factors 确定性哈希
```

### 2.3 无法在当前架构生成的字段（结构性）
```text
gate_factors / authorization_reference / approved_by / invariant_checksum
  → 这些字段依赖「门禁编排层」计算 per-gate 决策并捕获 operator/approver 身份。
  → 当前 run_targeted_audit.py 为线性 pipeline（L380 main → run_pipeline），
    直接调用 gates/verifiers，不产生 per-ALLOW/BLOCK 决策记录。
  → 无 CanaryController 编排层 ⇒ 这些字段无法生成（须先实现编排层，见 PHASE6-ORCHESTRATION-BOUNDARY-DESIGN §2）。
```

---

## 3. Append-only Verification (Append-only 验证)

> 契约要求（CANARY-AUDIT-RECORD-CONTRACT §4）：append-only / integrity / replay。

| 能力 | execution.jsonl | AuditCheckpoint (save_atomic) |
|---|---|---|
| **append-only** | ✅ 满足（append 模式 + lock，trace.py:L210/220-232，每条 finalize_task 追加一行） | ⚠️ 部分（checkpoint 为**整体重写**而非追加；save_atomic 原子替换整文件 checkpoint.py:L149-165） |
| **integrity** | ✅ 满足（每条 `os.fsync`，trace.py:L561） | ✅ 满足（temp + fsync + atomic replace，checkpoint.py:L158-165） |
| **replay** | ✅ 满足（recover_trace_progress + from_dict，trace.py/checkpoint.py） | ✅ 满足（load / from_dict，checkpoint.py:L126-147） |

### 3.1 append-only 现状
```text
execution.jsonl:
  - TraceRecorder 使用 threading.Lock (trace.py:L220)，单写入者
  - append=True 时以 "a" 模式打开 (trace.py:L231)，每条 finalize_task 追加一行 + fsync
  - 结论：task-level append-only 满足（不可改写已落盘任务行）
  - 缺口：append 粒度为「任务」，非「门禁决策」——无 per-ALLOW/BLOCK 记录可追加

AuditCheckpoint:
  - save_atomic 使用 temp 文件 + fsync + os.replace 原子替换整文件 (checkpoint.py:L149-165)
  - 结论：atomic save 满足（防部分写入）
  - 缺口：checkpoint 是**快照重写**（整文件替换），非 append-only 追加；其语义为「断点恢复快照」
    而非「决策追加链」。与 CANARY-AUDIT-RECORD-CONTRACT §4 RULE-1（Append-only：不可改写/删除/重放）
    在 checkpoint 层**语义不完全对齐**——checkpoint 允许整体重写（这是断点恢复的预期行为）。
```

### 3.2 三重能力结论
```text
append-only:  execution.jsonl ✅（task 级） / checkpoint ⚠️（快照重写，非决策追加）
integrity:    ✅（两者均有 fsync + 原子写）
replay:       ✅（recover_trace_progress + from_dict 支持断点自愈）
```

---

## 4. Decision Boundary (决策边界)

> 确认 Audit Record 的**观测性**边界：只记录，不权威。

### 4.1 只能记录（Can only record）
```text
- ALLOW / BLOCK：Audit Record 仅记录门禁判定结果（decision ∈ {ALLOW, BLOCK}）
- 观测事实：execution.jsonl 记录的是「任务执行 trace + decision_status」，非授权决策本身
```

### 4.2 不能（Cannot）
```text
- ✗ 创建授权：load_authorization_record 读取 configs/local/authorized_canary.json，
  缺失返回 None（Fail-Closed）；Audit Record 不创建/不写入授权文件（scope.py:L224-245）
- ✗ 修改 verdict：FindingRecord.verdict 唯一跃迁边为 PromotionGate.promote
  （verification.py:L273）；Audit Record 不直接盖章 verdict（execution.jsonl 仅记录 finding.to_dict()）
- ✗ 绕过 verifier：晋级须 IndependentVerifier.VERIFIED/CORRECTED（verification.py:L290-299）；
  Audit Record 不绕过 verifier
- ✗ 改写门禁语义：Audit Record 不修改 RoEEnforcementGate / scope / verifier 逻辑
```

### 4.3 边界不变量
```text
AUDIT-1  Audit Record 是观测记录（observational），非权威决策（authoritative）。
AUDIT-2  授权创建由人工落地 configs/local/authorized_canary.json，不由 Audit Record 生成。
AUDIT-3  verdict 跃迁仅经 PromotionGate.promote（唯一晋级边），Audit Record 不改写。
AUDIT-4  verifier 晋级判定独立于 Audit Record（不绕过）。
```

---

## 5. Implementation Readiness (实现就绪度)

### 判定：`PARTIAL`

```text
PARTIAL — append-only 基础设施就绪，Decision Record Schema 多数字段缺失且当前架构无法生成。
```

### 原因
```text
已就绪（支持对齐）:
  - execution.jsonl append-only + fsync（trace.py:L210/220-232/561）
  - AuditCheckpoint.save_atomic 原子写 + fsync（checkpoint.py:L149-165）
  - replay 能力（recover_trace_progress + from_dict）
  - 现有 decision_status/decision_sufficiency/decision_rationale 可作为 reason 基座

缺失（对齐前必须补齐）:
  - gate_factors 四布尔（依赖 CanaryController 门禁编排层）
  - authorization_reference（依赖人工落地授权文件）
  - operator_identity / approved_by（依赖 operator/approver 身份捕获，当前无字段）
  - evidence_anchor（依赖 ALLOW 证据锚点生成）
  - invariant_checksum（依赖 gate_factors 确定性哈希）

结构性阻塞:
  - 上述字段依赖未实现的 CanaryController 编排层（PHASE6-ORCHESTRATION-BOUNDARY-DESIGN §2 PARTIAL）
  - 无 operator/principal/approver 字段 ⇒ 即使实现编排层也需新增数据结构
```

### 对齐路径（契约驱动，非本次实现）
```text
STEP-1  实现 CanaryController 门禁编排层（PHASE6-ORCHESTRATION-BOUNDARY-DESIGN §2）
STEP-2  在每次门禁判定后 Append-only 追加 per-ALLOW/BLOCK decision record（执行.jsonl）
STEP-3  新增 operator_identity / approved_by / authorization_reference / evidence_anchor /
        invariant_checksum 字段到 ExecutionRecord 或独立 AuditRecord 结构
STEP-4  对齐 CANARY-AUDIT-RECORD-CONTRACT §2 Decision Record Schema
STEP-5  重跑 PHASE6-IMPLEMENTATION-GAP-AUDIT（Audit Record 由 PARTIAL → IMPLEMENTED）
```

---

## 6. 保持人工决策边界 (Human-in-the-Loop)

> **本审计不实现任何 Audit runtime，不进入 Canary。**

```text
[ ] 是否新增 AuditRecord 数据结构（vs 复用 ExecutionRecord）
    → 数据结构决策，需人工评审字段契约（CANARY-AUDIT-RECORD-CONTRACT §2）。
[ ] 是否落地 configs/local/authorized_canary.json（提供 authorization_reference）
    → 需人工核验授权 A–D 条件。
[ ] Phase 6 是否放行
    → 依赖 STEP-1~STEP-5 完成，且 Audit Record 对齐度达 IMPLEMENTED。
```

**纪律核对**：
- ✅ 仅新增 `docs/ai/PHASE6-AUDIT-RECORD-RUNTIME-ALIGNMENT.md`（只读审计，未实现 Audit runtime）。
- ✅ 未修改 `python/packages/core/**`、`python/tests/**`、`docs/adr/**`、`HANDOFF.md`、`AXIOM-ROADMAP.md`。
- ✅ 未创建 `configs/local/authorized_canary.json`。
- ✅ 不实现 CanaryController；不执行 Canary；不访问真实目标；不访问网络；不自动批准授权。
- ✅ 不执行代码重构；不新增 Atomic Task 编号。

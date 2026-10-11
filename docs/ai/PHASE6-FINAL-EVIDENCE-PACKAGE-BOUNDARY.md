# PHASE6 — Final Evidence Package Boundary Contract

> Atomic Task 29（纯设计契约，不实现 runtime）。
> 目标：只设计并验证 **CanaryController 如何产生最终证据包接口**，不进入 Execution Runner、
> 不创建 `configs/local/authorized_canary.json`、不执行 Canary、不访问网络。
> 交付：仅新增本文档；不修改任何生产代码（Execution Runner / PromotionGate / verifier / reporting 均保持冻结）。

---

## 0. 引用与前置契约

| 文档 / 代码 | 引用 |
| --- | --- |
| `PHASE6-CANARY-MINIMAL-VERTICAL-SLICE-DESIGN.md` | MIN-3（`COMPLETED` 时关联 Final Evidence Package）、MIN-4（失败分支均落盘且不可回退）、INV-VERDICT（不绕过 PromotionGate 盖章） |
| `PHASE6-ORCHESTRATION-BOUNDARY-DESIGN.md` | CanaryController 职责边界 + 依赖方向（Controller 不实现构建块逻辑） |
| `CANARY-EXECUTION-LIFECYCLE-CONTRACT.md` | 8 状态机 + 不可回退终态；`COMPLETED/BLOCKED/FAILED/STOPPED → TERMINAL` |
| `CANARY-AUDIT-RECORD-CONTRACT.md` | Audit Record Schema（`GateAuditEvent`：`gate_name / decision / reason / timestamp`） |
| `python/.../axiom/findings/models.py` | `ExecutionRecord`（:99）、`FindingRecord` |
| `python/.../axiom/audit/checkpoint.py` | `AuditCheckpoint`（:83）、`CoverageLedger` |
| `python/.../axiom/audit/trace.py` | `ExecutionTraceRecorder`（:189） |
| `python/.../axiom/reporting/models.py` | `BountySubmissionPackage`（:18） |

---

## 1. Current Evidence Capability（既有证据能力 — 已存在且可测试）

> 只读审计结论：**4 个原语均已实现**，可作为 Final Evidence Package 的组件来源。

### 1.1 `ExecutionRecord`（`findings/models.py:99`）— 物理发包事实摘要
```python
@dataclass
class ExecutionRecord:
    status_code: int
    method: str
    url: str
    observed_payload: Dict[str, Any] = field(default_factory=dict)
    response_summary: str = ""
    evidence_ref: str = ""        # ← 物证锚点（evidence anchor）现有字段
```
- 职责：单条物理发包与响应的事实摘要；`evidence_ref` 已是证据锚点的现成载体。
- 可复用性：READY（纯 dataclass，无 I/O）。

### 1.2 `AuditCheckpoint`（`audit/checkpoint.py:83`）— 运行期审计账本
```python
@dataclass
class AuditCheckpoint:
    run: ResearchRun
    ledger: CoverageLedger          # coverage_units + findings
    findings: List[FindingRecord]
    plan_digest: str
    total_tasks: int
    status: str = "executing"       # 终态可置为 COMPLETED / BLOCKED / ...
    schema_version: str = CHECKPOINT_SCHEMA_VERSION
    # to_dict() / from_dict() / load() / save_atomic() 均已实现
```
- 职责：把 `ResearchRun + CoverageLedger + FindingRecord` 投影为可落盘审计账本；`save_atomic` 保证原子写盘。
- 可复用性：READY（`to_dict` 已提供结构化投影；`save_atomic` 提供不可回退落盘）。

### 1.3 `ExecutionTraceRecorder`（`audit/trace.py:189`）— 逐任务 JSONL 执行事实
```python
class ExecutionTraceRecorder:
    # run_id / output_path / total_tasks / llm_enabled / append
    # begin_task(...) / finalize_task(...) / finalize_exception(...)  # ← 已具备 finalize 语义
    # 每条任务完成后立即 flush + fsync；不保存认证凭据与明显 secret
```
- 职责：不修改执行行为，接收事件流，合并为带 `run_id` 的 JSONL；`finalize_task`/`finalize_exception` 已具备任务级 finalize 语义。
- 可复用性：READY（文件 I/O 在其自身边界内，不属于 Controller）。

### 1.4 `BountySubmissionPackage`（`reporting/models.py:18`）— 法定漏洞报告提交包
```python
@dataclass
class BountySubmissionPackage:
    title / severity / asset / endpoint / attack_class / root_cause
    poc_code / step_by_step_poc / security_impact / remediation
    evidence_summary / target_scope / trace: List[TraceStep]
    attacker_identity / victim_identity / timestamp
    @classmethod compose_from_finding(finding, endpoint, target_scope, ...) -> cls
    def render_markdown() -> str          # ← 生成 BOUNTY-SUBMISSION.md 草稿
```
- 职责：由实锤 `FindingRecord + EndpointIR + Identity` 直接衍生；`compose_from_finding` 固化证据，`render_markdown` 生成草稿。
- 可复用性：READY（**仅生成草稿，不自动提交**；提交由人工完成 — 对齐垂直切片「禁止自动提交 bounty」）。
- 关键约束：`compose_from_finding` 已把 `finding.trace` 映射到 `trace`、把 `evidence_refs` 映射到 `evidence_summary` —— **物证不可变**（不改写 evidence）。

### 1.5 `GateAuditEvent`（AT27，`brain/canary_audit_adapter.py`）— 门审计事件
```python
@dataclass(frozen=True)
class GateAuditEvent:
    gate_name: str        # authorization/scope/roe/verification/promotion
    decision: str         # ALLOW | BLOCK
    reason: str
    timestamp: str
```
- 职责：每次 gate 决策的结构化审计事件（AT27 已由 CanaryController 产生并落进 `audit_events`）。
- 可复用性：READY（frozen，不可变；可作为 audit digest 的输入源）。

---

## 2. Missing Runtime Boundary（缺失的运行时边界）

> 既有原语齐备，但 **「终态 → 最终证据包」的运行时装配边界尚未实现**。以下 4 项为 Final Evidence Package 必须补齐、而当前未实现的边界：

### 2.1 `finalization trigger`（终结触发）— ❌ 缺失
- 现状：8 状态机有 `COMPLETED → TERMINAL` 转移（CANARY-EXECUTION-LIFECYCLE-CONTRACT），但**转移函数不触发 Evidence Finalizer**；`BLOCKED/FAILED/STOPPED` 分支仅落盘，未触发终态打包。
- 缺口：无「终态结果 → 请求 evidence finalize」的钩子；无「失败分支也生成 Final Evidence Package」的触发（违反 MIN-4）。

### 2.2 `evidence anchor binding`（证据锚点绑定）— ❌ 缺失
- 现状：`ExecutionRecord.evidence_ref` / `FindingRecord.evidence_refs` / `FindingRecord.trace` 已存在，但**未绑定进 Final Evidence Package 的 provenance 区**。
- 缺口：无「把物证锚点 + provenance checksum 写进最终证据包」的装配；`BountySubmissionPackage.trace` 虽由 `finding.trace` 衍生，但缺少与 `ExecutionRecord.evidence_ref` 的显式锚点对账（anchor reconciliation）。

### 2.3 `audit digest binding`（审计摘要绑定）— ❌ 缺失
- 现状：`audit_events: List[GateAuditEvent]` 已由 AT27 产生，但**未做 digest 并绑定进最终证据包**。
- 缺口：无「对 `audit_events` 计算不可变 digest（如 SHA-256 over 规范化序列）并写入 Package」的装配；无 `authorization_reference` / `audit_record` 两字段的最终绑定（违反 MIN-3 的最小四关联：`authorization_reference / audit_record / verification_result / scope_snapshot`）。

### 2.4 `verifier signature binding`（复核签名绑定）— ❌ 缺失
- 现状：`FindingRecord.verification`（`VerificationSummary`：`independent_verified / verifier_id / verified_at / verdict / rationale`）已存在，但**未作为签名事实绑定进最终证据包**。
- 缺口：无「把复核器身份 + `verified_at` + verdict 作为签名锚点写进 Package」的装配；无「无独立复核不得 COMPLETED / 不得出包」的边界校验（对齐 INV-VERDICT 与垂直切片「跳过 verification_result 不得 COMPLETED」）。

---

## 3. CanaryController Responsibility（Controller 职责边界）

> Controller 只负责**收集终态 + 请求 finalize**；**不改写证据、不创建 finding、不盖章 verdict、不自动提交**。

### 3.1 允许（Allowed）
- **收集终态**：从状态机读取终态结果（`COMPLETED / BLOCKED / FAILED / STOPPED`）及关联产物（terminal artifacts）。
- **请求 evidence finalize**：以只读方式把终态产物（authorization_reference / audit_events / 候选 finding / scope snapshot）交给 **Evidence Finalizer**，由其装配 Final Evidence Package。
- **落盘且不可回退**：确保终态（含失败分支）经 `AuditCheckpoint.save_atomic` 或 Equivalent 落盘，满足 MIN-4。

### 3.2 禁止（Forbidden）
- **修改 evidence**：物证不可变（不改写 `evidence_refs` / `trace` / `ExecutionRecord`）。
- **创建 finding**：不接触 `FindingRecord` 的生成（由 Execution Runner / promotion 边产生）。
- **修改 verdict**：不绕过 PromotionGate 直接盖章（INV-VERDICT）；不触碰 `verdict`。
- **自动提交 bounty**：Final Evidence Package 仅固化证据 + 生成草稿（`render_markdown`），提交由人工完成。

### 3.3 不变量（Invariants）
- `INV-FINAL-A`：Final Evidence Package 是终态产物之**只读装配**，不引入任何可变副作用（无网络、无 verdict 改写）。
- `INV-FINAL-B`：**无独立复核（`independent_verified==False`）不得出 COMPLETED 包**；失败分支包允许生成但不宣称 VERIFIED。
- `INV-FINAL-C`：Package 内 audit digest / anchor / verifier signature 均为**不可变派生**（重算可复现）。

---

## 4. Dependency Direction（固定依赖方向）

```text
CanaryController（终态 + terminal artifacts，只读）
        |
        v   请求 finalize（传递 authorization_reference / audit_events / 候选 finding / scope snapshot）
Evidence Finalizer（新增，最小；只做装配：锚点对账 + audit digest + verifier signature 绑定）
        |
        v   调用既有能力（只读 / 生成草稿）
Existing Reporting（BountySubmissionPackage.compose_from_finding / render_markdown；
                    AuditCheckpoint.to_dict / save_atomic）
```

- 依赖单向向下：Controller → Evidence Finalizer → Existing Reporting。
- Evidence Finalizer **不反向依赖** Execution Runner；不 import `run_targeted_audit.py`。
- Controller **不直接** 调用 reporting 装配细节（委托给 Finalizer），保持 ORCHESTRATION-BOUNDARY 的「Controller 不实现构建块逻辑」。

---

## 5. Implementation Readiness（实现就绪度）

> 只输出就绪度，**不实现 runtime**。

| 组件 | 就绪度 | 说明 |
| --- | --- | --- |
| `ExecutionRecord` | **READY** | 纯 dataclass，`evidence_ref` 即锚点载体 |
| `AuditCheckpoint`（+ `CoverageLedger`） | **READY** | `to_dict`/`save_atomic` 已提供结构化投影与不可回退落盘 |
| `ExecutionTraceRecorder` | **READY** | `finalize_task`/`finalize_exception` 已具备 finalize 语义 |
| `BountySubmissionPackage` | **READY** | `compose_from_finding`/`render_markdown` 已固化证据 + 生成草稿（不自动提交） |
| `GateAuditEvent`（AT27） | **READY** | frozen，不可变，可作为 audit digest 输入 |
| `finalization trigger` | **MISSING** | 无终态→finalize 钩子；失败分支未触发打包（MIN-4 未满足） |
| `evidence anchor binding` | **MISSING** | 未把 `evidence_ref`/`evidence_refs`/`trace` 对账进 Package provenance |
| `audit digest binding` | **MISSING** | 未对 `audit_events` 做 digest，未绑定 `authorization_reference`/`audit_record`（MIN-3 未满足） |
| `verifier signature binding` | **MISSING** | 未把 `VerificationSummary` 作为签名锚点绑定；无「无复核不出包」校验 |

### 总体结论：**PARTIAL**

- **报告原语层（reporting primitives）= READY**：`ExecutionRecord / AuditCheckpoint / ExecutionTraceRecorder / BountySubmissionPackage / GateAuditEvent` 均已存在、可测试、无 I/O 副作用在其自身边界内。
- **运行时边界层（runtime boundary）= 未实现（BLOCKED for runtime）**：`finalization trigger / evidence anchor binding / audit digest binding / verifier signature binding` 四项均未装配，Final Evidence Package 的接口尚未落地。
- 因此：**本边界契约设计 READY，但运行时实现就绪度为 PARTIAL** —— 下一步（AT30+）才实现 Evidence Finalizer 最小装配 + trigger，且仍不进入 Execution Runner / 不创建授权文件 / 不触网 / 不自动提交 bounty。

---

## 6. 验证（Verification）

- 本文档为**纯设计交付**；未修改任何生产代码。
- `git diff --stat` 应仅显示新增 `docs/ai/PHASE6-FINAL-EVIDENCE-PACKAGE-BOUNDARY.md`（无 `??` 以外的 tracked 文件改动）。
- 冻结文件保持未触碰：Execution Runner（`run_targeted_audit.py`）、`PromotionGate`、verifier、`reporting/models.py`、`findings/models.py`、`audit/*.py`、`configs/local/*`。

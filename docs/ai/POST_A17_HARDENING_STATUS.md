# Post-A17 Hardening Status (Freeze Check)

> **Document Status**: `FREEZE-CHECK / AUTHORITATIVE SNAPSHOT`
> **Generated**: 2026-10-10 (Asia/Tokyo)
> **Repository**: `/home/zhz/Axiom`
> **Current Branch**: `main` · **HEAD**: `1c3b7ac`
> **Constraint Applied**: 冻结检查期间**禁止修改任何生产代码**；**禁止网络访问**；**只交付本报告**。
> **Note on Roadmap Path**: `docs/ai/AXIOM-ROADMAP.md` **不存在**。权威路线图实际位于
> `docs/adr/AXIOM-ROADMAP.md`。本报告以 `docs/adr/AXIOM-ROADMAP.md` 为准。

---

## 1. Authority Source

三层权威来源及其优先级关系（继承自 `docs/adr/AXIOM-ROADMAP.md` §0.2 优先级规则）：

```text
优先级 1  可直接验证的生产代码与测试证据（本报告的 Open Issue / Worktree 状态据此核对）
优先级 2  冻结的 Architecture Decisions / ADR Register（ADR 0008/0009/0010/0011）
优先级 3  已认证的阶段退出证据（47 项核心联合回归）
优先级 4  本报告所依据的路线图 `docs/adr/AXIOM-ROADMAP.md`
优先级 5  `HANDOFF.md` 操作快照
优先级 6  模型解读 / 散文叙述
```

- **ROADMAP** (`docs/adr/AXIOM-ROADMAP.md`)：定义 Phase 0–7 治理阶段与 D1–D7 架构冻结。
  头部标记 `Phase 0 CLOSED`、`D1–D7 FROZEN`、当前认证回归基线 `214 passed`。
- **HANDOFF.md**：操作快照。声明 A0–A17 迁移与认证已完成、D7 金丝雀硬化（ADR 0008/0009/0010）
  与主机精确匹配（ADR 0011）已完成；下一单项动为 **Phase 6 Track B Live Canary（ikuai8.com）**，
  状态 `[BLOCKED]`。
- **ADR** (`docs/adr/0008..0011`)：D7 授权有效期窗口、只读方法硬上限、授权类型白名单 + Fail-Closed、
  主机范围精确匹配。

**优先级裁决**：当 ROADMAP 与 HANDOFF 冲突时，按 §0.2 **ROADMAP 优先于 HANDOFF**。
已知冲突：ROADMAP 头部将 `Phase 1 (D2 Capability Enforcement)` 标为 CURRENT，
而 HANDOFF 反映 D7 硬化已完成、已进入 Phase 6 门前。此为**文档漂移**，待人工按优先级更新，
非本次冻结检查自行裁决范围。

---

## 2. Current Milestone

**A17: Bounty Delivery Pipeline（法定赏金交付流水线）— 状态 `COMPLETE`**

- **证据**：`HANDOFF.md` §8 / §20 将 A17 标记 `[x] 完结`；核心联合回归 `47 passed in 20.40s`
  （`test_aimy_a17_bounty_pipeline.py` 5 passed）。
- **已封板能力**：7-Question 赏金资格审查、两权分立（`Confirmed != Eligible`）、
  8 大法定交付物原子投影（OASIS SARIF 2.1.0 / OpenSSF OpenVEX 0.2.0 / HackerOne 草稿包）。

**结论**：A17 里程碑确认 `COMPLETE`，进入 Post-A17 硬化与审计阶段。

---

## 3. Post-A17 Audit Findings

以下审计发现来自对审计链
`FindingRecord → BountySubmissionPackage.compose_from_finding() → render_markdown()`
的只读审查（`axiom.reporting.models`）。**不编号 Atomic Task**，按 `OPEN / RESERVED` 登记，
等待人工裁决是否纳入后续硬化。

### Finding 1: Evidence Provenance Audit（物证溯源审计）
- **类别**：`BountySubmissionPackage.evidence_summary` 对空 `evidence_refs` 的语义。
- **原始 RED 现象**：`evidence_refs=[]` 时产出隐式空 `Evidence references: `（末尾空格、无标记），
  易被误读为"已验证"，且未显式失败。
- **当前状态**：`RESERVED`（修复已落地但未纳入权威基线）。
  生产代码已改为显式 `Evidence references: (none)`（见 Worktree `models.py` 未提交改动）；
  既有契约 `test_submission_package_semantic_boundary_contract.py::test_06` 已对齐新语义。
- **归档建议**：记为 RESERVED，待人工决定纳入 Phase 5 exit criteria 或保持冻结。

### Finding 2: Trace Fidelity（调用链保真）
- **类别**：`BountySubmissionPackage` 在投影链中静默丢弃 `FindingRecord.trace`。
- **原始 RED 现象**：`BountySubmissionPackage` 无 `trace` 字段；`render_markdown()` 无 `## Program Trace` 段，
  物理证据调用链（`file_path:line (scope) — description`）在法定提交物中永久丢失。
- **当前状态**：`RESERVED`（修复已落地但未纳入权威基线）。
  生产代码已新增 `trace: List[TraceStep]` 字段、`compose_from_finding` 拷贝 `finding.trace`、
  `render_markdown()` 新增 `## Program Trace` 段（空 trace 显式 `Program Trace: (none)`）。
- **归档建议**：记为 RESERVED，待人工决定纳入 Phase 5 exit criteria 或保持冻结。

### Finding 3: Empty Evidence Semantic（空证据语义）
- **类别**：空 `evidence_refs` 必须明确失败或明确为空语义，禁止伪造 evidence 内容。
- **约束对照**：`FindingSchemaValidator` 要求 CONFIRMED finding 的 `evidence_refs` 非空，
  `ReportProjector.__init__` 会 `assert_valid`。故空 evidence 的 CONFIRMED finding 在投影入口即被拦截；
  本发现覆盖**绕过 gate 的直接调用**路径，属防御纵深。
- **当前状态**：`RESERVED`（修复已落地但未纳入权威基线）。
  生产代码已对空 `evidence_refs` 产出显式 `(none)`，`test_bounty_submission_empty_evidence_semantics_contract.py` 全绿。
- **归档建议**：记为 RESERVED，与 Finding 1 同源，统一待人工裁决。

> **说明**：上述三项发现此前被会话本地命名为 Atomic Task 13/14/15。**本报告不采用 Atomic Task 编号**，
> 仅以 Finding 1/2/3 登记，符合"不要编号 Atomic Task"约束。

---

## 4. Worktree Status

**工作区状态：DIRTY（相对于 HEAD `1c3b7ac`）**。冻结检查期间**未修改任何生产代码**，
以下改动为 Post-A17 硬化审计的未提交产物：

```text
M  python/packages/core/src/axiom/reporting/models.py        ← Finding 1/2/3 修复（生产代码，未提交）
?? python/tests/test_evidence_provenance_integrity_contract.py      ← Finding 1 RED 存证
?? python/tests/test_bounty_submission_trace_fidelity_contract.py    ← Finding 2 契约
?? python/tests/test_bounty_submission_empty_evidence_semantics_contract.py  ← Finding 3 契约
?? python/tests/test_submission_package_semantic_boundary_contract.py  ← 既有契约 test_06 对齐新语义
```

- **生产代码改动**：仅 `models.py`（`axiom.reporting`，属 Phase 5 交付投影层，非扫描器/执行器核心）。
- **测试改动**：4 个文件，均为本报告所列发现的契约/存证，未删改核心回归套件。
- **卫生检查**：`git diff --check` 在改动前通过（无 merge conflict / trailing whitespace / EOF newline）。

---

## 5. Decision Gate

冻结检查**不自行选择**。交人工裁决以下二选一：

### Option A — 将 reporting hardening 合入 Phase 5 exit criteria
- **适用**：确认 `axiom.reporting` 的物证溯源 / 调用链保真 / 空证据语义修复属于
  **Phase 5: Authoritative Delivery Projection**（范围 `axiom.reporting`，退出门槛：投影纯净性 +
  SARIF/OpenVEX schema 合规）的覆盖范围。
- **动作**：将 `models.py` 修复 + 3 个契约测试纳入 Phase 5 退出证据，更新 `docs/adr/AXIOM-ROADMAP.md`
  Phase 5 完成状态与 `HANDOFF.md` §8/§20。
- **依赖**：先按 `docs/adr/AXIOM-ROADMAP.md` §0.2 裁决 ROADMAP(Phase 1) vs HANDOFF(D7/Phase 6) 文档漂移。

### Option B — 保持当前冻结状态，进入 Phase 6 Canary preparation
- **适用**：确认 Post-A17 审计修复**不阻塞** Phase 6 前置准备，维持 A0–A17/D7 封板基线不变。
- **动作**：保留 `models.py` 与 4 个测试为未提交状态（或 stash），不纳入权威基线；
  主线按 `HANDOFF.md` §4 推进 Phase 6（ikuai8.com 单切片金丝雀），状态 `[BLOCKED]` 待人工授权 A–D 条件。
- **依赖**：Phase 6 放行仍需真实可核验授权（`configs/local/authorized_canary.json` 目前不存在，
  唯一示例已过期且自注"非真实授权证明"）。

---

### 冻结检查结论
- A17 `COMPLETE` 已确认。
- 三项 Post-A17 审计发现（Evidence Provenance / Trace Fidelity / Empty Evidence Semantic）
  修复已落地于 `models.py` 与对应测试，**登记为 OPEN/RESERVED，不编号 Atomic Task**。
- 工作区 DIRTY，仅 `models.py` + 4 测试文件，**冻结检查期间未新增任何生产代码修改、未访问网络**。
- **决策留给人工**：Option A 或 Option B（本报告不代为选择）。

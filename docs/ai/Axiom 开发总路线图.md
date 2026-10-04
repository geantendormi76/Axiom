# Axiom 开发总路线图 v1.0

**版本**：v1.0  
**日期**：2026-10-04  
**目标**：将 Axiom 从 Invar 的 clean-room 精选迁移工程，逐步收敛为独立、可验证、可审计、面向授权安全研究与漏洞赏金交付的 canonical security-research engine（规范安全研究引擎）。

---

## 0. 总纲：Axiom 到底要成为什么

Axiom 不是“更小的 Invar”，也不是把 Invar 搬到另一个仓库。

Axiom 的最终形态是：

> **一个以物理证据为真值源、以严格契约为边界、以独立复核为闭环、以人工最终批准为提交闸门的安全研究与漏洞交付内核。**

目标链路固定为：

```text
Scope / RoE
   ↓
Recon / AST
   ↓
Triage
   ↓
Brain / Hypothesis
   ↓
Planner
   ↓
Typed Tool Gateway
   ↓
Physical Execution
   ↓
Canonical Artifact / ExecutionRecord / EvidenceRecord
   ↓
Truth Oracle
   ↓
Candidate / Finding
   ↓
Independent Fresh Verification
   ↓
PromotionGate
   ↓
BountyEligibilityGate
   ↓
Report / SARIF / OpenVEX / Submission Draft
   ↓
Human Approval
   ↓
Manual Platform Submission
```

**只有这条链路是主航线。** ResearchGraph、UI、缓存、数据库、LLM、报告模板、平台适配器都只能围绕它服务，不得成为第二真值源。

---

# 1. 最重要的 12 条不可破坏原则

## P01 — 真值只有一套

物理执行产生的 Artifact / ExecutionRecord / EvidenceRecord 是技术事实的 canonical source of truth（规范真值源）。

ResearchGraph、Finding、Report、UI、KnowledgeCard、缓存均为 projection（投影），不得反向定义事实。

## P02 — LLM 永远不是证据

LLM 只能：

- 提出假设；
- 规划下一步动作；
- 解释已有证据；
- 生成候选报告文本。

LLM 不得自行制造“漏洞已成立”的事实。

## P03 — 没有物理证据，就没有 CONFIRMED

任何 CONFIRMED finding 必须能够沿链路回溯：

`Finding → Verification → ExecutionRecord → Evidence → Raw Artifact`

## P04 — 独立验证必须真正独立

首次发现与复核必须具备明确的 originator / verifier 边界；禁止 self-verification（自我复核）伪装成独立验证。

## P05 — Technical Truth 与 Bounty Eligibility 分离

“技术上成立”与“平台值得接收/允许提交”是两个不同状态机。

必须至少保持：

```text
Technical Finding
        ↓
PromotionGate
        ↓
Promoted Knowledge / Canonical Finding
        ↓
BountyEligibilityGate
        ↓
Submission Candidate
```

## P06 — Scope / RoE 必须在物理请求之前执行

任何目标网络动作都必须先经过 scope / Rules of Engagement（范围与交战规则）检查。

禁止“先请求，失败后再解释为什么不在范围内”。

## P07 — 不建立第二执行器

未来无论加入 HTTP、Browser、CLI、API、Cloud、Mobile 等能力，都必须挂到统一 Tool Gateway / Executor Contract 下。

禁止出现 parallel transport、legacy executor、临时 subprocess runner 等第二执行路径。

## P08 — 不建立第二 Finding 语义

Candidate、Finding、Verification、Promotion、BountyEligibility 的状态必须唯一。

任何新模块必须复用既有契约，而不是重新定义 `confirmed / verified / valid / eligible` 等近义状态。

## P09 — 不因 UI 反向污染 Core

UI 是 projection + operator surface（操作界面），不是业务真值层。

没有桌面 UI 也不能阻塞核心研究引擎正确性。

## P10 — 不用一次性特殊规则换“看起来能跑”

禁止：

- 针对单一 endpoint 的硬编码；
- 针对某个漏洞类型的特判捷径；
- 靠字符串 magic value 绕过 gate；
- 为测试而改变生产语义。

## P11 — 测试是交付条件，不是补充工作

每一个新 contract 都必须经历：

```text
Red → Green → Refactor
```

没有测试，不进入下一阶段。

## P12 — Invar 是 source archaeology，不是 runtime dependency

Invar 的角色：

```text
Golden Reference / Source Archaeology / Contract Oracle
```

Axiom 的角色：

```text
Canonical Runtime / Clean-room Engine
```

Axiom 不得通过 `sys.path`、运行时 import、路径劫持等方式偷偷依赖 Invar。

---

# 2. 当前基线

## Invar

Invar 是成熟的 source-of-truth / reference repository，拥有大量已经证明过的安全研究、证据、验证、报告与运行时经验。

它的主要价值不再是“继续扩张”，而是：

> **提供已经证明过的 canonical contract、实现依据、失败经验和 golden tests。**

## Axiom

Axiom 当前已经拥有 clean-room 架构骨架，并已经迁移/建立：

- AST
- Recon
- Triage
- Brain
- Planner
- Skills
- Tools
- Oracle
- Evidence
- Graph
- Verifier
- findings 基础契约
- FreshSandboxVerifier
- 当前进入 PromotionGate / BountyEligibilityGate 阶段

当前 Findings 专项测试已达到 **7 passed**；Axiom 的完整回归基线仍应以最近一次真实 full suite 为准，不能用局部 7 passed 冒充全仓库 green。

---

# 3. 阶段总路线图

| 阶段 | 名称 | 目标 | 状态 |
|---|---|---|---|
| S0 | Constitution & Boundary Lock | 锁定 canonical owner、禁止重复系统 | 已完成/持续执行 |
| S1 | Finding Contract | Finding/Candidate/Schema 成为单一语义入口 | 已完成基础迁移 |
| S2 | Verification & Promotion | IndependentVerifier + PromotionGate | 当前阶段 |
| S3 | Bounty Eligibility | 技术成立与赏金资格分离 | S2 后立即进入 |
| S4 | Canonical Evidence Kernel | ExecutionRecord/EvidenceRecord/Artifact 真值链 | 核心迁移阶段 |
| S5 | Scope / Identity / Cross-run Safety | RoE、身份矩阵、跨运行证据隔离 | 核心安全闸门 |
| S6 | Tool Gateway & Physical Runtime | 唯一物理执行入口 | 核心运行时阶段 |
| S7 | Research Loop Integration | Recon→Triage→Brain→Planner→Execute 闭环 | 研究能力闭环 |
| S8 | Reporting & Submission Package | Findings/SARIF/OpenVEX/报告包 | 交付能力闭环 |
| S9 | Authorized Live Canary | 真实授权目标上的最小可证明运行 | 真实能力验收 |
| S10 | Desktop / Operator Surface | UI 只做 canonical projection | 产品层 |
| S11 | Hardening / Benchmark / Recovery | 故障、恢复、并发、审计、回归 | 生产硬化 |
| S12 | Butian Operational Release | 面向补天的人工批准式交付链 | 最终运营态 |

**核心原则：S4–S9 是发动机，S10 不是发动机。**

---

# 4. S0 — Constitution & Boundary Lock

### 目标

建立 Axiom 的“航线控制系统”。之后所有开发任务都必须先回答：

1. 这个能力属于哪个 canonical module？
2. 真值从哪里产生？
3. 谁拥有状态？
4. 谁负责执行？
5. 哪个 contract 保证边界？
6. 哪个 test 能证明没有重复语义？

### 必须产出

建议长期维护以下治理文档：

```text
AXIOM-DEVELOPMENT-ROADMAP.md
MODULE-OWNERSHIP.md
CANONICAL-CONTRACTS.md
SOURCE-OF-TRUTH.md
DUPLICATE-SYSTEM-POLICY.md
GOLDEN-CONTRACTS.md
DEPRECATION-PLAN.md
LIVE-CANARY-POLICY.md
```

### Gate

任何 PR/开发动作若无法回答“canonical owner 是谁”，直接停。

---

# 5. S1 — Finding Contract

### 已完成的方向

Axiom 已建立 findings 模块，目标是把以下概念收敛：

```text
Candidate
CandidateFingerprint
CandidateConsolidator
FindingRecord
FindingSchemaValidator
```

### 这一阶段绝不做的事

不要在 Finding 层加入：

- 网络执行；
- Browser；
- 报告上传；
- LLM agent；
- UI state；
- 平台 API。

Finding 必须是“事实的结构化结果”，不是运行时。

### Gate

必须拥有：

- valid confirmed finding test；
- needs-validation test；
- rejected finding test；
- schema validation；
- trace/evidence path validation；
- round-trip serialization；
- duplicate fingerprint contract。

之后才能进入 S2。

---

# 6. S2 — Independent Verification + PromotionGate

## 目标

把“发现”升级为“可进入知识/报告链的技术事实”。

### 必须迁移

```text
IndependentVerifier
VerificationOutcome
VerificationSummary
PromotionGate
PromotionGateError
```

### PromotionGate 的核心意义

PromotionGate 不是“又一个 validator”。

它是：

> **Finding 能否离开候选态进入 canonical/promoted state 的唯一技术闸门。**

至少必须保证：

```text
schema valid
AND verdict == CONFIRMED
AND independent verification passed/corrected
AND trace exists
AND evidence_refs exists
AND no unresolved blocker
AND severity exists
```

### 必须测试

```text
self-verification → reject
independent verification → pass
correction → preserve canonical semantics
unverified finding → reject
needs_validation → reject
rejected → reject
fully verified finding → promote
```

### Gate

只有 `PromotionGate.is_promotable() == true` 的 Finding 才能进入下一层。

---

# 7. S3 — BountyEligibilityGate

## 目标

把“技术漏洞”转换成“符合目标平台/项目交付条件的漏洞候选”。

### 七问模型

Axiom 应长期保持类似以下 checklist：

```text
1. Is in scope?
2. Has concrete impact?
3. Has working PoC?
4. Has clean reproduction?
5. Is novel / not duplicate?
6. Is category allowed?
7. Is triager-acceptable / complete?
```

### 状态

必须有明确枚举，例如：

```text
ELIGIBLE
REJECTED_NOT_CONFIRMED
REJECTED_OUT_OF_SCOPE
REJECTED_NO_POC
REJECTED_NO_VERIFICATION
REJECTED_DUPLICATE
REJECTED_EXCLUDED_CATEGORY
REJECTED_INSUFFICIENT_IMPACT
```

### 关键原则

`BountyEligibilityGate` 不能修改底层技术 Finding 来“让它过关”。

它只能产生 eligibility result。

### Gate

形成明确链路：

```text
FindingRecord
  ↓
PromotionGate
  ↓
Promoted Finding
  ↓
BountyEligibilityGate
  ↓
Submission Candidate
```

技术失败与平台失败必须可分别解释。

---

# 8. S4 — Canonical Evidence Kernel

这是 Axiom 真正的“地基”。

## 目标

把以下对象迁移成唯一真值层：

```text
ExecutionRecord
Attempt
EvidenceRecord
RawArtifact
EvidenceRef
Content Hash
Run / Task / Attempt identity
```

### 最重要原则

```text
attempts_count == len(attempts)
```

任何 retry / recovery / resume 逻辑必须通过 `attempts` 投影得出，不能出现第二计数器。

### Evidence 身份

Evidence 必须能定位到：

```text
run_id
task_id
attempt_id
evidence_id
content_hash
```

并且具有稳定、可追溯的 canonical identifier。

### 跨运行安全

同一物理证据不能因为 filename、endpoint 或 finding title 相似就被不同 run 错误复用。

必须至少考虑：

```text
run
 task
  attempt
   evidence
    content
```

### Gate

必须证明：

- execution round-trip；
- evidence round-trip；
- attempt count invariant；
- hash stability；
- cross-run isolation；
- stale evidence rejection；
- finding → evidence back-reference；
- evidence → raw artifact back-reference。

---

# 9. S5 — Scope / RoE / Identity / Cross-run Safety

## 9.1 Scope / RoE

所有物理网络动作：

```text
Proposed Action
 ↓
Scope / RoE Gate
 ↓
Allowed Physical Request
```

而不是：

```text
Physical Request
 ↓
Oops, scope violation
```

必须支持至少：

- domain scope；
- excluded paths；
- authorized HTTP verbs；
- target context；
- explicit deny。

## 9.2 Identity Matrix

当研究涉及匿名、普通用户、管理员、租户 A/B 等差异时，IdentityMatrix/AuthPrincipal 必须成为 canonical identity abstraction（规范身份抽象）。

不能靠在 planner 里写：

```text
if admin: ...
if user2: ...
```

## 9.3 Authorization differential

尤其是 404/403/“资源不存在”语义，必须保持：

```text
header-only hint
    → PARTIAL / inconclusive

controlled auth differential
    → can establish HIDDEN_BY_AUTHZ
```

### Gate

未经 Scope/RoE/Identity 授权的动作不能进入 Physical Executor。

---

# 10. S6 — Tool Gateway & Physical Runtime

这是 Axiom 从“分析框架”变成“真实研究引擎”的关键阶段。

## 架构

```text
Brain / Planner
      ↓
Typed Action
      ↓
Tool Gateway
      ↓
Policy / Scope / Identity
      ↓
Physical Executor
      ↓
Raw Artifact
      ↓
ExecutionRecord / EvidenceRecord
```

## 任何工具必须满足

```text
Typed Input
Typed Output
Explicit Error
Scope Check
Identity Context
Evidence Binding
Deterministic Audit Metadata
```

## 不允许

- planner 直接 requests；
- Brain 直接 subprocess；
- Skill 直接碰 host；
- browser 独立执行链；
- debug executor 偷偷跑真实请求；
- report module 自己重新请求 endpoint。

### Gate

通过一个统一 physical execution path 完成一次本地 fixture 的完整证据闭环。

---

# 11. S7 — Research Loop Integration

现在才把 Axiom 已有的认知模块真正串起来：

```text
Recon
 ↓
AST
 ↓
Triage
 ↓
Hypothesis
 ↓
Brain
 ↓
Planner
 ↓
Typed Tool Call
 ↓
Evidence
 ↓
Oracle
 ↓
Candidate
 ↓
Verification
```

## 这里最容易发生航线偏移

不要让“Agent”成为一等真值对象。

Agent 是 orchestration state machine（编排状态机），不是 evidence state machine（证据状态机）。

它可以决定“下一步尝试什么”，但不能决定“漏洞是真的”。

## Gate

必须能在 deterministic fixture 上完成至少一轮多步研究：

```text
hypothesis
→ action
→ physical result
→ evidence
→ updated hypothesis
→ next action
```

并且最终 Finding 的成立依据仍来自 Evidence/Oracle，而不是 LLM 自述。

---

# 12. S8 — Reporting & Submission Package

## 目标

将已通过验证的技术事实转换为可审计交付包。

建议统一生产：

```text
findings.json
execution.jsonl
SARIF 2.1.0
OpenVEX
BOUNTY-SUBMISSION.md
Evidence index
PoC bundle
Verification summary
```

### 报告生成原则

Report projector 只读 canonical data。

禁止：

```text
reporter → 重新扫描
reporter → 重新请求
reporter → 重新计算真值
```

报告只能解释事实，不能生产事实。

### Submission Package

最终交付对象建议定义为：

```text
BountySubmissionPackage
├── target / scope context
├── finding metadata
├── impact
├── reproduction
├── request / response evidence
├── PoC
├── verification
├── remediation guidance
├── dedupe fingerprint
├── audit trail
└── human approval state
```

---

# 13. S9 — Authorized Live Canary

这是 Axiom 是否真正“有发现能力”的分水岭。

## 两条验证轨道必须永久分离

### Track A — Deterministic Fixture

用途：

- contract test；
- CI；
- regression；
- failure reproduction；
- benchmark。

### Track B — Authorized Live Target

用途：

- 证明真实网络能力；
- 证明 scope / RoE 生效；
- 证明真实 HTTP / API 证据链；
- 证明 fresh verification；
- 证明完整报告。

**Fixture 成功永远不能冒充 Live Discovery 成功。**

## Canary 原则

一次只验证一个垂直切片：

```text
1 target
1 scope policy
1 identity matrix
1 hypothesis family
1 tool chain
1 evidence chain
1 finding
1 independent verification
1 report
```

不要一开始就做“大规模自动化挖洞”。

---

# 14. S10 — Desktop / Operator Surface

UI 最后做。

UI 只负责：

```text
Load canonical artifacts
↓
Render canonical state
↓
Human inspect
↓
Human approve / reject
↓
Display audit trail
```

UI 绝不负责：

- 自己判断漏洞真假；
- 自己重新执行 HTTP；
- 自己维护第二份 Evidence；
- 自己改 Finding 状态绕过 gate；
- 自己生成不同于 canonical report 的 verdict。

### UI Contract

核心验收：

> UI 展示的 verdict、severity、evidence、verification、eligibility 必须与 canonical execution / finding / submission package 一致。

---

# 15. S11 — Hardening / Benchmark / Recovery

进入生产前必须补：

## 故障

- timeout；
- partial response；
- retry；
- duplicate request；
- stale artifact；
- corrupted evidence；
- verifier failure；
- interrupted run；
- resume。

## 安全

- scope violation blocked；
- excluded path blocked；
- forbidden verb blocked；
- identity mismatch blocked；
- cross-run evidence contamination blocked；
- unverified finding cannot promote；
- ineligible finding cannot submit。

## 性能

至少建立：

```text
fixture benchmark
research-loop benchmark
evidence serialization benchmark
verification benchmark
report generation benchmark
```

## Recovery

任何长任务都必须能回答：

```text
现在跑到哪里？
哪些动作真实发生过？
哪些证据已落盘？
哪一步可以安全 resume？
哪些旧证据不能复用？
```

---

# 16. S12 — Butian Operational Release

Axiom 的最终产品定位不是“自动提交机器人”，而是：

> **自动化研究 + 证据固化 + 独立验证 + 报告准备 + 人工最终批准。**

截至 2026-10-04，补天公告索引显示平台在 2026-07-13/14 已发布 AI 生成漏洞报告提交规范及相关违规处置公告；官方说明强调 AI 可辅助信息收集、初步分析，但最终报告内容须经人工验证确认后提交。citeturn561759search0

补天公开页面也明确区分专属 SRC、公益 SRC，并说明专属 SRC 的可测范围由厂商的奖励计划规定；测试范围、奖励规则和处理流程需要结合具体项目规则判断。citeturn561759search1turn516033search7

因此最终产品链必须是：

```text
Axiom Autonomous Research
        ↓
Verified Finding
        ↓
Bounty Eligibility
        ↓
Submission Draft
        ↓
Human Review / Approval
        ↓
Manual Submission
```

不是：

```text
LLM
 ↓
Generate Report
 ↓
Auto Submit Everything
```

此外，补天及其项目页面对不同项目的测试范围、并发、自动化扫描、生产环境敏感操作、真实用户数据等可能有具体限制，因此这些规则必须进入 Scope/RoE，而不是写死成“平台统一允许/禁止”的假设。citeturn516033search5turn561759search0

---

# 17. 最终架构图

```text
                    ┌──────────────────────┐
                    │   Human Operator     │
                    │ Review / Approval    │
                    └──────────┬───────────┘
                               │
                    ┌──────────▼───────────┐
                    │ Submission Package   │
                    │ Report / PoC / VEX   │
                    └──────────┬───────────┘
                               │
                    ┌──────────▼───────────┐
                    │ BountyEligibility    │
                    └──────────┬───────────┘
                               │
                    ┌──────────▼───────────┐
                    │    PromotionGate     │
                    └──────────┬───────────┘
                               │
                    ┌──────────▼───────────┐
                    │ IndependentVerifier  │
                    └──────────┬───────────┘
                               │
                    ┌──────────▼───────────┐
                    │ Finding / Candidate  │
                    └──────────┬───────────┘
                               │
                    ┌──────────▼───────────┐
                    │ Truth Oracle         │
                    └──────────┬───────────┘
                               │
                    ┌──────────▼───────────┐
                    │ Canonical Evidence   │
                    │ Exec / Attempt / Raw │
                    └──────────┬───────────┘
                               │
                    ┌──────────▼───────────┐
                    │ Physical Executor    │
                    └──────────┬───────────┘
                               │
                    ┌──────────▼───────────┐
                    │ Typed Tool Gateway   │
                    └──────────┬───────────┘
                               │
            ┌──────────────────┴──────────────────┐
            │ Scope / RoE / Identity / Policy    │
            └──────────────────┬──────────────────┘
                               │
          ┌────────────────────┴────────────────────┐
          │ Recon / AST / Triage / Brain / Planner │
          └─────────────────────────────────────────┘
```

**垂直切片永远从上到下贯穿；模块新增永远从边界契约开始，而不是从 UI 开始。**

---

# 18. 开发顺序：未来每个任务都按这一套

每一个开发任务必须写成：

```text
[1] Objective
[2] Canonical owner
[3] Existing source authority
[4] Contract to migrate / extend
[5] Test to prove the contract
[6] Implementation
[7] Full regression
[8] Exit gate
```

然后只允许进行一个 atomic engineering action（原子工程动作）。

### 推荐节奏

```text
Inspect
 ↓
Contract
 ↓
Red Test
 ↓
Implementation
 ↓
Green Test
 ↓
Refactor
 ↓
Regression
 ↓
Update Roadmap State
```

---

# 19. AI 防偏航规则（可直接作为每次开发 Prompt 的头部）

下面这段应长期作为 Axiom 开发的“航线约束”：

```text
你正在开发 Axiom。

最高优先级目标：保持 Axiom 的 canonical security-research architecture，不得发生架构航线偏移。

1. Invar 是 source archaeology / golden reference，不是 runtime dependency。
2. 不得通过 sys.path、运行时 import、路径劫持等方式依赖 Invar。
3. Evidence / ExecutionRecord / Raw Artifact 是唯一技术真值源。
4. ResearchGraph、Finding、Report、UI、KnowledgeCard 都是 projection，不得产生第二真值。
5. LLM 只能提出假设、规划动作、解释已有证据、生成文本；LLM 不能制造漏洞事实。
6. 所有真实网络动作必须经过 Scope/RoE + Identity + Tool Gateway + Physical Executor。
7. 禁止创建第二执行器、第二 transport、第二 evidence store、第二状态机。
8. Technical Truth 与 Bounty Eligibility 必须分离。
9. Independent Verification 必须独立，禁止 self-verification 伪装。
10. CONFIRMED 必须可追溯到物理证据。
11. Report 只能投影 canonical data，不得重新扫描、重新请求或重新判定漏洞真假。
12. UI 只能展示/操作 canonical state，不得拥有独立 verdict。
13. Fixture test 与 Authorized Live Canary 必须严格分离。
14. 不允许为单一 endpoint / 单一漏洞类型增加 hardcoded special case。
15. 不要为了“先跑起来”增加绕过 gate 的临时逻辑。
16. 每个新 contract 必须 Red → Green → Refactor，并通过相关回归测试。
17. 每次只做一个 atomic engineering action。
18. 若无法证明 canonical owner、truth source、contract boundary，应停止实现并先进行 source inspection。
19. 当前 roadmap phase 是唯一允许的开发航段；不得提前建设后续阶段功能。
20. 完成任务后必须报告：变更、测试、仍未完成事项、是否跨阶段，以及下一原子动作。
```

---

# 20. 当前“唯一允许航线”

截至本路线图建立时，Axiom 的即时顺序锁定为：

```text
CURRENT
  ↓
S2 PromotionGate + IndependentVerifier
  ↓
S3 BountyEligibilityGate
  ↓
S4 Canonical Evidence Kernel
  ↓
S5 Scope / Identity / Cross-run Safety
  ↓
S6 Tool Gateway / Physical Runtime
  ↓
S7 Research Loop Integration
  ↓
S8 Reporting / Submission Package
  ↓
S9 Authorized Live Canary
  ↓
S10 Desktop / Operator UI
  ↓
S11 Hardening / Benchmark / Recovery
  ↓
S12 Butian Operational Release
```

### 明确禁止跳跃

在 S2–S9 未完成之前，不得把主要开发精力转移到：

- 大型桌面 UI；
- 自动提交平台机器人；
- 第二套 Agent framework；
- 第二套 Browser automation engine；
- 大规模并发扫描；
- 花哨 dashboard；
- 另一套 report schema；
- 新的 evidence database；
- 与真实证据无关的“智能评分”。

---

# 21. 最终成功标准

Axiom 真正完成，不是“代码很多”或“测试很多”，而是能够稳定证明下面这条链：

```text
Given an authorized target and an explicit RoE,

Axiom can:

1. discover or receive a research surface;
2. form a typed hypothesis;
3. plan a bounded action;
4. pass scope / identity policy;
5. execute through the single physical gateway;
6. persist canonical evidence;
7. reason from evidence rather than model assertion;
8. produce a candidate;
9. independently re-verify it;
10. promote only when the technical gate passes;
11. evaluate bounty eligibility separately;
12. produce a reproducible submission package;
13. present the same canonical truth to the human operator;
14. require human approval before platform submission;
15. reproduce the complete evidence chain later.
```

如果这一条能在 **deterministic fixture + authorized live canary** 两条轨道上分别被证明，Axiom 才真正完成从“clean-room migration”到“canonical operational engine”的跃迁。

---

# 22. 最终口号

> **先确定 canonical owner，再实现功能；先确定 truth source，再构建图；先固定 Tool Contract，再扩展工具；先证明真实发现能力，再扩展 UI；先通过独立验证，再谈 promotion；先完成平台资格，再谈提交。**

> **Axiom 不追求“什么都能做”，而追求“每一件它做的事，都能证明为什么可信”。**

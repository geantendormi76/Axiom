# Aimy → Axiom 核心能力高保真迁移与验证工程路线图

## 0. 文档定位

本路线图是 Axiom 引入 Aimy 的最高层工程实施计划。

它不是 Aimy README 的复述，也不是代码迁移清单，而是：

```text
Aimy 外部研究能力
        ↓
Axiom 架构边界
        ↓
逐模块取证
        ↓
逐模块迁移
        ↓
逐模块行为等价验证
        ↓
逐阶段集成
        ↓
最终进入 Axiom canonical research pipeline
```

本路线图建立四个绝对目标：

1. **高保真 (High Fidelity)**：核心研究语义、算法、规则、payload、detector、分析逻辑不得在迁移过程中无依据改变。
2. **可追溯 (Traceability)**：任何迁移后的代码都能够追溯到 Aimy 的明确源文件、源版本与源代码范围。
3. **可验证 (Verifiability)**：任何迁移能力必须具有自动化行为验证，不允许“看起来一样”。
4. **架构无损 (Architecture Preservation)**：迁移不得破坏 Axiom 的单一物理执行路径、单一真值链、独立验证和唯一 Promotion Edge。

---

# 1. 总体架构原则

## 1.1 Aimy 的角色

Aimy 被定义为：

```text
External Security Research Knowledge / Heuristics Source
```

而不是：

```text
Second Scanner
Second Executor
Second Truth Oracle
Second State Machine
```

Axiom 已经明确规定：

```text
LLM proposal ≠ technical fact
ResearchGraph ≠ truth source
Report ≠ truth source
```

同时所有真实网络动作必须经过：

```text
Scope / RoE
    ↓
Capability
    ↓
Tool Gateway
    ↓
Physical Executor
    ↓
Canonical Evidence
```

Axiom 禁止第二执行器、第二 transport、第二 evidence store 和第二状态机。

因此 Aimy 的任何能力进入 Axiom 后必须服从：

```text
Aimy decides what is interesting
Axiom decides what is allowed
Axiom decides what is executed
Axiom decides what is evidence
Axiom decides what is true
Axiom decides what is confirmed
```

---

# 2. 高保真迁移的正式定义

“高保真”不能定义成简单的文件复制。

本工程的高保真定义为：

```text
Source Semantic Fidelity
+
Behavioral Fidelity
+
Data/Return Fidelity
+
Boundary Fidelity
+
Regression Fidelity
+
Provenance Fidelity
```

即：

### Source Semantic Fidelity

原算法的：

```text
条件
分支
匹配规则
数据处理顺序
变换规则
判别规则
默认值
边界情况
```

不能未经证明改变。

### Behavioral Fidelity

相同输入下：

```text
Aimy original
      vs
Axiom migrated
```

输出必须：

```text
等价
或
满足预先定义的兼容差异
```

任何差异必须有：

```text
事实原因
+ 架构原因
+ 测试覆盖
```

而不能由模型自行“优化”。

### Provenance Fidelity

每个迁移模块必须有：

```text
source_repository
source_commit
source_path
source_hash
source_symbol
source_line_range
destination_path
destination_symbol
migration_mode
behavioral_test
```

---

# 3. AI Code Generation Freeze

这是整个工程最重要的新规则。

## 3.1 禁止 AI 自行创造迁移代码

以后 Pi / 38B 不得出现：

```text
“我认为这里应该这样实现”
“为了适配 Axiom，我重写成……”
“我补充了一个更好的 detector”
“我顺便优化了……”
“我根据 README 推测……”
```

这些全部视为：

```text
UNVERIFIED GENERATED LOGIC
```

禁止进入生产代码。

## 3.2 AI 可以做什么

AI 只允许：

```text
Source Extraction
Dependency Mapping
Mechanical Adaptation
Type Mapping
Boundary Refactoring
Test Construction
Behavioral Verification
```

且每一步都必须有来源。

---

# 4. 三种合法迁移模式

所有 Aimy 模块必须先分类，然后只能使用以下三种迁移模式之一。

## Mode 1 — Exact Port

适用于：

```text
纯算法
纯数据
纯 parser
纯 matcher
纯 classifier
纯 transformation
纯 response analysis
```

特点：

```text
原始逻辑尽可能保持不变
只修改：
    package path
    import
    type annotation
    logging boundary
```

不得修改算法本身。

---

## Mode 2 — Contracted Adaptation

适用于：

```text
Aimy logic + Aimy-specific I/O
Aimy logic + requests
Aimy logic + session
Aimy result dict
```

实施：

```text
Aimy original core logic
        ↓
隔离 I/O
        ↓
Axiom contract
```

例如：

```text
Aimy:
    detector(response)

Axiom:
    detector(CanonicalResponse)
```

核心 detector 算法保持最大一致性。

真正网络访问改由：

```text
Axiom HttpTransport
```

承担。

---

## Mode 3 — Reimplementation by Specification

只有在以下情况才允许：

```text
Aimy 原实现严重绑定：
    requests
    browser
    subprocess
    socket
    OOB
    Kali
    global state
```

并且无法安全直接迁移。

此时不得：

```text
模型自由重写
```

而必须：

```text
Aimy source behavior
        ↓
Formal behavioral specification
        ↓
Tests
        ↓
Axiom implementation
        ↓
Parity test
```

也就是：

> **先把原实现变成可执行规格，再重实现。**

---

# 5. Aimy 能力分层

Aimy 当前并非纯知识库；其 `pyproject.toml` 显示它是一个完整的 Python 工具链，而且直接依赖 `requests` 等网络能力。

因此必须把源码拆成六类。

## CLASS A — KNOWLEDGE

允许迁移：

```text
payload corpus
payload family
WAF signature
DBMS hints
JWT patterns
framework fingerprints
parameter semantics
encoding knowledge
detection markers
```

优先级：

```text P0
```

---

## CLASS B — PURE RESEARCH LOGIC

允许高保真迁移：

```text
classifier
matcher
parser
response analyzer
semantic comparison
heuristic
scoring logic
mutation generator
```

优先级：

```text P0
```

---

## CLASS C — RESEARCH ORCHESTRATION

允许吸收设计，但不得直接复制第二状态机：

```text
attack graph
attack tree
chain reasoning
hypothesis generation
strategy selector
coverage reasoning
```

处理方式：

```text
Aimy implementation
        ↓
extract behavior / rule
        ↓
Axiom Hypothesis / Planner contract
```

优先级：

```text P1
```

---

## CLASS D — IDENTITY / AUTHORIZATION RESEARCH LOGIC

高价值：

```text
dual session
session matrix
auth reasoning
BOLA reasoning
subject comparison
authorization hypothesis
```

这些必须优先研究。

它们与 Axiom 的：

```text
ThreatModel
AttackerProfile
ResearchGraph
InformationGainPlanner
```

天然存在结合点。

优先级：

```text P0/P1
```

---

## CLASS E — PHYSICAL EXECUTION

禁止直接迁移：

```text
requests.Session
requests.get/post
socket
raw TCP
OOB listener
Playwright network
MITM
packet capture execution
Kali executor
arbitrary subprocess network calls
```

必须重新接入：

```text
Axiom Tool Gateway
```

Axiom 当前 canonical physical path 是：

```text
HttpTransport
    ↓
CurlToolAdapter
    ↓
curl
```

而不是允许各模块自由发包。

优先级：

```text REJECT DIRECT PORT
```

---

## CLASS F — WEAPONIZATION / AUTONOMOUS ATTACK CONTROL

第一代 Axiom 集成直接排除：

```text
reverse shell
weaponization
auto-pwn
uncontrolled target expansion
uncontrolled method expansion
destructive automation
```

这些不是当前迁移目标。

---

# 6. A0 — Immutable Source Pin

这是工程真正的第一阶段。

## 目标

把 Aimy 当前版本变成：

```text
Immutable External Source
```

记录：

```text
Repository:
    https://github.com/Prohao42/aimy-skill

Version:
    3.7.5

License:
    MIT

Commit:
    EXACT SHA REQUIRED

Snapshot:
    EXACT DATE/TIME

Source Hash Manifest:
    REQUIRED
```

当前公开 `pyproject.toml` 明确显示 Aimy 版本 3.7.5 和 MIT license。

## A0 验收

必须产生：

```text
AIMY_SOURCE_MANIFEST
```

包含：

```text
repository
commit
version
license
all source file SHA256
```

没有这个文件：

```text
禁止进入代码迁移。
```

---

# 7. A1 — Capability Inventory

对 Aimy 整个仓库建立：

```text
Capability Matrix
```

每个模块都必须得到一个记录。

建议 schema：

```text
CapabilityRecord

source_path
module
symbol
category
dependencies
side_effects
network_access
filesystem_access
process_access
browser_access
statefulness
returns
inputs
risk
migration_mode
priority
axiom_destination
status
```

例如：

```text
payload_engine
    category = KNOWLEDGE
    side_effect = NONE
    network = NONE
    mode = EXACT_PORT
    priority = P0
```

而：

```text
http_client
    category = PHYSICAL_EXECUTION
    network = YES
    mode = REJECT_DIRECT_PORT
```

---

# 8. A2 — Dependency Graph

不能按目录顺序迁移。

必须先建立：

```text
Module Dependency Graph
```

例如：

```text
payload_engine
      ↓
sql_detector
      ↓
sql_workflow
      ↓
orchestrator
      ↓
http_client
```

经过分析之后：

```text
payload_engine       → migrate
sql_detector         → migrate
sql_workflow         → adapt
orchestrator         → redesign
http_client          → reject direct port
```

这样避免把大量 executor 代码连带搬进 Axiom。

---

# 9. A3 — Source Boundary Audit

每个准备迁移的文件必须分析：

```text
imports
globals
I/O
network
subprocess
environment
filesystem
randomness
time
concurrency
state mutation
exception behavior
return shape
```

重点判断：

```text Pure
Impure
Mixed
```

### Pure

可直接迁移。

### Impure

必须 adapterize。

### Mixed

必须拆边界。

---

# 10. A4 — Provenance Ledger

建立永久迁移账本。

建议记录：

```text
AimyMigrationLedger

ID
source_commit
source_file
source_symbol
source_sha256
destination_file
destination_symbol
migration_mode
source_behavior
adapter_changes
intentional_differences
test_ids
verification_status
review_status
```

每一个生产函数都必须能回答：

```text
这个函数从 Aimy 哪里来的？
哪个 commit？
为什么修改？
修改了什么？
怎么证明没丢行为？
```

回答不了：

```text
禁止进入 production。
```

---

# 11. A5 — Golden Behavioral Corpus

这是高保真迁移的真正核心。

不能只做：

```text pytest passes
```

必须建立：

```text Golden Corpus
```

每个 Aimy 能力定义：

```text input
expected output
expected classification
expected side effects
expected exception
```

形成：

```text
Aimy Original
      ↓
Golden Record

Axiom Migration
      ↓
Compare
```

---

# 12. A6 — Differential Parity Harness

建立：

```text
Aimy Original
        vs
Axiom Migrated
```

的差分验证。

比较：

```text return value
classification
payload generated
ordering
normalization
exceptions
boundary handling
```

允许差异必须显式声明。

例如：

```text Source:
requests.Response

Axiom:
CanonicalResponse
```

这是：

```text structural difference
```

而不是：

```text semantic difference
```

---

# 13. A7 — Knowledge Migration

第一批迁移：

```text P0
```

优先：

```text payload families
payload generators
parameter semantics
framework fingerprints
WAF signatures
DBMS hints
encoding logic
response markers
```

产出：

```text Axiom-owned typed knowledge
```

原则：

```text Aimy source
    ↓
Axiom typed representation
```

而不是：

```text Axiom imports arbitrary aimy dict
```

---

# 14. A8 — Detector Migration

第二批：

```text SQLi heuristics
XSS context reasoning
SSRF heuristics
JWT analysis
BOLA reasoning
response classification
semantic diff
false-positive logic
```

统一落到：

```text Research Heuristic
```

例如：

```text DetectionHeuristic
ResponseHeuristic
ParameterHeuristic
AuthorizationHeuristic
MutationHeuristic
```

输出只能是：

```text Hypothesis
Signal
Observation
Recommendation
```

不能输出：

```text CONFIRMED
```

---

# 15. A9 — Dual-Principal / Authorization Integration

这是建议重点投入的一阶段。

目标：

```text Aimy dual-session knowledge
        ↓
Axiom AttackerProfile
        ↓
Axiom Research Hypothesis
        ↓
Axiom Planner
```

例如概念层：

```text Subject A
     ↓
Object X
     ↑
Subject B
```

Aimy 可以提供：

```text “应该进行这种跨主体差分”
```

Axiom 才产生：

```text Typed Research Action
```

最终判断仍由：

```text Evidence
+
InvariantEvaluator
+
Verification
```

完成。

---

# 16. A10 — Response / Semantic Analysis Integration

Aimy 中的：

```text semantic diff
response profiling
false-positive filtering
verification heuristics
```

重点进行：

```text behavior extraction
```

而不是直接导入 Aimy verdict。

正确：

```text Aimy heuristic
       ↓
Axiom Observation
       ↓
Axiom SemanticEquivalence
       ↓
Axiom InvariantEvaluator
```

Axiom 已经定义了：

```text SAME_RESOURCE
DIFFERENT_RESOURCE
UNKNOWN
```

三值语义，不允许 Aimy 的任意 confidence score 直接代替它。

---

# 17. A11 — Typed Operator Compilation

这是 Aimy 与 Axiom 真正开始深度融合的阶段。

模式：

```text Aimy mutation knowledge
        ↓
Operator Specification
        ↓
Axiom Typed Operator
        ↓
HttpSendSpec
```

要求：

```text pure
deterministic
bounded
side-effect free
typed
auditable
```

Axiom 已经规定 Typed Operators 生成不可变 `HttpSendSpec`，并明确禁止在 operator 层产生外部副作用。

---

# 18. A12 — Planner Integration

把 Aimy 的“研究经验”接入：

```text ThreatModel
       ↓
Hypothesis
       ↓
InformationGainPlanner
       ↓
PrioritizedExperiment
```

而不是：

```text Aimy orchestrator
       ↓
自主发包
```

Axiom Planner 保持唯一 scheduling authority。

---

# 19. A13 — Fixture-First Verification

所有新迁移能力必须首先在：

```text LocalFixtureServer
```

验证。

严格禁止：

```text 新 capability
      ↓
第一次运行
      ↓
真实目标
```

必须：

```text Aimy Golden Corpus
        ↓
Axiom Fixture
        ↓
Axiom Evidence
        ↓
Oracle
```

Track A 与 Track B 必须严格分离；Axiom 已明确规定本地 deterministic fixture 与 authorized live target 是两个不同轨道。

---

# 20. A14 — Full Chain Integration

此时才将 Aimy-derived capabilities 接入完整链：

```text Endpoint
    ↓
Triage
    ↓
Aimy-derived Knowledge
    ↓
Hypothesis
    ↓
Planner
    ↓
Typed Operator
    ↓
Capability Gate
    ↓
Scope / RoE
    ↓
Tool Gateway
    ↓
Physical Execution
    ↓
Evidence
    ↓
Oracle
    ↓
Candidate
    ↓
Fresh Verification
    ↓
Independent Verification
    ↓
PromotionGate
```

这才叫：

```text Aimy integrated into Axiom
```

---

# 21. A15 — Evidence & Verification Certification

必须证明：

```text Aimy contribution
```

不会污染：

```text Evidence
Truth
Finding
Verification
Promotion
```

需要验证：

```text Aimy heuristic changed
    ↓
Axiom evidence still canonical

Aimy score changed
    ↓
Finding truth unchanged unless physical evidence changed

Aimy recommendation false
    ↓
Axiom remains UNKNOWN / REFUTED

Aimy says vulnerable
    ↓
No automatic CONFIRMED
```

Axiom 的 Finding 正确生命周期必须保持：

```text Candidate
 ↓
Fresh Verification
 ↓
Independent Verification
 ↓
PromotionGate
 ↓
CONFIRMED
```

---

# 22. A16 — Live Canary

这是整个迁移的最后阶段，而不是第一阶段。

只有满足：

```text A0 GREEN
A1 GREEN
A2 GREEN
A3 GREEN
A4 GREEN
A5 GREEN
A6 GREEN
A7 GREEN
A8 GREEN
A9 GREEN
A10 GREEN
A11 GREEN
A12 GREEN
A13 GREEN
A14 GREEN
A15 GREEN
```

才允许：

```text Authorized Live Canary
```

而且坚持：

```text one vertical slice
read-only first
minimum request count
highest evidence density
```

不允许因为：

```text “Aimy 以前就是这么扫的”
```

而放开 Axiom 的 RoE。

---

# 23. A17 — Bounty Research Pipeline

最终目标不是“整合完成”。

真正终点是：

```text Aimy-derived research knowledge
        ↓
better hypothesis coverage
        ↓
better experiment selection
        ↓
higher evidence density
        ↓
higher independent reproduction rate
        ↓
more confirmed findings
        ↓
BountyEligibilityGate
        ↓
Submission Package
```

Axiom 已经明确将技术确权和赏金资格严格分开，因此：

```text Confirmed ≠ Bounty Eligible
```

商业资格仍需经过：

```text BountyEligibilityGate
```

而不能由 Aimy 决定。

---

# 24. 高保真迁移的自动验收门

每一个迁移模块至少需要通过以下六层。

```text
Gate 1 — Source Integrity
    source hash verified

Gate 2 — Structural Integrity
    imports / symbols / signatures valid

Gate 3 — Behavioral Parity
    golden corpus matches

Gate 4 — Axiom Contract
    typed interface valid

Gate 5 — Architecture Integrity
    no executor / transport / truth bypass

Gate 6 — Regression
    focused + relevant full regression green
```

六层未全部通过：

```text NOT MIGRATED
```

---

# 25. 禁止出现的“高风险迁移捷径”

以下行为全部禁止：

```text 从 README 直接实现功能
从函数名猜实现
把 Aimy 的 requests 调用直接 import
把 Aimy Finding 直接映射成 Axiom Finding
把 confidence 直接转换为 CONFIRMED
为了测试通过而改变 detector
删除 Aimy 边界 case
删除奇怪 payload
用模型重新“优化”原算法
用新实现替换旧实现而不做 parity
一次迁移几十个模块
一次修改多个架构边界
```

---

# 26. “AI 擅自生成代码”防护协议

以后所有 Pi coding action 都必须包含：

```text
SOURCE OF TRUTH:
    exact Aimy source path

SOURCE COMMIT:
    exact SHA

SOURCE SYMBOL:
    exact symbol

MIGRATION MODE:
    EXACT_PORT / CONTRACTED_ADAPTATION / REIMPLEMENTATION

TARGET CONTRACT:
    exact Axiom contract

TEST FIRST:
    exact regression test

FORBIDDEN:
    no invented algorithm
    no undocumented behavior
    no unrelated refactor
    no second executor
```

没有上述六类信息：

```text
Pi SHALL NOT WRITE CODE
```

---

# 27. Pi Agent 的角色限制

Pi 在这个项目中：

```text
Executor
```

而不是：

```text
Architect
```

38B：

```text
Implementation assistant
```

而不是：

```text
Source of truth
```

ChatGPT：

```text
External research
Architecture arbitration
Migration specification
Evidence review
```

三者关系：

```text
ChatGPT
    ↓
Atomic Specification
    ↓
Pi
    ↓
Local execution
    ↓
38B-assisted implementation
    ↓
Tests / logs
    ↓
ChatGPT review
```

38B 只能在：

```text
bounded implementation contract
```

内工作。

---

# 28. Atomic Engineering Action 规则

整个 Aimy 项目必须被拆成：

```text
A0.1
A0.2
A0.3
...
A17.x
```

一次只能推进：

```text ONE atomic action
```

例如不能：

```text “把 Aimy payload、SQLi、JWT、SSRF 全部迁移”
```

而应该：

```text A7.1
固定一个 source module

A7.2
提取其 source behavior

A7.3
建立 golden tests

A7.4
实现 Axiom adapter

A7.5
parity

A7.6
regression

A7.7
commit
```

---

# 29. Migration Status Machine

每个能力必须处于以下状态之一：

```text DISCOVERED
    ↓
CLASSIFIED
    ↓
SOURCE_PINNED
    ↓
SPECIFIED
    ↓
TESTED_RED
    ↓
MIGRATED
    ↓
PARITY_GREEN
    ↓
AXIOM_INTEGRATED
    ↓
FIXTURE_GREEN
    ↓
LIVE_ELIGIBLE
```

任何时候出现：

```text PARITY_FAILURE
CONTRACT_FAILURE
ARCHITECTURE_FAILURE
```

都必须回退到最近一个可信状态。

不能：

```text failed
→ patch
→ mark green
```

---

# 30. Aimy 源码迁移的核心优先级

## P0

```text payload knowledge
parameter classification
response analysis
semantic diff
detectors
WAF knowledge
DBMS hints
auth reasoning
dual-principal reasoning
```

## P1

```text mutation engine
attack graph knowledge
attack tree knowledge
coverage reasoning
second-order reasoning
strategy heuristics
workflow heuristics
```

## P2

```text browser-dependent research
advanced chained workflows
specialized protocol research
```

## REJECT / OUT OF FIRST-GENERATION SCOPE

```text direct HTTP executor
raw socket executor
OOB server
Playwright network path
MITM
Kali executor
weaponization
reverse shell
automatic destructive execution
automatic target expansion
automatic method expansion
```

---

# 31. Axiom 内部最终结构目标

不要先假设具体文件路径。

待 A0/A1/A2 完成后，依据真实依赖图建立明确的 bounded module boundary。

目标逻辑结构：

```text
axiom/
└── aimy/
    ├── provenance/
    ├── knowledge/
    ├── heuristics/
    ├── detectors/
    ├── mutations/
    ├── authorization/
    ├── response/
    └── adapters/
```

这个目录只是目标边界示意，不是当前立即创建的任务。

任何实际文件创建都必须等对应 capability 的 source contract 被证明。

---

# 32. 最终 Truth Boundary

必须永远保持：

```text
Aimy Knowledge
      ↓
Axiom Hypothesis
      ↓
Axiom Experiment
      ↓
Axiom Physical Evidence
      ↓
Axiom Oracle
      ↓
Axiom Candidate
      ↓
Axiom Verification
      ↓
Axiom Promotion
```

禁止：

```text
Aimy
 ↓
Finding
```

禁止：

```text
Aimy
 ↓
CONFIRMED
```

禁止：

```text
Aimy
 ↓
BountyEligible
```

禁止：

```text
Aimy
 ↓
Physical Executor
```

---

# 33. 成功标准

Aimy 集成完成不能定义为：

```text “所有 Aimy 文件都复制进 Axiom”
```

真正完成定义为：

```text 关键高价值能力已迁移
+
每个能力都有 provenance
+
行为 parity 已证明
+
Axiom contract 已证明
+
fixture regression 已通过
+
唯一 executor invariant 未破坏
+
canonical evidence 未被污染
+
Truth Oracle 未被替代
+
Independent Verification 未被绕过
+
PromotionGate 未被绕过
```

最终 KPI：

```text hypothesis coverage ↑
endpoint coverage ↑
evidence density ↑
false-positive rate ↓
independent reproduction rate ↑
confirmed finding rate ↑
bounty-eligible rate ↑
```

而不是：

```text HTTP requests/sec ↑
```

---

# 34. 工程终极形态

最终 Axiom 将变成：

```text
                       Pi / Local 38B
                              │
                     Intent / Research Plan
                              │
                              ▼
                       Axiom Research Brain
                              │
                 ┌────────────┴────────────┐
                 │                         │
          Axiom Native Knowledge     Aimy-derived Knowledge
                 │                         │
                 └────────────┬────────────┘
                              ▼
                         Hypothesis
                              │
                              ▼
                    InformationGainPlanner
                              │
                              ▼
                       Typed Operators
                              │
                              ▼
                      Capability Gate
                              │
                              ▼
                         Scope / RoE
                              │
                              ▼
                        Tool Gateway
                              │
                              ▼
                 HttpTransport / CurlAdapter
                              │
                              ▼
                      Physical Evidence
                              │
                              ▼
                         Truth Oracle
                              │
                              ▼
                      Candidate / Finding
                              │
                              ▼
                    Fresh Verification
                              │
                              ▼
                Independent Verification
                              │
                              ▼
                       PromotionGate
                              │
                              ▼
                          CONFIRMED
                              │
                              ▼
                    BountyEligibilityGate
                              │
                              ▼
                     Submission Package
                              │
                              ▼
                       Human Approval
                              │
                              ▼
                       Manual Submission
```

这里：

```text
Aimy
= knowledge / heuristic multiplier

Axiom
= governance + execution + evidence + truth kernel
```

这就是整个工程最终应该达到的边界。

---

# 35. 第一阶段总验收门

在 Aimy 真正进入 Axiom 生产代码之前，必须取得以下状态：

```text
[A0] Source pinned                  GREEN
[A1] Capability inventory           GREEN
[A2] Dependency graph              GREEN
[A3] Source boundary audit         GREEN
[A4] Provenance ledger             GREEN
[A5] Golden behavioral corpus      GREEN
[A6] Differential parity harness  GREEN
```

只要其中一个不是 GREEN：

```text
禁止进入批量迁移。
```

因此我们的下一步不是“让 38B 开始写 Aimy adapter”。

而是：

```text
A0/A1
固定 exact Aimy commit
+
建立完整 capability inventory
```

然后严格按照：

```text
一项能力
→ 一份 source evidence
→ 一份 migration spec
→ 一组 RED tests
→ 一次最小迁移
→ parity
→ GREEN
→ 下一项
```

推进。

# 36. 本路线图的最高约束

最后冻结以下一句：

> **任何没有真实 Aimy 源码依据、没有明确 Axiom contract、没有 behavioral parity 测试、没有 provenance 记录的代码，均不得因为“看起来合理”而进入 Axiom。**

Aimy 的公开项目本身也持续在迭代并暴露自己的覆盖盲区，例如公开 issue #2 就指出其 JavaScript recon 对 HTML 内联 `<script>` 存在遗漏。

因此：

```text
Aimy 不是黄金真理
Aimy 是高价值研究能力来源
Axiom 才是最终 truth / execution / verification owner
```

这条边界贯穿整个迁移工程。


## 1. 物理事实与实现拓扑审查

从第一手源码中提取出以下关键工程事实：

1. **研究主循环纯函数化与单向委托**：
   - `[事实] (Fact)` `run_research_loop()` 是一个**纯函数状态机 (Pure Function State Machine)**。它接收不可变的上下文与配置，通过事件汇点 (`emit: ResearchEventSink`) 单向推送推模式可观测事件（`ResearchEvent`），并通过 `AbortSignal` 接受线程安全的受控熔断；
   - `[事实] (Fact)` **物理网络绝对受限**：循环内部发包 `100%` 委托给 `HttpTransport`，严禁直接调用任何底层套接字或子进程；
   - `[事实] (Fact)` **实锤闭环物理重放**：当且仅当响应状态码为 2xx 且排除软拒绝与公共 HTML 首页回退后，必须执行至少 2 次同态发包重放 (`total_replays=2`)，只有物理重放完全稳定 (`is_stable=True`) 时，才准装配 `EvidenceChain` 并给出 `CANDIDATE` 裁决。

2. **状态图谱的单向只读投影律 (Projection-Only Law)**：
   - `[事实] (Fact)` `ResearchGraph` 内部节点包含 `ObservationRef`，显式绑定了底层物理证据的 `evidence_id` 与抗篡改内容哈希 `content_hash`；
   - `[事实] (Fact)` `ResearchGraph.project_canonical_evidence()` 严格由上游物理事实流（`EndpointIR` 与 `EvidenceRecord`）单向驱动，其自身**绝不生产独立物理事实**，纯粹充当假说验证状态（`PROPOSED` / `TESTING` / `VERIFIED` / `REFUTED`）的内存记忆与盲区索引拓扑。

3. **香农信息增益规划器的硬约束前置**：
   - `[事实] (Fact)` `InformationGainPlanner.plan()` 在计算信息增益前，**首先强制调用 `RoEEnforcementGate.assert_allowed()`**，越界候选一票否决；
   - `[事实] (Fact)` **图谱记忆负反馈**：已被图谱标记为 `REFUTED` 或 `VERIFIED` 的假说，信息增益期望直接清零 (`expected_information_gain = 0.0`)，净效用归负，从根源杜绝智能体死循环试探；
   - `[事实] (Fact)` **未测主体权限盲区最大化**：针对全新未测主体（`is_new_principal`）赋予最高增益权重（$+4.5$），破坏性动作施加重度惩罚（$-8.0$），且风险惩罚绝不被高增益抵消。

4. **双轨消息与上下文转译隔离**：
   - `[事实] (Fact)` 内轨富文本消息（`ResearchMessage`）保留完整的变异体引用与领域上下文；外轨通过 `convert_to_llm()` 转译时，**强制执行 800 字符切片硬约束**（超出追加 `[TRUNCATED_AT_800_CHARS]`），将外部认知干预（`CRITIC_STEER`）与工具结果（`TOOL_RESULT`）安全映射为受限的上下文角色，彻底杜绝提示词爆炸与上下文污染。

---

## 2. D3 核心边界的七大权威技术决算

基于系统工程原则与系统白皮书铁律，正式界定 **Research Engine** 与 **Axiom Core** 的权利与义务边界：

### 决算 1：模块职责与三界律划分 (Module Boundary)
- `[决定] (Decision)`：
  - **Research Engine（研究引擎 / 探索与推理域）**：
    - **职责**：负责受限假设推演、香农信息增益排队、变异算子启发式调度、同态重放验证与多轮循环决策；
    - **包含模块**：`axiom.brain`（`research_loop`, `research_controller`, `hypothesis`, `threat_model`）、`axiom.planner`（`engine`, `adaptive_selector`）、`axiom.graph`（`engine`, `models`）、`axiom.oracle`（`denial`, `semantic`, `idor`, `transform`）；
  - **Axiom Core（内核底座 / 执行、真值与安全底线域）**：
    - **职责**：负责法定交战规则门禁、多主体身份凭据隔离、唯一物理网络工具网关、不可变证据内核、裁决晋级门禁与生产审计账本；
    - **包含模块**：`axiom.tools`（`contracts`, `curl_adapter`, `transport`）、`axiom.brain.scope`（`RoEEnforcementGate`）、`axiom.brain.identity`（`IdentityMatrix`）、`axiom.evidence`（`models`, `chain`, `mapper`）、`axiom.findings`（`models`）、`axiom.gates`（`verification`, `bounty_eligibility`）、`axiom.audit`（`checkpoint`, `trace`, `multi_run`）。

### 决算 2：真值所有权与投影律 (Truth Ownership vs. Projection)
- `[决定] (Decision)`：
  - **真值唯一归属于 Core**：只有经过网卡物理发包产生的 `ToolResult.raw_bytes`，以及由此派生、具有不可变内容哈希的 `EvidenceRecord` 是系统客观技术真值源；
  - **Engine 资产纯属只读投影**：`ResearchGraph`、`Hypothesis` 记忆状态、`turn_history` 均为 Core 事实在运行期的内存只读投影 (Read-Only Projection)；**Research Engine 绝无权力自行宣判漏洞成立，也绝无权力反向修改物理证据**。

### 决算 3：状态机生命周期与终止权威 (Lifecycle & Termination Authority)
- `[决定] (Decision)`：
  - **Engine 为受限状态机**：`run_research_loop` 严格受限于 `max_turns`、`max_budget` 与 `max_decisions`，严禁无限循环；
  - **终止权威归属于 Core 与操作员**：
    - Core 与上层监督器持有 `AbortSignal`，可因物理超时、任务撤销或安全策略越界在任意 turn 间隙强制熔断执行；
    - 人工操作员与外部 Pi 可通过 `SteeringMessage` 注入干预指令，但干预指令仅改变搜索偏好，无法绕过底层安全不变量。

### 决算 4：假说因果链与记忆状态机 (Hypothesis State Transitions)
- `[决定] (Decision)`：
  - 假说在 Engine 中以 `PROPOSED` 初始化；
  - 进入实验队列标记为 `TESTING`；
  - **状态跃迁闭环只能由客观事实签署**：只有当 Core 的物理证据被 `Truth Oracle`（`InvariantEvaluator` / `SemanticEquivalenceEvaluator`）完成检验，并通过 `project_canonical_evidence` 投影到图谱时，假说才准跃迁为 `VERIFIED` 或 `REFUTED`；大模型或启发式规则绝不可直接将假说强行置为 `VERIFIED`。

### 决算 5：唯一物理发包与工具调用通道 (Single Execution Lineage)
- `[决定] (Decision)`：
  - Research Engine 内部任何模块（包括 Loop、Planner、Skills）**严禁包含任何直接的网络发包代码**；
  - 所有网络探索必须经由 Core 提供的强类型 `HttpTransport` / `ToolRequest`，强制穿透 `RoEEnforcementGate` 后，由 `CurlToolAdapter` 借助操作系统 `-K` 临时配置文件物理发包。

### 决算 6：模型降级与双轨消息转译隔断 (LLM Demotion & Boundary Context Slicing)
- `[决定] (Decision)`：
  - Research Engine 内的大模型（若启用）定位严格降级为离散的 **System-2 启发式顾问**；
  - 必须严格执行 `convert_to_llm` 的 800 字符切片硬约束与角色映射，模型仅在候选项中提供排序建议，不得直接触达执行层。

### 决算 7：跨轮次隔离与断点自愈 (Cross-Run Isolation & Audit Hardening)
- `[决定] (Decision)`：
  - Research Engine 的内存状态（`ResearchGraph`、`tried_variants`）生命周期严格限制在单次 `run_id` 内部；
  - 跨轮次事实继承由 Core 的 `MultiRunReconciler` 基于源码哈希与既有账本进行权威对账，严禁跨轮次直接共享图谱内存指针；
  - 执行事实的实时持久化归属 Core 的 `ExecutionTraceRecorder` 与 `AuditCheckpoint`，确保崩溃断点自愈。

---

## 3. D3 契约全景判定矩阵 (Canonical Decision Table)

| 边界要素 (Boundary Element) | 归属域 (Owner Domain) | 生产者 (Producer) | 消费者 (Consumer) | 契约实体 / 类型 (Contract Types) | 状态生命周期 (State Lifecycle) | 真值属性 (Truth Status) | 失败与异常处理 (Failure Behavior) | 物理代码证据 (Code Evidence) |
|---|---|---|---|---|---|---|---|---|
| **研究主循环状态机 (`ResearchLoop`)** | **Research Engine** | 靶向审计管线 (`run_targeted_audit`) | Pi Agent / 交付投影层 | `ResearchLoopContext`, `ResearchLoopResult` | 单任务单次执行周期，达到预算或突破即终止 | **编排投影**（非物理真值） | 传输故障记录为 `transport_error`，取消则标记 `aborted` | `research_loop.py:run_research_loop()` |
| **可观测事件流 (`ResearchEvent`)** | **Research Engine** | 研究主循环内部各阶段 | IPC 监听器 / 终端 / 审计记录器 | `ResearchEvent` (强类型枚举事件) | 纯内存流式推模式分发 | **瞬态日志** | 接收端异常不阻断主循环 | `loop_types.py:ResearchEvent` |
| **香农增益规划器 (`InformationGainPlanner`)** | **Research Engine** | 威胁模型假说派生 | 研究主循环 / 实验执行器 | `ExperimentCandidate` ➔ `PlannedExperiment` | 探索周期内动态计算 | **决策启发式** | 越界候选前置过滤，已证伪假说增益清零 | `planner/engine.py:plan()` |
| **状态图谱与记忆 (`ResearchGraph`)** | **Research Engine** | Core 物理事实 (`EndpointIR`, `EvidenceRecord`) | Planner / 认知中枢 | `GraphNode`, `GraphEdge`, `ObservationRef` | 单 Run 内存拓扑，由物理事实单向追加 | **只读拓扑投影** (Projection Only) | 引用不存在节点抛出 `KeyError` | `graph/engine.py:project_canonical_evidence()` |
| **唯一物理传输 (`HttpTransport` & `Tool`)** | **Axiom Core** | 上层业务与探索请求 | 操作系统 POSIX 网络栈 | `HttpSendSpec`, `ToolRequest`, `ToolResult` | 单次网络请求生命周期，`-K` 临时凭据即用即毁 | **单一物理真值源** (Physical Truth) | 超时熔断返回 `TIMEOUT`，越界抛出 `OutOfScopeError` | `curl_adapter.py:execute()`, `transport.py:request()` |
| **安全交战规则门禁 (`RoEEnforcementGate`)** | **Axiom Core** | 静态授权配置 (`ResearchScope`) | 工具网关执行前拦截 | `url`, `method`, `scope` | 全局单例物理拦截门禁 | **法定义务防线** | 越界一票否决，坚决阻断子进程启动 | `scope.py:RoEEnforcementGate.assert_allowed()` |
| **证据内核与引用 (`EvidenceRecord` & `Ref`)** | **Axiom Core** | 物理发包结果 (`ToolResult`) | Oracle 评估器 / 报告层 | `EvidenceRecord`, `EvidenceRef` | 永久不可变，绑定 `content_hash` 与轮次血统 | **法定技术物证** | 跨轮次篡改或隐式泄漏抛出 `CrossRunEvidenceLeakError` | `evidence/models.py:CrossRunEvidenceAdmissibilityGate` |
| **技术确权门禁 (`PromotionGate`)** | **Axiom Core** | 发现候选实体 (`Candidate`) | 知识卡片与报告交付 | `FindingRecord`, `VerificationSummary` | 候选态 ➔ 确权态单向晋级 | **技术法官判决** | 未满足 7 项技术前置断言一票否决 | `gates/verification.py:PromotionGate` |

---

## 4. 宪法红线与安全不变性核验

依据《通用 AI 工程研究与系统开发宪法》核实本次 D3 决算：
1. **最高哲学与三界律 (宪法第 0 节)**：
   - 严格明确了目录职责边界：`axiom.brain` 与 `planner` 负责探索推理；`axiom.tools`、`evidence` 与 `gates` 负责物理事实与安全底线。
2. **真值只有一套 (路线图原则 P01 & 白皮书铁律 1)**：
   - 彻底锁定了 `ResearchGraph` 为“只读单向投影”，任何图谱节点必须弱引用 `evidence_id` 与物理 `content_hash`，粉碎了图谱膨胀为第二真值源的风险。
3. **不建立第二执行器与第二状态机 (原则 P07 & AD-01)**：
   - `run_research_loop` 彻底剥离了裸发包能力，必须经由 `HttpTransport` 统一收敛至 `CurlToolAdapter`，杜绝了平行执行通道。
4. **模型角色降级律 (原则 P02 & 白皮书铁律 5)**：
   - 通过 `convert_to_llm` 的 800 字符切片和内/外轨角色转译，切断了模型直接虚构漏洞事实的可能性。



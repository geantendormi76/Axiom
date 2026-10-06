## 1. 物理事实与跨语言实现拓扑审计

基于第一手物理源码，确认以下关键跨语言工程事实：

1. **Rust 系统的角色定位（高性能进程编排与批处理监督器）**：
   - `[事实] (Fact)` `crates/core/src/orchestrator.rs` 实现了 `ResearchOrchestrator` 与 `ResearchExecutor` 抽象特征 (Trait)，核心职责是**外部子进程的生命周期托管、标准输入输出 (Standard Input/Output, Stdio) 管道调度、以及整批任务的批处理审计汇聚 (`AuditReport`)**；
   - `[事实] (Fact)` Rust 侧的 `ResearchTask` 与 `ResearchResult` 仅保留 7 个最小必要核心标量字段（`task_id`, `endpoint_id`, `coverage_id`, `hypothesis_id`, `profile`, `method`, `path`），通过 `serde` 强类型反序列化，显式支持 Python `case_id` 历史别名；
   - `[事实] (Fact)` Rust 并不实现安全不变量判断、漏洞假说推演或 AST 词法恢复逻辑，而是通过 `ProcessAstExtractor` 与 `ProcessResearchExecutor` 严格以管道方式调度 Python 工作进程。

2. **Python 域的角色定位（科学认知、AI 推演、物理执行与真值评估）**：
   - `[事实] (Fact)` Python 承载了全系统的核心领域逻辑：基于 Tree-sitter 的 AST 逆向提纯、纯 ONNX 神经分流推演、香农信息增益规划器、安全不变量裁决器、物理工具网关 (`CurlToolAdapter`) 与证据内核；
   - `[事实] (Fact)` `python/.../ast/task.py` 内部的 `ResearchTask` 属于富领域模型（包含 `extracted_params`, `tags`, `risk_score`, `priority` 等）；但在向 Rust 输出时，通过 `to_rust_task_dict()` 显式剔除内部复杂结构，产出符合 Rust 强类型的**精简传输架构 (Lean Wire Schema)**；
   - `[事实] (Fact)` `ResearchTaskAdapter` 与 `research_worker.py` 承担标准 POSIX Stdio JSON-RPC 监听职责，形成无损的双向领域模型转译层。

3. **Node.js / TypeScript 域的角色定位（纯无头 Harness 与生态适配器）**：
   - `[事实] (Fact)` `node/packages/core/src/index.ts` 保持纯粹的无头骨架（仅定义 `WorkspaceManifest` 与核心常量），**坚决排除了任何前端 UI / React / DOM 污染**；
   - `[事实] (Fact)` Node 域定位为面向 Pi Agent 的外部生态集成工具、无头 Agent Harness 与开发辅助 CLI，不参与底层物理发包与核心科学计算。

---

## 2. D4 跨语言责任矩阵与所有权六大权威决算

为彻底终结跨语言重复造轮子、职责倒错与第二真值源风险，依据《通用 AI 工程研究与系统开发宪法》第 2 节“三界律”与物理目录边界，正式确立以下六大权威决算：

### 决算 1：跨语言三界律绝对绑定 (Strict Language-Directory Binding)
- `[决定] (Decision)`：
  - **Rust 域 (`crates/*`) ➔ 系统编排与性能核心**：
    - 独占职责：长生命周期后台进程监督器 (Process Supervisor)、批量任务流水线调度、高并发/微秒级原生计算、跨语言 IPC 管道容错、安全审计大盘指标聚合；
    - 禁区：严禁在 Rust 侧重复编写动态脆弱的 HTTP 解析规则，严禁在 Rust 侧硬编码安全不变量漏洞判据。
  - **Python 域 (`python/*`) ➔ 科学研究与真值引擎**：
    - 独占职责：AI/ONNX 推演、AST 词法恢复、认知假说推演、香农规划器、受控物理工具网关（`CurlToolAdapter` 凭据隔离）、权威证据内核（`EvidenceRecord`）、两权分立门禁（`PromotionGate` / `BountyGate`）；
    - 禁区：严禁使用全局系统 Python，所有依赖与运行严格受制于 `uv`。
  - **Node.js 域 (`node/*`) ➔ Agent 外部交互底座与 CLI 调度**：
    - 独占职责：对接 Pi Agent 官方规范、提供开发者 CLI 命令行、测试编排工具；
    - 禁区：坚决剔除任何桌面 UI 代码（坚守 ADR-004 无头极客律），严禁包含独立网络发包与第二真值判定逻辑。

### 决算 2：跨语言 IPC 交互拓扑与权威边界 (Canonical IPC Protocol)
- `[决定] (Decision)`：
  - **传输介质**：锁定为操作系统级 POSIX 标准输入输出（Stdio Piped Streams），杜绝脆弱的本地 HTTP 本地回环端口争用与权限漏洞；
  - **协议模型**：采用无状态、严格 JSON 序列化的单任务 / 批处理请求-响应模型；
  - **调用因果流**：
    ```text
    Rust ProcessResearchExecutor
       │
       ├─► [stdin: 精简 JSON 格式任务/批次] ──► Python research_worker
       │                                             │
       │                                             ▼ [纯函数状态机执行]
       │                                        run_research_loop
       │                                             │
       ◄─- [stdout: 强类型 JSON 结果/战报] ◄─────────┘
    ```

### 决算 3：数据契约所有权与序列化防护 (Data Contract Governance)
- `[决定] (Decision)`：
  - **双向契约转译器 (Cross-Language Contract Adapter)**：
    - 唯一的跨语言转译出口必须收敛于 Python 端的 `ResearchTaskAdapter`；
    - Python 在输出至 IPC 之前，必须主动执行数据清洗与瘦身（`to_rust_task_dict()`），剔除仅 Python 内部闭包可见的 AST 字节偏移和私有上下文；
    - Rust 侧通过 Serde 强类型结构（`ResearchTask`, `ResearchResult`）作为反序列化安全门禁，凡非法 JSON 或字段缺失在 Rust 边界直接安全拦截并记录 `serialization_error`。

### 决算 4：单一执行路径所有权判定 (Single Execution Ownership)
- `[决定] (Decision)`：
  - **Rust 拥有子进程执行权 (Process Execution Authority)**：负责拉起 Python 解释器、注入 `PYTHONPATH`、监控子进程存活与超时杀死；
  - **Python 拥有物理网络执行权 (Physical Network Authority)**：实际针对外部授权网络资产的 HTTP/API 请求，**100% 独占归属于 Python 端的 `CurlToolAdapter`**。Rust 侧绝对不实现平行发包客户端，保持物理出网路径的唯一性（宪法 P07）。

### 决算 5：审计与状态真值归属 (Audit & State Ownership)
- `[决定] (Decision)`：
  - **微观事实真值归属 Python**：每一个单步发包的原始二进制字节 (`raw_bytes`)、物理证据引用 (`EvidenceRecord`)、不变量击穿判决由 Python 证据内核与 Oracle 裁决；
  - **宏观进度指标归属 Rust**：Rust 的 `AuditReport`（任务总数、通过数、存疑数、击穿数、总尝试次数）纯粹由 Python 返回的不可变 `ResearchResult` 聚合派生，作为给操作员或批处理流水线的宏观只读战报。

### 决算 6：Node.js 与 Pi Agent 边界约束 (Node & Pi Agent Boundary)
- `[决定] (Decision)`：
  - Node.js 域仅作为 Pi Agent 的客户端适配器；
  - 当未来需要从 Pi Agent 调度整个 Axiom 引擎时，Node.js 充当调度客户端，通过执行 Rust 二进制 CLI 或调用统一接口触发任务，**严禁在 Node.js 中复刻一套 TypeScript 版的漏洞验证引擎**。

---

## 3. 跨语言契约全景判定矩阵 (Cross-Language Decision Table)

| 语言与模块域 (Language & Domain) | 核心职责 (Core Responsibility) | 拥有的一等实体 (Owned Canonical Entities) | 消费的外部输入 (Consumed Inputs) | 产出的对外交付 (Outputs / Deliverables) | 跨语言连接契约 (IPC / Boundary Contract) | 绝对禁止项 (Strict Prohibitions) |
|---|---|---|---|---|---|---|
| **Rust (`crates/core`)** | 进程监督管理、批处理编排、宏观指标审计大盘 | `ResearchOrchestrator`, `ProcessResearchExecutor`, `ProcessAstExtractor`, `AuditReport` | 任务切片清单、操作员配置、Python Stdio 回传的 JSON 结果 | 结构化战报 (`AuditReport`)、批量执行状态 | **POSIX Stdio Piped JSON**：作为进程主调方向 Python 喂入任务并收集结果 | ❌ 严禁编写应用层漏洞裁决逻辑<br>❌ 严禁平行实现网络发包工具 |
| **Python (`python/packages/core`)** | 科学研究认知、AI/AST 推演、物理工具网关、证据内核与确权门禁 | `EndpointIR`, `ThreatModel`, `InformationGainPlanner`, `CurlToolAdapter`, `EvidenceRecord`, `FindingRecord`, `PromotionGate` | Rust 派发的 Stdio 任务 JSON、目标网络物理套接字原始响应 | 结构化物证 (`EvidenceRecord`)、漏洞发现 (`FindingRecord`)、Stdio 结果 JSON | **`ResearchTaskAdapter`**：负责将 Python 富领域模型瘦身为 Rust 强类型契约字典 | ❌ 严禁使用全局系统 Python<br>❌ 严禁绕过工具网关私自发包<br>❌ 严禁跨轮次隐式共享内存图谱 |
| **Node.js (`node/packages/core`)** | Pi Agent 扩展适配器、开发者 Harness、CLI 生态集成 | `WorkspaceManifest`, CLI 命令定义 (未来扩充) | Pi Agent 用户指令、CLI 命令行入参 | 调度启动指令、控制台交互回显 | **无头 CLI / 外部接口**：作为外部环境与 Rust/Python 引擎之间的胶水层 | ❌ 严禁引入 React/UI 视图组件<br>❌ 严禁包含漏洞真值判定逻辑 |

---

## 4. 宪法红线与三界律核验

依据《通用 AI 工程研究与系统开发宪法》核实本次 D4 决算：
1. **系统工程三界律 (宪法第 0 节 & 2.1)**：
   - 彻底锁死了“目录是职责边界，类型是数据边界，接口是模块边界”；明确了 Rust 管系统与进程调度，Python 管科学研究与物理发包网关，Node 管外部 Harness 与 CLI。
2. **消灭第二执行器 (宪法原则 P07)**：
   - 确立了物理网络发包权唯一归属于 Python 端的 `CurlToolAdapter`，Rust 不创建第二网络发包客户端，Node.js 也不创建第二网络客户端。
3. **环境绝对隔离律 (宪法 3.3)**：
   - Rust 启动 Python 工作进程时，显式配置 `pythonpath` 与工作目录，严格隔离于当前工作区虚拟环境，不依赖全局系统 Python。
4. **纯无头极客律 (ADR-004)**：
   - 核查了 `node/packages/core`，确认代码中 100% 为轻量无头接口，彻底消除了桌面 UI 与多余通信胶水。


# 🛡️ Axiom Canonical Architecture Decisions Register (ADR D1–D7)

**版本**：v1.0-FROZEN  
**基准日期**：2026-10-06  
**生效范围**：全局 Monorepo (Rust crates/ + Python packages/ + Node packages/)

---

## AD-01 (D1) — Product Boundary & Identity
- **决算**：Axiom 是专属于 Pi Agent 的安全研究能力平台 (Security Research Capability Platform)，提供专业、受限、基于物理证据的安全研究内核；Axiom 绝不是独立的通用 Agent、对话 Assistant 或自主代理运行时。
- **控制分立**：Pi 拥有通用研究目标与方向；Axiom 拥有受限研究执行；Axiom Core 拥有物理/交战范围/安全策略底线；Oracle/Verifier 拥有技术真值裁决；Human 独占最终提交与授权批准。
- **桌面定位**：纯无头架构 (Headless CLI) 为唯一原生执行态；桌面界面 (Desktop/Tauri) 仅为可选操作员投影面，绝不充当第二运行时或第二证据源。

## AD-02 (D2) — Pi ↔ Axiom Skill & Tool Contract
- **规范对齐**：全面兼容并遵循官方 Agent Skills Specification (`.agents/skills/*/SKILL.md`)。
- **双向协同**：Pi 拥有基于描述的意图选型权或显式 `/skill:name` 触发权；Axiom 拥有前置参数完整性校验权与底层算子调度权。
- **网关接管**：技能中的 `allowed-tools` 声明不赋予任意主机 shell 执行权；所有发包与工具必须收敛为强类型 `ToolRequest`，通过 Axiom 工具网关出网。消灭自由文本逃逸后门。

## AD-03 (D3) — Research Engine ↔ Axiom Core Boundary
- **模块分界**：Research Engine (Brain, Planner, Oracle, Graph) 负责启发式搜索、香农信息增益排队、变异测试；Axiom Core (Tools, Scope, Identity, Evidence, Gates, Audit) 统管物理网络出口、不可变证据、确权门禁与审计持久化。
- **投影唯真律**：物理发包结果 `raw_bytes` 与不可变 `content_hash` 是系统唯一真值；`ResearchGraph` 与假说记忆纯属只读单向投影 (Projection Only)，绝不可反向凭空制造事实。
- **受限状态机**：研究循环受限于预算与轮次，Core持有 `AbortSignal` 可实施毫秒级外部熔断。

## AD-04 (D4) — Rust / Python / Node Language Ownership Matrix
- **Rust (`crates/*`)**：长生命周期后台进程监督器 (Process Supervisor)、批量任务流水线调度、宏观审计指标大盘 (`AuditReport`)。
- **Python (`python/*`)**：AI/AST 提纯、纯函数认知推演、受限物理工具网关 (`CurlToolAdapter`)、证据内核与确权门禁。
- **Node.js (`node/*`)**：无头 Agent Harness、外部生态胶水与开发者 CLI 工具，坚决剔除前端 UI 代码。
- **IPC 协议**：采用无状态 POSIX Stdio Piped JSON 管道；Python 侧通过 `ResearchTaskAdapter` 瘦身为 7 字段精简传输架构 (Lean Wire Schema)。

## AD-05 (D5) — Single Physical Execution Path & Tool Expansion Gate
- **唯一物理出口**：当前 HTTP 物理发包 100% 委托收敛至 `CurlToolAdapter.execute()`，系统内无第二发包路径。
- **凭据物理隔离**：凭据绝不进入进程 `argv`，通过 `0600` 临时配置文件 (`-K`) 物理注入，且在 `finally` 块彻底销毁。
- **工具接入五大铁律**：未来接入 `FFUF`, `NUCLEI`, `KATANA`, `PLAYWRIGHT` 必须全量遵守：
  1. 统一强类型输入契约；
  2. 物理出网前一毫秒强制触发 `RoEEnforcementGate`；
  3. 统一凭据物理隔离 (成对生成实际命令与脱敏审计命令)；
  4. 统一捕获未经加工的 `raw_bytes` 并生成内容哈希；
  5. 默认开启 TLS 证书校验与严格物理超时。

## AD-06 (D6) — Canonical Fact Lineage & Anti-Inversion Gates
- **因果血缘链**：
  Raw Bytes ➔ ToolResult ➔ EvidenceRecord ➔ Oracle ➔ Candidate (NEEDS_VALIDATION, 无严重度) ➔ PoCSpecification (最小自洽) ➔ FreshSandboxVerifier (双盲重放) ➔ IndependentVerifier (禁止自复核) ➔ PromotionGate (7大技术断言) ➔ FindingRecord.CONFIRMED ➔ BountyEligibilityGate (7-Question 商业核验) ➔ 提交草稿。
- **时序立场铁律**：严禁未复验先盖章；初探只准赋予待验证态；唯有双盲重放成功且独立复核通过方准 CONFIRMED。
- **两权绝对分立**：技术漏洞成立与商业平台受理事态解耦，商业打回绝不反向推翻客观技术事实。
- **模型非证据**：大模型文字表述零真值权重，一切以套接字物证与形式化断言为准。

## AD-07 (D7) — Real Authorized Target MVP Slice & Live Canary Boundary
- **双轨绝对分离**：轨道 A (本地确定性测试桩 `LocalFixtureServer`) 负责 CI 与确定性验证；轨道 B (公网授权目标 `ikuai8.com`) 负责真实网络与交战规则实证。轨道 A 成功绝不冒充轨道 B 成功。
- **单步垂直金丝雀**：严格践行“1个目标、1个RoE策略、1组身份画像、1个假说、1个技能、1个任务、1份草稿”的七个一铁律，严禁广谱并发扫描。
- **只读优先与硬拦截**：外网只读优先，破坏性动词一票否决；敏感路径强制排除。
- **人工终审签字**：生成的交付包仅作为草稿，严禁自动向外部平台提交，必须经人工安全员复核确认后手动提交。

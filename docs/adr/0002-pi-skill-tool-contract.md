## 1. 物理事实与官方规范对账审计

基于第一手源码与官方文档，核实以下核心工程事实：

1. **Pi Agent Skills 国际标准对齐**：
   - `[事实] (Fact)` 依据官方《Agent Skills Specification》，技能是以包含 `SKILL.md` 的独立目录存在（如 `.agents/skills/api-authorization-bola/`）；
   - `[事实] (Fact)` `SkillMetadata` 严格实施了官方规范校验（名字小写连字符 `^[a-z0-9]+(-[a-z0-9]+)*$`、长度 $\le 64$ 字符、描述 $\le 1024$ 字符）；
   - `[事实] (Fact)` Pi 官方架构中，启动时仅将技能的 `name` 与 `description` 注入系统提示词以供模型路由；仅在任务触发时才全量读取 `SKILL.md` 的操作规范 (Standard Operating Procedure, SOP) 正文；
   - `[事实] (Fact)` Pi 提示词模板 (Prompt Templates) 为纯文本展开宏（如 `/review`），用于操作员快速交互，**不承载可执行逻辑与物理安全状态**。

2. **Axiom 算子纯函数化断言**：
   - `[事实] (Fact)` `axiom.skills.operators` 中的 F1~F3 变异算子（路径规范化、动词隧道、信任头穿透）**100% 为纯函数 (Pure Functions)**，仅接收目标参数并确定性输出不可变的 `List[HttpSendSpec]`，**其内部没有任何网络套接字或子进程调用逻辑**。

3. **唯一物理网关与凭据硬隔离断言**：
   - `[事实] (Fact)` 全系统物理发包 100% 汇聚于 `CurlToolAdapter.execute()`；
   - `[事实] (Fact)` 在触网前最后一毫秒，强制调用 `RoEEnforcementGate.assert_allowed()` 执行交战规则 (Rules of Engagement, RoE) 边界拦截；
   - `[事实] (Fact)` 凭据隔离 (Credential Isolation)：物理发包通过 `0600` 临时配置文件 (`-K`) 注入 cURL，操作系统的 `argv` 与 `/proc/$PID/cmdline` 绝无明文凭据泄露风险，并在 `finally` 块物理销毁临时文件；
   - `[事实] (Fact)` 原始物理物证 (Raw Physical Artifacts)：套接字原始字节 (`raw_bytes`) 直接派生 SHA256 抗篡改哈希 (`content_hash`)，作为全系统单一真值源 (Single Source of Truth)。

---

## 2. D2 核心边界的 13 项权威技术裁决

基于 D1 已冻结的原则（*“Axiom 是能力平台，不是第二通用智能体；Pi 拥有研究意图，Axiom 拥有受限执行与真值底线”*），对 D2 关注的 13 项核心边界问题做出如下决算：

### Q1: 谁负责选型技能 (Who selects a Skill)?
- `[决定] (Decision)`：**双向协同，Pi 拥有意图选型权，Axiom 拥有前置约束校验权**。
  - **Top-Down (主通道)**：Pi Agent 根据用户目标或自身推演，依据技能 `description` 决定激活特定技能剧本 (Skill Playbook) 或由人工通过 `/skill:name` 显式调度；
  - **Bottom-Up (辅助通道)**：Axiom 在静态侦察或遇到特定客观物理信号时（如观测到 403、WAF 拦截、或 AST 发现 `user_id` 参数），由 `SkillRegistry.match_skills(signals)` 计算候选推荐清单，回传给 Pi 供其确认；
  - **Axiom 门禁权**：若 Pi 选定的技能其 `required_context`（如缺失受害者与攻击者双主体凭据）未满足，Axiom 拒绝立项执行并返回明确的缺失上下文错误。

### Q2: 谁拥有技能的生命周期 (Who owns Skill lifecycle)?
- `[决定] (Decision)`：**Pi 拥有会话级交互生命周期，Axiom 拥有执行期状态机生命周期**。
  - Pi 负责技能的发现感知（系统提示词注入）、提示词正文拉取、以及人机协同中的取消/推进；
  - Axiom 负责磁盘物理发现 (`load_from_directory`)、元数据强类型解析校验，以及将技能指令具象化绑定为受控的科研任务实体 (`ResearchTask`)。

### Q3: 一个技能到底包含什么 (What exactly does a Skill contain)?
- `[事实] (Fact)` 结合 `contracts.py` 与现实中的 `SKILL.md`，技能**严格且仅包含两部分**：
  1. **声明式结构化元数据 (Frontmatter)**：符合 Agent Skills 规范的 `name`, `description`, `surface`, `attack_class`, `allowed_tools`, `triggers`, `required_context`, `success_conditions`, `stop_conditions`, `evidence_requirements`；
  2. **人类/模型可读的 Markdown SOP 操作指南**：包含 RoE 约束、假说推演导引、实验阶段规划、安全不变量求值准则与 PoC 封装要求。
  - **禁止项**：技能目录严禁包含未经安全审计的二进制、裸 Python 脚本；严禁声明绕过 Axiom 门禁的私有执行器。

### Q4: 技能可以请求什么 (What may a Skill request)?
- `[决定] (Decision)`：**技能只能请求已在 `allowed_tools` 声明且受 Axiom 工具网关管控的强类型工具动作，或请求调度 Axiom 纯函数算子 (`TypedOperators`)**。
  - 技能绝不能直接请求操作系统 Shell，绝不能直接调用 Python `socket`/`requests`。

### Q5: 什么是工具 (What is a Tool)?
- `[决定] (Decision)`：**在 Axiom 体系内，Tool 是一组强类型、具备物理物证存证、受 RoE 硬约束的原子执行能力网关 (Tool Gateway)**。
  - 当前闭合收敛于 `ToolType` 枚举：`CURL`（核心发包）、`FFUF`、`NUCLEI`、`KATANA`、`HTTPX`、`PLAYWRIGHT`；
  - Tool 不是“任意 bash 脚本执行器”，也不是“任意 python 代码解释器”。

### Q6: 谁校验工具的输入 (Who validates Tool input)?
- `[事实] (Fact)`：**由 Axiom Tool Gateway 实施三道确定性物理防线强校验**：
  1. `HttpSendSpec.__post_init__`：动词规范化大写、URL 结构清洗，拒绝任何 `extra_args` 逃逸参数；
  2. `ToolExecutionPolicy`：协议 Scheme 白名单校验（限制 `http`/`https`）、物理超时边界、TLS 默认强制验证；
  3. `RoEEnforcementGate`：域名所有权匹配、排除路径黑名单 (`excluded_paths`) 拦截、非授权动词拦截。

### Q7: 谁拥有工具的执行权限 (Who owns Tool execution permission)?
- `[决定] (Decision)`：**Axiom Core 独占执行终审权**。
  - 即使 Pi 明确请求发包，即使技能在 `allowed-tools` 声明了 `curl`，只要目标资产违背当前授权范围 (`ResearchScope`)，Axiom Core 的 RoE 门禁直接一票否决，抛出 `OutOfScopeError` / `RoEBoundaryViolationError`，绝对阻断外部子进程创建。

### Q8: 允许从 Pi 流入 Axiom 的数据是什么 (What may flow from Pi into Axiom)?
- `[决定] (Decision)`：仅允许流入**研究意图与上下文约束包 (Research Context & Steering Directives)**：
  1. 授权目标定义：目标域名、子域范围、授权排除黑名单；
  2. 主体凭据画像：`AuthPrincipal`（通过 `SecretHandle` 脱敏句柄传入，明文密钥由底层持有）；
  3. 研究动作意图：选定的 `SkillDefinition.skill_id` 或具体的变异测试指令；
  4. 监督干预信号：操作员的人工干预消息 (`SteeringMessage`) 与线程安全取消信号 (`AbortSignal`)。

### Q9: 允许从 Axiom 回流给 Pi 的数据是什么 (What may flow from Axiom back to Pi)?
- `[决定] (Decision)`：仅允许回流**物理物证派生的只读投影与审计摘要 (Read-Only Projections & Evidence Summaries)**：
  1. 结构化事件流：`ResearchEvent`（如 `PROBE_DISPATCHED`, `DIFFERENTIAL_COMPUTED`）；
  2. 执行结果摘要：`ToolResult` 的审计脱敏版本（包含 `redacted_command`、状态码、响应摘要，明文私钥已被安全抹除）；
  3. 客观裁决事实：`DenialClassificationResult`, `SemanticEquivalenceResult`, `InvariantEvaluation`；
  4. 发现与交付物：初审候选实体 (`Candidate`)、经复验的 `FindingRecord` 与法定提交草稿 (`BountySubmissionPackage`)。
  - **严禁回流**：严禁回流操作系统未经脱敏的敏感凭据，严禁回流未捕获的裸进程异常。

### Q10: 边界上的规范数据契约 (Canonical Schema) 是什么?
- `[事实] (Fact)`：
  - **输入契约**：收敛于强类型 `ResearchTask`、`ResearchScope`、`AuthPrincipal` 与 `SteeringMessage`；
  - **输出契约**：收敛于强类型 `ResearchResult`、`AuditReport`、`FindingRecord` 与 `BountySubmissionPackage`。

### Q11: 范围 (Scope)、身份 (Identity) 与安全策略 (Policy) 检查在何处执行?
- `[事实] (Fact)`：**执行点固定在工具网关物理出网前的最后一毫秒**：
  - 核心位置：`CurlToolAdapter.execute()` 的入口第一行强制触发 `RoEEnforcementGate.assert_allowed(request.spec.url, request.spec.method, scope)`；
  - 绝对禁止“先发包，失败后再解释为什么越界”；
  - 身份凭据在临时文件写入阶段绑定，绝不暴露给进程命令行。

### Q12: Pi 是否可以绕过技能或工具契约 (Can Pi bypass)?
- `[决定] (Decision)`：**绝对禁止 (Strictly Impossible)**。
  - Axiom 系统仅暴露受控的命令或服务入口；不存在提供裸 Bash 执行的后门工具，所有网络操作必须装配为 `ToolRequest`。

### Q13: 技能可以直接执行物理 I/O 吗 (Can Skill do physical I/O)?
- `[事实] (Fact)`：**绝对禁止**。
  - 技能文件是纯文本 Markdown；算子是只进行内存字符串计算的纯函数；所有物理 I/O 必须通过返回的 `HttpSendSpec` 提交给 Axiom 物理工具网关执行。

### Q14: 工具可以在规范网关之外被调用吗 (Can Tool bypass Gateway)?
- `[事实] (Fact)`：**绝对禁止**。
  - Axiom 严禁创建第二执行器（宪法第 P07 条）；`HttpTransport` 是 `CurlToolAdapter` 的唯一高层门面，系统中不存在平行的 `requests.get()` 或裸 `subprocess.Popen()`。

---

## 3. D2 契约全景判定矩阵 (Canonical Boundary Decision Table)

| 边界要素 (Boundary Element) | 生产者/所有者 (Producer / Owner) | 消费者 (Consumer) | 输入规范 (Input Schema) | 输出规范 (Output Schema) | 失败与异常行为 (Failure Behavior) | 副作用边界 (Side Effects) | 最终权威 (Authority) | 安全门禁 (Security Gate) | 物理代码证据 (Current Evidence) | 开放歧义 (Open Ambiguity) |
|---|---|---|---|---|---|---|---|---|---|---|
| **Skill 发现与注册** | Axiom Core (`SkillRegistry`) | Pi Agent / 规划中枢 | 本地文件系统目录路径 (`dir_path`) | `SkillDefinition` (含 `SkillMetadata` + SOP Markdown) | 畸形文件抛出 `SkillParseError` 并跳过 | 无（只读文件系统扫描） | Axiom (`contracts.py`) | 官方规范 Schema 格式检查（名称小写连字符、长度约束） | `SkillRegistry.load_from_directory()`, `contracts.py:SkillMetadata` | 无歧义 (已闭环) |
| **Skill 路由与触发** | Pi Agent (Top-down) / Axiom Signals (Bottom-up) | 认知规划中枢 (`Brain`) | 目标端点特征、观测信号 (`Set[str]`) | 命中的 `SkillDefinition` 清单 | 信号不匹配返回空列表，上下文缺失显式报错 | 无（纯内存匹配） | Pi 拥有意图权 / Axiom 拥有前置约束权 | `SkillDefinition.matches_triggers()` 与 `required_context` 齐备性检查 | `SKILL.md:triggers`, `registry.py:match_skills()` | 无歧义 (已闭环) |
| **变异动作规划 (Operators)** | 强类型算子库 (`TypedOperators`) | 工具网关 / `HttpTransport` | 目标 HTTP 动词、URL、基础请求头字典 | 不可变 `List[HttpSendSpec]` | 解析失败回退至原始根路径规格 | **绝对无副作用**（纯函数，零网络 I/O） | Axiom 领域算法 | 不可变参数后处理清洗 (`HttpSendSpec.__post_init__`) | `operators.py:generate_specs()` | 无歧义 (已闭环) |
| **物理工具请求构建** | 上层业务调度 / `HttpTransport` | 物理发包适配器 (`CurlToolAdapter`) | `spec: HttpSendSpec`, `policy: ToolExecutionPolicy`, `scope` | `ToolRequest` 强类型实体 | 缺失必须字段抛出强类型类型异常 | 无（内存构造） | Axiom Core | 请求指纹确定性哈希计算、请求头敏感词自动脱敏 | `contracts.py:ToolRequest`, `transport.py:request()` | 无歧义 (已闭环) |
| **RoE 授权门禁** | Axiom 安全内核 (`RoEEnforcementGate`) | 物理执行器前置拦截 | `url`, `method`, `ResearchScope` | `None` (通过断言) | 越界抛出 `OutOfScopeError` / `RoEBoundaryViolationError` | **硬拦截阻断**（一票否决，绝不创建子进程） | Axiom 法定交战规则 | 域名后缀匹配、排除路径黑名单匹配、HTTP 动词白名单核验 | `scope.py:RoEEnforcementGate`, `curl_adapter.py:execute()` 步骤 1 | 无歧义 (已闭环) |
| **底层物理发包** | 物理执行器 (`CurlToolAdapter`) | 目标网络资产 / 套接字 | `ToolRequest`, `ResearchScope` | `ToolResult` (承载 `raw_bytes` 与 `content_hash`) | 超时返回 `status=TIMEOUT`，错误返回 `status=FAILED` | **产生物理网络报文**；写入并销毁 `0600` 临时文件 | 操作系统 POSIX curl | Scheme 白名单核验、TLS 证书强制校验、`-K` 凭据隔离 | `curl_adapter.py:execute()`, 0600 chmod 逻辑 | 无歧义 (已闭环) |
| **物证生成与回传** | 物理发包结果 (`ToolResult`) | 证据内核 (`EvidenceRecord`) / Pi 汇报层 | 原始网络套接字二进制字节 (`raw_bytes`) | `ToolResult` + 脱敏审计命令 (`redacted_command`) | 报文畸变标记 `is_binary=True`，状态码安全置空 | 无（内存数据映射与哈希派生） | 物理客观事实 | 严禁在网关层解码 UTF-8，哈希严格基于原始物理字节生成 | `contracts.py:ToolResult.create()`, `content_hash` 计算 | 无歧义 (已闭环) |

---

## 4. 宪法红线与安全不变性核验

依据《通用 AI 工程研究与系统开发宪法》核实本次 D2 决算状态：
1. **零特判与泛化原则 (宪法 5.1)**：
   - 技能规范完全遵循国际标准的 Agent Skills Specification，未针对任何具体测试用例硬编码特判字段；
2. **凭据安全绝对隔离 (白皮书铁律 2)**：
   - 证明了通过临时文件 `-K` 的凭据物理隔离，消除从 Pi 到 OS 进程环境中的明文凭据泄漏；
3. **两权绝对分立 (宪法最高哲学 & P05)**：
   - Pi 拥有研究意图与方向决策权；Axiom 拥有底层物理执行与安全交战规则一票否决权，两者各司其职，无重叠越权。

---

## 5. D2 架构决算结论与下一单步动作

### 决算结论
`[事实] (Fact)`：
**D2（Pi ↔ Axiom Skill / Tool Contract 边界）所依赖的全部物理代码、测试断言与官方规范文档已完全对齐并闭环，无任何残留技术歧义。**
**D2 状态正式转为：`FROZEN`。**

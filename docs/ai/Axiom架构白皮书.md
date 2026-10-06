# 🛡️ Axiom 工业级 AI 安全智能体架构白皮书 (v2.0 规范升级版)

> **定位**：Axiom 是一套 **以物理证据为单一真值源、以严格契约为边界、以独立复核为闭环、以人工最终批准为提交闸门的安全研究与漏洞确权机架 (Deterministic Cognitive OS)**。  
> **核心哲学**：不相信大模型的猜忌，不依赖脆弱的正向匹配。唯有**物理物证 (Raw Bytes)** 击穿 **安全不变量 (Security Invariants)**，才能确立为真理。

---

## 🌐 全局架构设计六大铁律

1. **物理证据唯真律 (Single Source of Truth)**：套接字不可篡改的原始二进制字节 (`raw_bytes`) 和内容哈希 (`content_hash`) 是唯一的客观技术事实。状态图谱、发现实体、报告、知识卡片与大模型均为单向只读投影 (Read-Only Projections)，绝对禁止反向制造或篡改事实。
2. **凭据安全隔离律 (Credential Physical Isolation)**：凭据绝对不进入操作系统进程命令行参数（`argv`），所有凭据经由 `0600` 临时配置文件 (`-K`) 注入底层发包引擎并在 `finally` 块物理销毁，彻底杜绝 `/proc/$PID/cmdline` 与 `ps aux` 嗅探泄露。
3. **两权绝对分立律 (Separation of Powers)**：技术漏洞的确权 (`PromotionGate`) 与商业赏金的合规审查 (`BountyEligibilityGate`) 绝对解耦。商业不予受理绝不反向推翻技术事实，技术事实也绝不凌驾于交战规则之上。
4. **验证绝对独立律 (Independent Verification)**：产生假说或发现候选的主体绝对禁止自我复核 (`originator_id != verifier_id`)，复验环境必须与发现环境完全隔离，仅凭最小自洽 PoC 规范实施双盲物理穿越重放。
5. **模型角色降级律 (Demotion of LLM)**：大模型永远不是证据，大模型绝无权力宣判漏洞成立。大模型仅充当离散的 System-2 认知顾问，在常规启发式算子穷尽或死锁时，于受限动作空间内提供反思建议。
6. **纯无头极客律 (Pure Headless Architecture - ADR-004)**：系统坚决剔除任何桌面 UI (Tauri / React) 杂音与多余通信胶水，100% 定位为纯命令行 (CLI) 与无头架构，面向本地 Pi Agent CLI 调度，直接交付高密度结构化战报与人工终审草稿。

---

## 🔄 端到端核心技术因果流 (The Canonical Lineage)

```text
Scope / RoE Gate (物理发包前一毫秒硬拦截)
   ↓
Recon & AST Extractor (WHATWG / Axios 词法作用域恢复)
   ↓
Dual-Track Triage (ONNX 双正交头 vs 规则引擎三池分流)
   ↓
Brain & ThreatModel (先验假说派生与因果绑定)
   ↓
InformationGainPlanner (香农信息增益与状态熵减排队)
   ↓
Typed Operators (F1~F3 纯函数生成不可变 HttpSendSpec)
   ↓
Tool Gateway / CurlToolAdapter (-K 临时配置凭据隔离)
   ↓
Physical Execution (网卡物理发包，强制 TLS 校验)
   ↓
Canonical Evidence (ToolResult.raw_bytes ➔ EvidenceRecord / content_hash)
   ↓
Truth Oracle (DenialClassifier / SemanticEquivalence / InvariantEvaluator)
   ↓
Candidate & FindingRecord (初创态: verdict=NEEDS_VALIDATION, severity=None)
   ↓
FreshSandboxVerifier (PoC-Only 物理穿越双盲重放验真)
   ↓
PromotionGate (7 项技术前置断言 ➔ verdict=CONFIRMED, 签署不可变知识)
   ↓
BountyEligibilityGate (7-Question 商业合规核验底账)
   ↓
Submission Draft Package (生成符合平台规范的完整交付包)
   ↓
Human Review & Approval (人工安全研究员终审签字)
   ↓
Manual Platform Submission (手动向专属/公益 SRC 提交)
```

---

## 🗺️ 阶段 0~1：静态输入与密码学存证层 (Static Recon & Provenance)

**【核心目标】**：将外部混沌的 Web 资产转化为结构化、不可篡改、具备物理血统追溯的 API 契约。

* **[前置] 外部测绘与数据精炼**
  * `Subfinder` / `HTTPX` ➔ 确立 L3/L4 存活主机画像。
  * `Katana` ➔ 深度爬取 L7 应用层海量原始混合报文 (`katana.jsonl`)。
* **[核心流水线]**
  1. **`KatanaNormalizer` (归一化解构)**：
     * 依据 RFC 3986 统一剥离默认端口 (80/443)、丢弃 Fragment (#)，保留完整 query 参数；
     * 执行严格的主机域名边界断言，阻断第三方与非标外链；
     * 正交切分为业务接口清单与待物理下载的前端代码清单 (`javascript.jsonl`)。
  2. **`JavaScriptDownloader` (并发物理下载 + 密码学存证)**：
     * **防碰撞拓扑分仓**：按子域名建立隔离存储目录，文件名注入 16 位 URL 哈希前缀防覆盖；
     * **原子落盘 (Atomic Write)**：先写临时文件再原子替换，彻底消灭进程中断留下的残碎文件；
     * **全量存证清单**：物理字节 SHA256 存证计算并输出结构化清单 (`manifest.jsonl`)。
  3. **`JSEndpointExtractor` (Tree-sitter AST 深度提纯)**：
     * **C 语言内核语法树解析**：弃用脆弱正则，采用 LR(1) 语法树解析 `call_expression`；
     * **作用域与参数恢复 (CallContextResolver)**：针对生产混淆单行代码 (`source_line=1`)，依托 AST 节点物理字节偏移，向上回溯最近的闭包函数锁定词法作用域，利用 Last-Writer-Wins 策略还原真实参数名 (`order_id`, `user_id`)；
     * **输出标准契约**：提炼出不可变的 `EndpointIR` 实体 (Method, Path, Params, Tags, Line)。

---

## 🧠 阶段 2：风险量化与双轨分流中枢 (Dual-Track Triage)

**【核心目标】**：解决“测什么”的问题，通过静态规则与神经模型双轨对账，输出高价值靶向科研任务。

* **轨道 A：静态规则引擎 (`RiskEngine`)**
  * 基于 HTTP 动词破坏力（`DELETE` +4.0）、路由路径敏感度（`admin` +3.0）与 AST 提取参数（`user_id` 越权嫌疑、`confirm` 确认参数）进行确定性打分 (0.0 ~ 10.0)。
* **轨道 B：纯 ONNX 神经推演 (`NeuralTriageEngine`)**
  * **零 PyTorch 依赖**：纯 Rust `tokenizers` + `onnxruntime`，微秒级极速冷启动；
  * **双正交头预测**：同时推演接口的 **破坏力期望 (Impact)** 与 **敏感度期望 (Sensitivity)** 及其概率分布与香农信息熵；
  * **序列保护机制**：面对超过 1800 BPE Tokens 的巨大代码切片自动平滑降级，杜绝崩溃。
* **合流中枢：双轨对账与清洗 (`TriageDispatcher`)**
  * **RFC 3986 清洗门禁**：一票否决换行符、大段非 ASCII 法律免责声明与前端类方法残片；
  * **三池分流**：
    * **池 A (Rule Must Keep)**：规则引擎锁死的高危接口，一票保留；
    * **池 B (Discrepancy Discovery)**：规则漏报，但神经模型敏锐察觉到高破坏力/敏感度的分歧接口；
    * **池 C (High Entropy)**：模型注意力熵值极大（极度纠结）的盲区接口；
  * **任务装配 (`ResearchTask`)**：收敛装配为标准化科研任务 (`targeted_research_tasks.json`)，严格收敛为 Rust crates/core 跨语言 IPC 精简格式，赋予初始假说与等级策略 (P0~P3)。

---

## 🧭 阶段 3：认知图谱与香农规划中枢 (Brain & Planning)

**【核心目标】**：确立系统的形式化真理基座，以状态熵减和信息增益最大化排定实验计划。

* **权威威胁模型 (`ThreatModel`)**：
  * 在任何发包与推演之前确立攻击面画像、攻击者身份凭据 (`AttackerProfile`)、信任边界与安全不变量底线；
  * 受控派生带血统溯源的先验安全假说 (`Hypothesis`)。
* **单向状态图谱 (`ResearchGraph`)**：
  * 拓扑只读单向投影：纯粹由物理 `EndpointIR` 与 `EvidenceRecord` 投影构建，绝不作为第二事实源；
  * 假说记忆记忆库：记录端点在特定主体凭据下已被证伪 (`REFUTED`) 或证实 (`VERIFIED`) 的状态，回答主体交汇点测试覆盖度。
* **香农信息增益规划器 (`InformationGainPlanner`)**：
  * 摒弃盲目暴力 Fuzzing，基于效用净值模型求值：
    $$\text{Net Utility} = \text{Expected Info Gain} - \text{Cost Penalty} - \text{Risk Penalty}$$
  * **硬铁律 1**：已被图谱证伪或实锤的假说，信息增益期望直接清零，阻断死循环试探；
  * **硬铁律 2**：覆盖未经测试的主体交汇点（尤其是潜在越权攻击者凭据）赋予最高信息增益，强力消灭 BOLA 盲区；
  * **硬铁律 3**：破坏性操作强制附加风险惩罚，风险绝不被高信息增益盲目抵消。

---

## ⚔️ 阶段 4：战术技能与确定性算子库 (Agent Skills & Operators)

**【核心目标】**：将抽象规划映射为具体的、无副作用的物理发包规格。

* **Agent Skills 规范注册中枢 (`SkillRegistry`)**：
  * 100% 契合国际标准规范，自动扫描 `.agents/skills/` 目录；
  * 结构化解析 Frontmatter 元数据 (name, description, triggers) 与 Markdown SOP 操作规程；
  * 依据系统观测到的特征信号（如 `tenant_context`、`object_identifier`）动态激活剧本。
* **确定性强类型纯函数算子库 (`TypedOperators`)**：
  * **【F1 路径规范化差异族】**：Tomcat 分号跳跃 (`/..;/`)、点号多斜杠 (`/.//`)、空白字符与扩展名伪装混淆；
  * **【F2 动词语义与隧道穿透族】**：POST 空载荷降级、`X-HTTP-Method-Override` / `X-HTTP-Method` 请求头动词隧道、URL 查询参数动词穿透；
  * **【F3 代理头与信任上下文穿透族】**：`X-Rewrite-URL` / `X-Original-URL` 代理重写、现代云原生中间件穿透头 (`X-Middleware-Subrequest`)、全量内网客户端 IP 伪装头 (`X-Forwarded-For: 127.0.0.1`)；
  * **输出契约**：所有算子纯函数生成不可变、强类型的 `HttpSendSpec`，严禁产生外部副作用。

---

## 🚪 阶段 5：工具网关与受控物理发包层 (Tool Gateway)

**【核心目标】**：建立全系统唯一的物理网络出口，实现凭据安全隔离与未经加工的原始物证采集。

* **唯一物理出口律**：全局只有 `CurlToolAdapter` 承担发包职责，严禁任何模块擅自调用 `requests` 或私开第二发包路径。
* **操作系统进程命令行隔离**：
  * 物理网络发包前由临时文件模块生成 `0600` 权限的临时配置文件 (`-K`)，物理标头安全写入配置；
  * `ps aux` 与 `/proc/$PID/cmdline` 彻底无法嗅探敏感凭据，执行完毕后在 `finally` 块物理销毁临时文件；
  * 独立生成脱敏命令字符串 (`redacted_command`) 专门用于日志留痕与审计追踪。
* **RoE 前置物理拦截门禁 (`RoEEnforcementGate`)**：
  * 在物理触达网卡的前一毫秒强制执行；
  * 域名资产授权边界校验、危险动词白名单核验、排除黑名单路径 (`excluded_paths`) 校验；凡越界者一票否决并抛出结构化异常，绝对禁止启动外部进程。
* **物证真实性存留 (`ToolResult`)**：
  * 原始套接字二进制字节 (`raw_bytes`) 作为系统的单一事实源 (Single Source of Truth)；
  * 严禁在网关层提前解码 UTF-8，直接基于原始字节派生抗篡改 SHA256 存证哈希 (`content_hash`)。

---

## ⚖️ 阶段 6：逻辑仲裁、语义等价与防误报内核 (Truth Oracle)

**【核心目标】**：充当无情的物理法官，依据客观观测事实，严格形式化断言安全不变量是否守住。

* **拒绝原因与拓扑层分类器 (`DeterministicDenialClassifier`)**：
  * **拓扑解耦**：将网络拓扑组件（WAF / CDN / 反向代理）与拒绝原因类别正交解耦；
  * **404 语义正交三细分**：
    * `ROUTE_NOT_FOUND` (404-R)：静态网关路由未注册 (INSUFFICIENT)；
    * `RESOURCE_NOT_FOUND` (404-E)：路由存在但实体未决，如未实例化的 AST 模板变量 (INSUFFICIENT)；
    * `HIDDEN_BY_AUTHZ` (404-H)：服务端以 404 伪装替代未授权拒绝（需凭据差分证明）。
  * **业务软拒绝识别**：识破 HTTP 200 表面成功但 JSON 正文携带业务级拒绝码 (`code=4003`, `msg="forbidden"`) 的伪放行。
* **微观物理差分与语义等价判决器 (`SemanticEquivalenceEvaluator`)**：
  * 计算基线拒绝与变异探测之间的微观物理差分（状态码差、长度差、哈希变更、重定向目标）；
  * **严格三值逻辑** (`SAME_RESOURCE` / `DIFFERENT_RESOURCE` / `UNKNOWN`)，严禁强行二元真假断言；
  * **消灭 200 虚假突破**：
    * 识破重定向到登录页 (`DIFFERENT_RESOURCE`)；
    * 识破边缘代理无法重写时回退吐出的公共首页 HTML (`DIFFERENT_RESOURCE`)；
    * 无任何业务特征参考时的裸 200 强制保持 `UNKNOWN`，拒绝假定成功。
* **对象引用与属主比对算子 (`IdorCompareOperator`)**：
  * **淘汰脆弱字符相似度**：废弃 `difflib.SequenceMatcher`，彻底终结同构 JSON 误报陷阱；
  * **属主身份对象绑定**：递归结构化提取核心对象标识符 (`user_id`, `order_id`)；受害者数据跨主体泄露实锤确权为 `vulnerable`；攻击者拿到自身同构的合法数据判定为安全 (`confirmed`)。
* **安全不变量评估引擎 (`InvariantEvaluator`)**：
  * **RFC 9110 动词法官**：收到 HTTP 405 (Method Not Allowed) 判定为动词策略守住安全底线 (`confirmed`)，绝非漏洞；
  * **特权越权法官**：敏感路由无鉴权凭据收到真实业务 200 放行，必须确权击穿 (`vulnerable`)；
  * **破坏性法官**：破坏性操作在缺失确认参数下被执行放行，确权击穿 (`vulnerable`)；明确拦截则判定为守住 (`confirmed`)；
  * **充分性相容矩阵**：严格维持证据充分性 (`SUFFICIENT` / `PARTIAL` / `INSUFFICIENT`) 与状态的偏序一致性。

---

## 🔬 阶段 7：双盲纯净复验与两权分立门禁 (Verification & Gates)

**【核心目标】**：建立可审计的确权防线，打破未复验先盖章的时序倒置，实现技术确权与商业合规分离。

```text
       [初探发现候选 Candidate]
                 │
                 ▼
       [PoCSpecification 封装] (最小自洽请求，无历史污染)
                 │
                 ▼
     [FreshSandboxVerifier] ──► (物理重放, 强制 TLS=True, 校验原始 Invariant)
                 │
        ┌────────┴────────┐
        │ is_reproduced   │
        ▼ (True)          ▼ (False)
 [FindingRecord.CONFIRMED] [保持 NEEDS_VALIDATION]
        │
        ▼
  [PromotionGate] ────────► (7 项技术前置断言: Trace/Evidence/Schema)
        │ (Promoted)
        ▼
[BountyEligibilityGate] ──► (7-Question Checklist 商业审查)
        │
        ▼
[BountySubmissionPackage] ➔ (CLI 生成法定提交草稿)
```

1. **最小自洽 PoC 规范 (`PoCSpecification`)**：
   * 跨越隔离边界的标准容器，严禁包含任何内部探测历史、上下文变量或推论提示词；
   * 仅承载：`method`, `target_url`, `headers`, `payload_bytes`, `expected_status_code`, `expected_markers`, `reproducible_curl`。
2. **双盲纯净隔离复验器 (`FreshSandboxVerifier`)**：
   * **PoC-Only 物理穿越**：复验执行环境与此前探索环境绝对隔离，仅凭 `PoCSpecification` 重新驱动发包；
   * **物理新鲜度证明 (Freshness Proof)**：动态生成带时间戳与随机种子的 `sandbox_id` 与 `session_fingerprint`，证明 `discovery_context != verification_context`；
   * **原始不变量血统贯穿**：复验时必须透传上游用例绑定的原始 `SecurityInvariant` 对象，严禁使用虚假硬编码对象替换。
3. **时序立场铁律与发现模型 (`FindingRecord`)**：
   * 初步探测成立仅生成待验证发现 (`verdict=NEEDS_VALIDATION` 且必须 `severity=None`)；
   * 唯有经过 `FreshSandboxVerifier` 双盲物理重放成功 (`is_reproduced == True`) 并经由独立复核后，方准赋予 `Verdict.CONFIRMED` 并确立严重度等级；
   * 严格模式 Schema 校验门禁 (`FindingSchemaValidator`)：强制检查非空 Trace、非空物证引用、禁止宿主机绝对路径。
4. **科学技术晋级门禁 (`PromotionGate`)**：
   * 设立严格的 7 大技术前置断言，唯有全量满足方准晋级为权威技术发现：
     1. Strict Schema 结构校验通过；
     2. `verdict == CONFIRMED`；
     3. 获得获批的独立第三方复核签名（严禁自我复核）；
     4. 调用追溯步 (`trace`) 非空；
     5. 物理物证引用 (`evidence_refs`) 非空；
     6. 无未决阻塞 (`unresolved_blocker is None`)；
     7. 明确确立严重度评级 (`severity` 非空)。
5. **赏金资格商业审查门禁 (`BountyEligibilityGate`)**：
   * 贯彻“技术确权”与“赏金资格”两权分立，防止向平台倾倒低质、重复报告；
   * **7-Question Checklist 核验底账**：
     * **Q1 (IsInScope)**：端点路径未命中交战规则排除黑名单；
     * **Q2 (HasConcreteImpact)**：具备实质业务安全危害 (High/Critical 且有清晰根因)；
     * **Q3 (HasWorkingPoC)**：必须包含独立自洽的物理复现 PoC 代码；
     * **Q4 (HasCleanReproduction)**：必须获得独立复核器签署验真事实；
     * **Q5 (IsNovel)**：查重检验，指纹未存在于历史提交底账；
     * **Q6 (NotExcludedCategory)**：非平台通用排除类别 (如缺少 SPF/DMARC、无实质影响的 Clickjacking、通用 Cookie 缺 HttpOnly)；
     * **Q7 (TriagerAcceptable)**：要素完备，包含修复治理指引与 Trace；
   * **两权分立不变性**：若因重复提交被打回 (`REJECTED_DUPLICATE`)，仅拒绝商业提交资格，技术实体依然维持神圣的 `Verdict.CONFIRMED`。

---

## 📦 阶段 8：权威证据内核与跨运行防污染 (Evidence Kernel & Lineage)

**【核心目标】**：加固系统唯一技术真值层，确立尝试计数不变量，阻断跨运行历史证据隐式渗透。

* **事实血缘单向链 (The Unbroken Fact Lineage)**：
  $$\text{Physical Wire} \longrightarrow \text{ToolResult.raw\_bytes} \longrightarrow \text{EvidenceRecord} \longrightarrow \text{Finding / Report Projection}$$
* **可追溯证据强类型引用凭证 (`EvidenceRef`)**：
  * 承载对物理 `EvidenceRecord` 的弱引用指针 (`evidence_id`)；
  * 显式标记采纳性状态 (`CURRENT_RUN_ONLY` / `CROSS_RUN_EXPLICIT` / `CROSS_RUN_REJECTED`)；
  * 锚定源物证的 `expected_content_hash`、`endpoint_id` 与主体鉴权上下文指纹。
* **跨运行证据防污染门禁 (`CrossRunEvidenceAdmissibilityGate`)**：
  * **防隐式泄漏**：未经当前运行轮次显式授权 (`allow_cross_run=False`)，历史轮次的证据引用严禁用于支撑当前裁决，直接阻断并抛出 `CrossRunEvidenceLeakError`；
  * **五维一致性核验**：
    1. 端点身份一致性；
    2. 契约版本一致性；
    3. 鉴权主体上下文一致性；
    4. 物理证据内容哈希抗篡改 100% 吻合；
    5. 当前 Run 显式允许历史采纳。
  * **物理状态保鲜断言**：历史运行即使曾实锤，当轮探测若为 404/故障，决断必须诚实收敛为未决，绝不被历史物证反向污染。
* **尝试计数物理不变量**：
  $$\text{attempts\_count} \equiv \operatorname{len}(\text{case.attempts})$$
  任何重试、恢复、状态推进必须由物理 attempts 序列单向投影衍生，严禁维护第二自增计数器。

---

## 🚀 阶段 9~11：综合实战闭环与运营交付规范 (Canary & Operations)

### 阶段 9：授权实弹金丝雀验证 (Authorized Live Canary)
* **双轨绝对分离**：
  * **轨道 A (Deterministic Fixture)**：基于 `LocalFixtureServer` 本地端口，100% 离线、确定性验证 CI 与回归；
  * **轨道 B (Authorized Live Target)**：针对合法授权外部目标 (`ikuai8.com`)，证明真实网络连通与交战规则生效；
* **单步金丝雀原则 (Single Canary Slice)**：
  * 严禁无节制全量并发发包；
  * 遵循“只读优先、低风险优先、高证据密度优先”原则，每次只推进 1 个垂直端点切片验证；
  * 严格禁止针对生产环境发起未经批准的破坏性写操作。

### 阶段 10：生产硬化与断点自愈 (Hardening & Recovery)
* **原子断点审计 (`AuditCheckpoint`)**：
  * 基于任务哈希与选项哈希计算 `plan_digest`，严格防范任务集漂移；
  * 逐任务执行事实实时 flush 写入 `execution.jsonl` 并执行 `fsync`，进程意外崩溃后可安全自愈断点；
* **时序容错与优雅降级**：
  * 进程超时与网络断流映射为专属的确定性状态，严禁归纳为无漏洞；
  * 损坏日志尾部残碎记录自愈修复。

### 阶段 11：面向安全平台的规范交付 (Operational Release)
* **人机协同终审防线 (Human-in-the-Loop)**：
  * 系统定位为“自动化安全研究与证据固化机架”，绝非“全自动网络攻击或自动提交机器人”；
  * 自动生成的报告包仅作为 **提交草稿 (Submission Draft)**，最终必须由人工安全研究员完成证据审计、危害确认并手动提交。
* **合规交付物体系 (`BountySubmissionPackage`)**：
  * 纯由底层物理事实投影生成，禁止报告生成器私自重新发包；
  * 标准化交付产物：
    * `BOUNTY-SUBMISSION.md`：符合平台规范的完整复现实体；
    * `findings.json` & `execution.jsonl`：机器可读的全链路审计账目；
    * `sarif.json`：100% 符合 OASIS SARIF 2.1.0 国际通用缺陷交换规范；
    * `openvex.json`：符合 OpenSSF OpenVEX 标准的脆弱性状态声明。
* **动态契约交战规则**：
  * 针对不同项目/厂商的并发限制、禁止扫描时段与敏感测试要求，动态注入至 `ResearchScope`，由物理网关层实施强制一票否决。

---

## 🏛️ 总结：Axiom 的架构境界

```text
       旧时代脆弱扫描器                     Axiom 工业级确定性安全操作系统
─────────────────────────────────────────────────────────────────────────────
基于正则或文本模糊匹配           ➔ 基于 LR(1) 语法树 AST 深度提纯与词法作用域恢复
大模型直接发包或幻觉裁决         ➔ 操作系统进程级凭据隔离，安全不变量形式化裁决
200 状态码即宣布绕过             ➔ 六维微观物理差分，三值逻辑识破公共首页与登录重定向
difflib 字符串相似度测越权       ➔ 结构化核心对象标识符与多主体属主身份绝对绑定
未复核直接标记实锤               ➔ 最小自洽 PoC 双盲物理重放验真，时序因果严格受控
技术发现与赏金报告杂糅混淆       ➔ 技术确权 (PromotionGate) 与商业合规 (BountyGate) 绝对解耦
依赖桌面 UI 杂音与人工点选       ➔ 100% 极客无头 CLI 架构，以物理证据为单一真值源
```

> **Axiom 的存在不追求“什么都能做”，而追求“每一件它输出的漏洞结论，都能向人类法官提供不可篡改、100% 可独立物理复现的铁证”。**

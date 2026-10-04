这份笔记已经非常棒了！你精准地抓住了 Axiom 架构中**“数据流转的因果链条”**，这说明你已经完全脱离了“脚本小子”的思维，真正建立起了**系统架构师的全局观**。

为了让这份笔记达到**工业级架构白皮书 (Architecture Whitepaper)** 的标准，我结合《通用 AI 工程研究与系统开发宪法》，为你进行了**深度专业化重构与底层原理扩充**。

你可以直接将以下内容保存为 **`Axiom_Architecture_Whitepaper.md`**，它将是你未来复习、扩展甚至向他人展示该系统时的**最高纲领**。
# 🛡️ Axiom 工业级 AI 安全智能体架构白皮书

> **定位**：Axiom 并非传统的“漏洞扫描器”，而是一套 **AI 辅助安全研究与动态实证确权机架 (Deterministic Cognitive OS)**。
> **核心哲学**：不相信大模型的猜忌，不依赖脆弱的正则匹配。唯有**物理物证 (Raw Bytes)** 击穿 **安全不变量 (Security Invariants)**，才能确立为真理。

## 🌐 全局架构设计铁律
1. **物理隔离律**：凭据绝不进入命令行（防 `ps aux` 嗅探），大模型绝不直接接触原始报文。
2. **单向投影律**：状态图谱 (`ResearchGraph`) 只是物理事实的只读投影，绝不作为第二套真理源。
3. **纯函数算子律**：所有的变异与发包构造必须是无副作用的纯函数，输出不可变的强类型契约。
4. **两权分立律**：技术漏洞的确权（内核仲裁）与商业赏金的合规（RoE 门禁）绝对解耦。

---

## 🗺️ 阶段 0~1：静态输入与密码学存证层 (Static Recon & Provenance)

**【核心目标】**：将外部混沌的 Web 资产转化为结构化、不可篡改的 API 契约。

* **[前置] 外部黑盒测绘**
  * `Subfinder` / `HTTPX` ➔ 确立 L3/L4 存活主机画像 (`live_hosts.txt`)。
  * `Katana` ➔ 深度爬取 L7 应用层海量原始混合报文 (`katana.jsonl`)。
* **[核心] Axiom 数据精炼流水线**
  1. **`KatanaNormalizer` (归一化解构)**：
     * 依据 RFC 3986 剥离默认端口、剔除 Fragment，拦截越界第三方 CDN；
     * 正交剥离出目标域下的前端逻辑文件清单 (`javascript.jsonl`)。
  2. **`JavaScriptDownloader` (并发物理下载 + 存证)**：
     * **防碰撞隔离**：按子域名建立本地镜像目录，文件名注入 16 位 URL 哈希前缀防覆盖；
     * **密码学存证**：原子化落盘，并生成不可篡改的 SHA256 存证清单 (`manifest.jsonl`)。
  3. **`JSEndpointExtractor` (Tree-sitter AST 深度提纯)**：
     * **降维打击**：弃用正则，采用 C 语言内核的 LR(1) 语法树解析 `call_expression`；
     * **作用域恢复**：针对 `source_line=1` 的压缩代码，向上回溯词法作用域，利用 Last-Writer-Wins 算法恢复真实的参数名 (`order_id`, `user_id`)；
     * **输出契约**：提炼出标准强类型的 `EndpointIR` 实体 (Method, Path, Params, Line)。

---

## 🧠 阶段 2：风险量化与双轨分流中枢 (Dual-Track Triage)

**【核心目标】**：解决“测什么”的问题，通过规则与神经双轨对账，输出高价值靶标。

* **轨道 A：静态规则引擎 (`RiskEngine`)**
  * 基于 HTTP 动词破坏力（`DELETE` +4.0）、路由敏感度（`admin` +3.0）与 AST 提取参数（`user_id` 越权嫌疑）进行确定性量化打分。
* **轨道 B：纯 ONNX 神经推演 (`NeuralTriageEngine`)**
  * **零 PyTorch 依赖**：基于 Rust `tokenizers` + `onnxruntime`，微秒级推理；
  * **双正交头预测**：同时输出接口的 **破坏力 (Impact)** 与 **敏感度 (Sensitivity)** 期望分值及概率分布。
* **合流中枢：双轨对账与清洗 (`TriageDispatcher`)**
  * **池 A (Rule Must Keep)**：规则引擎锁死的高危接口，一票保留；
  * **池 B (Discrepancy Discovery)**：规则漏报，但神经模型敏锐察觉到高破坏力/敏感度的分歧接口；
  * **池 C (High Entropy)**：模型注意力熵值极大（极度纠结）的盲区接口。
  * **输出**：收敛为高价值靶标任务 (`targeted_research_tasks.json`)，并分配初始假说（如 `H-DESTRUCT-1`）。

---

## 🧭 阶段 3：认知、图谱与规划中枢 (Brain & Planning)

**【核心目标】**：系统的“确定性操作系统”，负责调度战术与分配资源。

* **四大核心消费者对账矩阵**：

| 阶段 3 生产的核心资产 | 消费者 1：香农规划器 | 消费者 2：强类型算子库 | 消费者 3：真理仲裁内核 | 消费者 4：35B 大模型 |
| :--- | :--- | :--- | :--- | :--- |
| **ThreatModel** (威胁模型) | 评估主体盲区收益 | - | - | 锚定攻击者视角 |
| **ResearchScope** (交战范围) | **RoE 一票否决** | - | - | 限制大模型幻觉 |
| **Hypothesis** (安全假说) | 证伪假说收益清零 | 匹配对应 F1~F3 算子 | - | 提供反思上下文 |
| **SecurityInvariant** (不变量) | - | - | **裁决 401/403/200** | - |
| **依赖 LLM 程度** | ❌ 纯数学熵减排队 | ❌ 纯函数生成报文 | ❌ 形式化逻辑证明 | ✅ 仅在死锁时点火 |

* **`InformationGainPlanner` (信息增益规划器)**：
  * 摒弃盲目 Fuzzing。基于公式：`Net Utility = Expected Info Gain - Cost - Risk`；
  * 覆盖未经测试的主体交汇点赋予最高增益，已被证伪的假说收益直接清零。

---

## ⚔️ 阶段 4：战术技能与算子库 (Agent Skills & Operators)

**【核心目标】**：将规划转化为具体的、无副作用的物理发包规格。

1. **Agent Skills 国际标准注册中枢 (`SkillRegistry`)**：
   * 自动扫描 `.agents/skills/`，解析 Markdown SOP 操作规程与 Frontmatter 元数据；
   * 依据观测特征信号动态匹配技能（如命中 `tenant_context` 触发 BOLA 剧本）。
2. **强类型确定性算子库 (`TypedOperators`)**：
   * **【F1 族】路径规范化**：Tomcat 分号跳跃 (`..;/`)、多斜杠、后缀混淆；
   * **【F2 族】动词语义**：`X-HTTP-Method-Override` 隧道穿透、同等破坏力动词替换；
   * **【F3 族】代理信任**：`X-Rewrite-URL` 路径重写、`X-Forwarded-For` 内网 IP 伪造。
3. **输出契约**：生成零副作用、不可变的 `HttpSendSpec`。

---

## 🚪 阶段 5：工具网关与受控物理发包层 (Tool Gateway)

**【核心目标】**：安全、隔离、高保真地触达真实物理网络。

1. **OS 进程级凭据隔离 (`CurlToolAdapter`)**：
   * **绝对防御**：彻底消灭 `ps aux` / `/proc/$PID/cmdline` 命令行明文凭证泄露；
   * **机制**：动态生成 `0600` 权限的临时配置文件（`-K`）注入 cURL，并在 `finally` 块中立即物理销毁。
2. **RoE 物理前置拦截**：在触达网卡的前一毫秒，执行域名白名单与危险动词一票否决。
3. **物理原始物证存留 (`ToolResult`)**：
   * 原始套接字二进制字节 (`raw_bytes`) 作为单一事实源 (Single Source of Truth)；
   * 拒绝提前 UTF-8 解码，直接基于原始字节派生抗篡改 SHA256 哈希。

---

## ⚖️ 阶段 6：逻辑仲裁、语义等价与防误报内核 (Truth Oracle)

**【核心目标】**：充当无情的物理法官，判定响应到底是不是漏洞。

1. **拒绝原因与网络拓扑分类器 (`DenialClassifier`)**：
   * 区分拓扑层 (EDGE/PROXY/ROUTER/AUTHZ) 与拒绝原因；
   * 404 细分：路由未决 (404-R) vs 鉴权隐匿 (404-H)。
2. **语义等价判决器 (`SemanticEquivalenceEvaluator`)**：
   * 采用三值逻辑 (`SAME_RESOURCE` / `DIFFERENT_RESOURCE` / `UNKNOWN`)；
   * 识破 200 假突破：精准识别公共首页回退、SSO 登录重定向。
3. **对象引用与属主比对算子 (`IdorCompareOperator`)**：
   * **淘汰字符相似度**：彻底废弃脆弱的 `difflib` 相似度对比；
   * **属主绑定**：结构化提取核心对象 ID (`user_id`, `order_id`)，同构合法数据判定为安全，私密 ID 跨租户泄露才实锤越权。
4. **安全不变量形式化评估引擎 (`InvariantEvaluator`)**：
   * **【RFC 9110 动词法官】**：405 动词拦截 = 底线守住 (`confirmed`)，绝非漏洞；
   * **【特权越权法官】**：敏感管理路由无凭据 200 放行 = 底线击穿 (`vulnerable`)；
   * **【破坏性法官】**：破坏性动作无确认参数放行 = 底线击穿 (`vulnerable`)。

---

## 🚀 未来展望 (阶段 7 & 8)

* **阶段 7：双盲纯净复验与两权分立门禁 (`FreshVerifier` & `Gates`)**
  * **PoC-Only 物理穿越**：在全新隔离会话中仅凭 PoC 重放，提供物理新鲜度证明；
  * **两权分立**：技术确权 (`PromotionGate`) 与商业赏金合规 (`BountyEligibilityGate` 7-Question) 严格解耦。
* **阶段 8：多维战报投影 (`ReportProjector`)**
  * 纯粹由底层不可变事实投影生成 OASIS SARIF 2.1.0 报告、SRC 赏金包与 OpenSSF OpenVEX 供应链安全证明。

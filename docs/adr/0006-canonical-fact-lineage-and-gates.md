## 1. 物理事实与契约实现拓扑审计

基于第一手物理源码，确认以下关键工程事实：

1. **不可变物理证据与跨运行防污染门禁**：
   - `[事实] (Fact)` `EvidenceRecord` 强制包含结构化的 `endpoint`、`request`、`response` 快照、`principal`（发包主体凭据画像）以及运行血统标识（`run_id`, `task_id`, `attempt_id`）；
   - `[事实] (Fact)` `content_hash` 直接由请求与响应报文物理内容派生，生成唯一的 `evidence_id = f"ev:{run_id}:{attempt_id}:{digest}"`；
   - `[事实] (Fact)` `CrossRunEvidenceAdmissibilityGate` 实施严格的**五维采纳性校验**（端点身份、内容哈希防篡改、鉴权主体上下文、契约版本、显式授权 `allow_cross_run=True`）。任何未经显式授权的历史轮次证据直接打上 `CROSS_RUN_REJECTED` 标签，禁止参与当轮裁决，抛出 `CrossRunEvidenceLeakError`。

2. **双盲纯净复验与新鲜度证明 (Freshness Proof)**：
   - `[事实] (Fact)` `PoCSpecification` 是跨越隔离边界的**最小自洽概念验证 (Minimal Self-Contained Proof of Concept, PoC)** 规范，仅承载发包必须要素（`method`, `url`, `headers`, `payload_bytes`, `expected_status_code`, `expected_markers`），**绝对不带入任何内部探测历史、上下文变量或大模型提示词**；
   - `[事实] (Fact)` `FreshSandboxVerifier` 动态生成由纳秒级时间戳驱动的 `sandbox_id` 与 `session_fingerprint`，证明 `discovery_context != verification_context`；复验发包默认强制开启 TLS 校验 (`verify_tls=True`)；
   - `[事实] (Fact)` 复验成功不仅要求状态码匹配，且要求业务标记匹配 (`markers_matched`)，并由 `InvariantEvaluator` 独立裁决击穿（`eval_result.status == "vulnerable"`）。

3. **时序立场铁律与严格 Schema 验证**：
   - `[事实] (Fact)` 初创发现必须为候选待验证态（`verdict=NEEDS_VALIDATION`，此时 `severity` 必须为 `None`，且必须声明 `unresolved_blocker`）；
   - `[事实] (Fact)` `FindingSchemaValidator` 强制检查：`trace` 非空且调用文件路径**严禁为绝对路径**（必须为仓库相对路径）、`evidence_refs` 非空、`root_cause` 明确，否则抛出 `FindingSchemaError`。

4. **独立复核与技术晋级门禁 (PromotionGate)**：
   - `[事实] (Fact)` `IndependentVerifier` 实行**独立性硬门禁**：若发现主体尝试自我复核（`originator_id == verifier_id`），一票否决并抛出 `IndependenceViolationError`；
   - `[事实] (Fact)` `PromotionGate` 严格执行 **7 大技术前置检查**（严格 Schema、`CONFIRMED` 判定、获批的独立复核、非空 Trace、非空 Evidence 引用、无未决阻塞、严重度明确定义），全量满足方准晋级为权威技术发现。

5. **技术确权与赏金资格两权分立 (BountyEligibilityGate)**：
   - `[事实] (Fact)` `BountyEligibilityGate` 贯彻国际顶级漏洞披露标准的 **7-Question Checklist**（IsInScope, HasConcreteImpact, HasWorkingPoC, HasCleanReproduction, IsNovel, NotExcludedCategory, TriagerAcceptable）；
   - `[事实] (Fact)` **两权分立不变性**：若因重复（`REJECTED_DUPLICATE`）或通用排除类别（`REJECTED_EXCLUDED_CATEGORY`）被打回，仅拒绝商业提交资格，底层的 `FindingRecord.verdict` 依然神圣维持 `CONFIRMED`，技术真值绝不受商业规则反向篡改。

---

## 2. D6 事实血缘因果链与六大权威架构决算

为彻底消灭未复核先确权（时序倒置）、自吹自擂（自复核假象）与商业规则污染技术真值的系统性风险，正式签署以下六大架构决算：

### 决算 1：单向不可逆事实血缘链 (The Unbroken Fact Lineage)
- `[决定] (Decision)`：系统严格锁定不可跳步、单向因果演进的漏洞确权流水线：
  $$\begin{aligned}
  \text{Physical Wire} &\longrightarrow \text{ToolResult.raw\_bytes} \longrightarrow \text{EvidenceRecord (content\_hash)} \\
  &\longrightarrow \text{Truth Oracle (InvariantEvaluator)} \\
  &\longrightarrow \text{Candidate (status: proposed/validating)} \\
  &\longrightarrow \text{PoCSpecification (最小自洽请求，隔离上下文)} \\
  &\longrightarrow \text{FreshSandboxVerifier (双盲重放，新鲜度指纹)} \\
  &\longrightarrow \text{IndependentVerifier (强制 originator\_id} \neq \text{verifier\_id)} \\
  &\longrightarrow \text{PromotionGate (7 项技术断言} \Longrightarrow \text{FindingRecord.CONFIRMED)} \\
  &\longrightarrow \text{BountyEligibilityGate (7-Question 商业合规核验)} \\
  &\longrightarrow \text{BountySubmissionPackage (只读投影交付草稿)} \\
  &\longrightarrow \text{Human Review \& Approval (人工终审签字)}
  \end{aligned}$$

### 决算 2：破除“未复验先盖章”时序立场铁律 (Anti-Inversion Timing Invariant)
- `[决定] (Decision)`：
  - 探索期或模型推演阶段产出的任何发现，其初始状态**强制锁定为 `verdict = NEEDS_VALIDATION` 且 `severity = None`**；
  - 严禁在上游探测成立的一瞬间提前将 `verdict` 置为 `CONFIRMED` 或指派高危严重度；
  - 只有在 `FreshSandboxVerifier` 双盲物理重放成功 (`is_reproduced == True`) 且经由独立复核后，才准赋予 `Verdict.CONFIRMED` 并评定严重度等级。

### 决算 3：双盲纯净复验与新鲜度证明 (Freshness & Double-Blind Verification)
- `[决定] (Decision)`：
  - **PoC-Only 物理穿越**：复验执行环境与此前探索环境绝对隔离，跨越边界的只能是最小自洽的 `PoCSpecification`，严禁透传会话上下文、中间推论或临时变量；
  - **物理新鲜度证明**：复验必须生成由时间戳派生的 `sandbox_id` 与 `session_fingerprint`，证明 `discovery_context != verification_context`；
  - **独立复核绝对独立**：执行初探的发包 Agent 或 Hunter 绝对禁止复核自身发现，必须由独立的复核器标识符签署验真凭证。

### 决算 4：两权绝对分立律 (Separation of Powers)
- `[决定] (Decision)`：
  - **技术确权 (`PromotionGate`)** 负责回答：*“物理世界中该漏洞是否存在，是否击穿了安全不变量？”* —— 由物理证据与形式化逻辑说了算；
  - **赏金资格 (`BountyEligibilityGate`)** 负责回答：*“该漏洞是否符合目标平台/厂商的商业交战范围，是否值得平台接收？”* —— 由商业规则与查重底账说了算；
  - **单向无污染铁律**：商业不予受理（如重复上报、缺乏业务实质危害）绝不反向推翻技术事实；技术成立也绝不凌驾于交战规则之上强行提交。

### 决算 5：跨运行证据防污染门禁 (Cross-Run Anti-Contamination)
- `[决定] (Decision)`：
  - 任何证据引用必须带有显式采纳性状态（`CURRENT_RUN_ONLY` / `CROSS_RUN_EXPLICIT` / `CROSS_RUN_REJECTED`）；
  - 历史轮次的证据若要支撑当轮裁决，必须通过 `CrossRunEvidenceAdmissibilityGate` 的五维严格一致性核验；
  - 当轮探测若为 404 或网络故障，决断必须诚实保持未决，绝不可沿用历史轮次的成功物证进行反向掩盖。

### 决算 6：对齐 Pi Agent 官方规范：模型绝非证据 (Demotion of LLM)
- `[决定] (Decision)`：
  - 对齐 Pi 官方《Agent Skills Specification》，技能剧本（如 `api-authorization-bola`）中的 Markdown SOP 是给模型与操作员的指导规程；
  - Pi 的 LLM 可以理解规程、生成候选发包参数、解释响应差异，**但大模型生成的任何文字陈述、分析报告或“我觉得存在越权”的断言，在系统内一律视为零权重的文本推论，绝对不能作为漏洞成立的技术事实**；
  - 唯有 Axiom Core 的底层物理套接字原始字节 (`raw_bytes`) 与 `PromotionGate` 形式化断言，才是唯一的法官。

---

## 3. D6 规范模型与门禁判定全景矩阵 (Canonical Lineage Decision Table)

| 流水线阶段 (Pipeline Stage) | 输入实体 (Input Entity) | 处理组件与门禁 (Processor / Gate) | 输出实体 (Output Entity) | 核心状态枚举与断言 (Key Status & Invariants) | 失败与拦截行为 (Failure Behavior) | 物理代码证据 (Code Evidence) |
|---|---|---|---|---|---|---|
| **物理发包与套接字捕获** | `ToolRequest` (绑定 `HttpSendSpec`) | `CurlToolAdapter` (通过 `-K` 隔离凭据出网) | `ToolResult` (承载物理 `raw_bytes`) | `ToolExecutionStatus.SUCCESS`, 强制派生 `content_hash` | 超时标记 `TIMEOUT`，畸变标记 `PARSE_FAILURE` 且状态码强行置 `None` | `curl_adapter.py:execute()`, `contracts.py:ToolResult.create()` |
| **物理物证结构化存证** | `ToolResult.raw_bytes` + 请求响应元数据 | `EvidenceRecord` 实体初始化 | `EvidenceRecord` (永久绑定 `evidence_id`) | `evidence_id = f"ev:{run_id}:{attempt_id}:{hash}"` | 缺失 `content_hash` 自动重新物理哈希 | `evidence/models.py:EvidenceRecord.__post_init__()` |
| **安全不变量求值** | `EvidenceRecord` + 目标接口 `EndpointIR` | `Truth Oracle` (`InvariantEvaluator` / `Semantic`) | `InvariantEvaluation` 事实快照 | `status` 严格三值：`confirmed` (安全) / `vulnerable` (击穿) / `inconclusive` (存疑) | 证据不足标记 `INSUFFICIENT`，405 仅记录为响应事实，不得单独判定安全 | `oracle/invariant.py:InvariantEvaluator.evaluate()` |
| **初探候选封装 (时序防线)** | 物理击穿事实 + 规范因子 `CanonicalFactors` | 候选实体与初创发现构建 | `Candidate` ➔ `FindingRecord` (待验证态) | **时序铁律**：`verdict = NEEDS_VALIDATION`, **强制 `severity = None`**, 必须包含 `unresolved_blocker` | 若带入 `severity`，`FindingSchemaValidator` 直接抛错拒绝 | `findings/models.py:FindingRecord.from_candidate()`, `FindingSchemaValidator` |
| **最小 PoC 跨界重放** | `Candidate` 关键特征抽取 | `FreshSandboxVerifier` (双盲重放) | `FreshVerificationResult` (新鲜度凭证) | 动态派生 `sandbox_id` 与 `session_fingerprint`；`verify_tls=True`；检查 `is_reproduced` | 目标防御守住或超时，`is_reproduced = False`，决断收敛为安全或存疑 | `verifier/fresh_verifier.py:FreshSandboxVerifier.verify_poc()` |
| **第三方独立复核** | `FindingRecord` + `originator_id` | `IndependentVerifier` | `VerificationResult` (独立复核签名) | **独立性硬断言**：`originator_id != verifier_id`；`verdict in {VERIFIED, CORRECTED, REJECTED}` | 尝试自我复核直接抛出 `IndependenceViolationError` | `gates/verification.py:IndependentVerifier.verify()` |
| **技术确权晋级门禁** | 已独立复核的发现实体 | `PromotionGate` (7 大技术前置断言) | 晋级为权威技术发现 (`Promoted Finding`) | `verdict == CONFIRMED`, `severity` 明确, `trace` 相对路径非空, `evidence_refs` 非空 | 任一断言未满足抛出 `PromotionGateError`，阻断晋级 | `gates/verification.py:PromotionGate.assert_promotable()` |
| **赏金商业资格审查** | 权威技术发现 + 法定交战范围 `ResearchScope` | `BountyEligibilityGate` (7-Question Checklist) | `BountyEligibilityResult` (商业准入裁决) | `status in {ELIGIBLE, REJECTED_*}`；**技术事实不被污染，仍保持 CONFIRMED** | 命中排除类别、重复指纹、无自洽 PoC 则一票否决商业资格 | `gates/bounty_eligibility.py:BountyEligibilityGate.evaluate()` |
| **可交付产物投影** | 获准合格的漏洞实体 | `ReportProjector` (只读单向投影) | `BountySubmissionPackage` / SARIF / OpenVEX | 纯只读投影，包含复现步骤、PoC 代码、修复指引 | 严禁报告生成器重新发包或二次推演事实 | `reporting/models.py`, `reporting/projector.py` |

---

## 4. 宪法红线核验与两权分立核验

依据《通用 AI 工程研究与系统开发宪法》核实本次 D6 决算：
1. **单一真值链与无证据不确权 (宪法原则 P01 & P03)**：
   - 物理物证 `raw_bytes` 与抗篡改 `content_hash` 是系统唯一的真实技术事实；任何 `CONFIRMED` 漏洞必须沿着 `Finding → Verification → ExecutionRecord → Evidence → Raw Artifact` 完整溯源，断链者一票否决。
2. **两权绝对分立 (宪法原则 P05 & 白皮书铁律 3)**：
   - `PromotionGate`（技术法官）与 `BountyEligibilityGate`（商业合规官）两权绝对分立，商业打回绝不反向玷污客观技术真实性。
3. **独立复核绝对独立 (宪法原则 P04 & 白皮书铁律 4)**：
   - 彻底阻断了 `originator_id == verifier_id` 自我复核假象，复验过程仅凭 `PoCSpecification` 实施物理双盲穿越。
4. **模型角色降级律 (宪法原则 P02 & 白皮书铁律 5)**：
   - 大模型与 Pi Agent 绝无权力自行宣布漏洞成立，系统以形式化安全不变量与套接字物理重放为唯一裁决依据。

### 决算结论
`[事实] (Fact)`：
**D6（规范证据、复验、确权与漏洞模型链条）所涉及的因果因果流、时序防线（破除未复验先盖章）、双盲新鲜度证明、严格 Schema、以及技术与商业两权分立门禁已完全证实并闭环，无任何残留技术歧义。**
**D6 状态正式转为：`FROZEN`。**


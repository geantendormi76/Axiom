# AI Development Handoff Specification

## 0. Handoff Metadata
| Item | Value | Level | Evidence |
|---|---|---|---|
| Project | Axiom (Clean-Room Migration from Invar) | [FACT] | `Cargo.toml`, `python/pyproject.toml` |
| Snapshot Date | 2026-10-04 22:04 JST | [FACT] | System Time |
| Canonical Root | `/home/zhz/Axiom` | [FACT] | PWD |
| Test Baseline | **110 passed, 0 failed in 12.58s** | [FACT] | `uv run pytest` |
| Source Authority | Clean-room selectively migrating from `/home/zhz/Invar` | [FACT] | Codebase Inspection |
| Hardware Profile | Linux Mint 22.3 Cinnamon, POSIX x86_64 | [FACT] | System Profile |

---

## 1. Project Identity
- `[FACT]` **Axiom** 是一套 **AI 辅助安全研究与动态实证确权机架 (Deterministic Cognitive OS)**。
- `[DECISION]` 遵循**洁净室选择性迁移 (Clean-Room Selective Migration)** 哲学，从原 Invar 试验场中提取经实战检验的核心算法与判定内核，彻底抛弃历史兼容垫片与混杂架构。
- `[DECISION]` 严格采用 **Rust (crates/*) + Python (python/*, uv workspace) + Node.js (node/*, pnpm workspace)** 三语言物理工作区拓扑，坚守“目录是职责边界，类型是数据边界，接口是模块边界”的三界律。

---

## 2. Current Mission
`[FACT]` **Axiom 核心流水线阶段 1 ~ 阶段 8 洁净室迁移战役**。
目标：将静态测绘、神经分流、认知规划、技能算子、工具网关、真理仲裁、双盲复验与多维战报投影 8 大阶段完整迁移至 `axiom.*` 强类型命名空间，并建立 100% 绿色自动化的契约测试闭环。

---

## 3. Current Objective
`[FACT]` **Stage 7-B: 物理迁移两权分立门禁 (PromotionGate & BountyEligibilityGate) 与相关领域模型**。
在 Stage 7-A (双盲纯净隔离复验器 `FreshSandboxVerifier`) 成功迁移并通过 3 项契约测试（累计 110 项全绿）的基础上，补齐门禁所需的安全发现契约 (`FindingRecord`)、候选指纹 (`CandidateFingerprint`) 与知识晋级器 (`KnowledgePromoter`)。

---

## 4. Next Single Action
`[TODO]` **当前唯一下一动作**：
执行已生成的探针脚本，从 `/home/zhz/Invar` 提取承载 `FindingRecord`、`FindingSchemaValidator`、`CandidateFingerprint`、`KnowledgePromoter` 的完整物理源码：
```bash
(cd /home/zhz/Invar && bash tools/context/inspect.sh \
  python/packages/core/src/harness/domain_contracts.py \
  python/packages/core/src/agent/knowledge_promoter.py \
  python/tests/test_finding_record.py) 2>&1 | tee /dev/tty | xclip -sel clip
```
回传后，立即在 `axiom.findings` 与 `axiom.gates` 中建立标准契约并运行测试。

---

## 5. Current Scope
当前正在研究与修改的物理模块边界：
- 待创建/更新的核心模块：
  - `python/packages/core/src/axiom/findings/`（承载 `FindingRecord`, `Candidate`, `CandidateFingerprint`, `TraceStep`, `Remediation`）
  - `python/packages/core/src/axiom/gates/`（承载 `PromotionGate`, `BountyEligibilityGate`）
- 待引入的契约测试：
  - `python/tests/test_finding_record.py`
  - `python/tests/test_verification_and_promotion_gate.py`
  - `python/tests/test_bounty_eligibility_gate_contract.py`

---

## 6. Out of Scope
当前阶段明确禁止触碰的红线范围：
- ❌ 严禁修改已全绿的 Stage 1 ~ Stage 6 生产代码（`axiom.ast`, `axiom.recon`, `axiom.triage`, `axiom.brain`, `axiom.graph`, `axiom.planner`, `axiom.skills`, `axiom.tools`, `axiom.oracle`）；
- ❌ 严禁在未读取 Invar 完整物理源码前凭空脑补 `FindingRecord` 的校验规则与 Schema 字段；
- ❌ 严禁修改 `crates/core` 与 `node/*` 工作区（保持专注在 Python 认知与门禁域）；
- ❌ 严禁提前引入 Stage 8 的多维战报投影器（`ReportProjector` / SARIF / OpenVEX 导出）；
- ❌ 严禁在当前阶段进行真实物理网络发包或针对外部目标的 E2E 扫描。

---

## 7. Last Known Good State
```text
Last Known Good State (2026-10-04 20:55 JST)
    ↓
cd /home/zhz/Axiom/python && uv run pytest -v
    ↓
110 passed / 0 failed in 12.58s
    ↓
warnings = 0, errors = 0
```
**已验证的核心物理行为**：
1. **Stage 1 (Static Recon)**：Katana 归一化解构与去重、JS 物理并发下载与 SHA256 存证、Tree-sitter 压缩 AST 作用域恢复；
2. **Stage 2 (Neural Triage)**：RiskEngine 规则评分、ONNX 双正交头前向推演、双轨三池分流与脏样本清洗；
3. **Stage 3 (Brain & Planning)**：RoE 法定授权硬门禁、威胁模型假说派生、只读 ResearchGraph 单向因果投影、香农信息增益规划器；
4. **Stage 4 (Skills & Operators)**：Agent Skills SOP 解析与触发匹配、F1~F3 纯函数强类型物理变异算子库；
5. **Stage 5 (Tool Gateway)**：`HttpSendSpec` 契约封闭性、OS 进程 `-K` 凭据物理隔离、原始二进制套接字字节存证；
6. **Stage 6 (Truth Oracle)**：RFC 9110 动词拦截 (405) confirmed 底线守住、IDOR 对象引用与属主比对（消除字符串相似度假象）、三值逻辑语义等价评估；
7. **Stage 7-A (Fresh Verifier)**：`FreshSandboxVerifier` 在隔离环境下重放 PoC，确权 200 击穿、403 守住与超时安全收敛。

---

## 8. Completed Work
| Item | Status | Evidence | Files | Notes |
|---|---|---|---|---|
| **Stage 1: Static Recon** | DONE | 16 tests passed | `axiom.recon`, `axiom.ast` | 资产测绘、JS 存证下载、AST 端点提炼 |
| **Stage 2: Neural Triage** | DONE | 11 tests passed | `axiom.triage` | ONNX 双头推演、双轨对账、分流清洗 |
| **Stage 3: Brain & Planning** | DONE | 15 tests passed | `axiom.brain`, `axiom.graph`, `axiom.planner` | 威胁模型、RoE 门禁、因果图谱、信息增益 |
| **Stage 4: Skills & Operators** | DONE | 6 tests passed | `axiom.skills` | Pi Agent 剧本注册、F1~F3 变异算子 |
| **Stage 5: Tool Gateway** | DONE | 13 tests passed | `axiom.tools` | cURL `-K` 进程隔离、本地测试桩 |
| **Stage 6: Truth Oracle** | DONE | 26 tests passed | `axiom.oracle` | 拒绝分类、语义等价、IDOR 属主核验、安全不变量 |
| **Stage 7-A: Fresh Verifier** | DONE | 3 tests passed | `axiom.verifier.fresh_verifier` | PoC-Only 物理穿越双盲隔离复验器 |
| **Stage 7-B: Gates Tier** | PARTIAL | 探针待回传 | `axiom.gates` | PromotionGate 与 BountyEligibilityGate 待接入 |
| **Stage 8: Reporting** | TODO | 待启动 | `axiom.reporting` | SARIF 2.1.0 与 OpenVEX 战报投影 |

---

## 9. Changed Files
### Added (In Current Turn)
- `python/packages/core/src/axiom/verifier/__init__.py` (复验器包入口导出)
- `python/packages/core/src/axiom/verifier/fresh_verifier.py` (双盲隔离复验核心实现)
- `python/tests/test_fresh_verifier_contract.py` (复验器契约测试，3 项全绿)

### Existing Core Pipeline Files
- `python/packages/core/src/axiom/ast/` (`context.py`, `extractor.py`, `models.py`, `task.py`)
- `python/packages/core/src/axiom/brain/` (`hypothesis.py`, `scope.py`, `threat_model.py`)
- `python/packages/core/src/axiom/evidence/` (`models.py`)
- `python/packages/core/src/axiom/graph/` (`engine.py`, `models.py`)
- `python/packages/core/src/axiom/oracle/` (`denial.py`, `idor.py`, `invariant.py`, `semantic.py`, `transform.py`)
- `python/packages/core/src/axiom/planner/` (`contracts.py`, `engine.py`)
- `python/packages/core/src/axiom/recon/` (`ast_worker.py`, `download.py`, `katana.py`, `risk_engine.py`)
- `python/packages/core/src/axiom/skills/` (`contracts.py`, `operators.py`, `registry.py`)
- `python/packages/core/src/axiom/tools/` (`contracts.py`, `curl_adapter.py`)
- `python/packages/core/src/axiom/triage/` (`dispatcher.py`, `models.py`, `neural_infer.py`)

---

## 10. Current Architecture
```text
[Static Recon: Katana & JS Download]
                 ↓
      [AST Extractor (Tree-sitter)]
                 ↓
  [Dual-Track Triage: ONNX & Rules]
                 ↓
  [Brain & Planning: InfoGain & RoE]
                 ↓
[Skills & Operators: F1~F3 Pure Functions]
                 ↓
   [Tool Gateway: cURL (-K Isolation)]
                 ↓
[Truth Oracle: InvariantEvaluator & IDOR]
                 ↓ (vulnerable / sufficient)
[Stage 7-A: FreshSandboxVerifier (PoC Replay)]  ◄─── [LAST COMPLETED]
                 ↓
[Stage 7-B: PromotionGate & BountyGate]         ◄─── [CURRENT OBJECTIVE]
                 ↓
[Stage 8: ReportProjector (SARIF / OpenVEX)]
```

---

## 11. Architecture Decisions
- **Decision: 生产真理因果时序 (Causal Temporal Sequence)**
  - *Why*: 初步探测发现只能标记为待核验 (`NEEDS_VALIDATION` 且无 `Severity`)；唯有跨越 `FreshSandboxVerifier` 双盲物理重放并证实击穿后，方准由 `PromotionGate` 晋级为正式实锤 (`CONFIRMED`)。
  - *Evidence*: `test_fresh_verifier_contract.py`
  - *Do not revert unless*: 核心形式化验证模型发生根本重构。
- **Decision: 两权分立原则 (Separation of Powers)**
  - *Why*: 技术确权 (`PromotionGate`) 与商业赏金合规 (`BountyEligibilityGate`) 严格解耦。历史重复上报或非实质影响缺陷可被赏金门禁驳回，但技术漏洞本身的确权绝不受污染。
  - *Evidence*: 白皮书两权分立律与 Invar 实战经验。
  - *Do not revert unless*: 出现无需赏金合规审计的纯内部自闭环系统。
- **Decision: 探针律与零猜忌代码迁移 (Zero-Guessing Migration)**
  - *Why*: 在骨架态下严禁脑补实现细节，必须通过 `tools/context/inspect.sh` 抓取原装无压缩源码，防止类签名与枚举对齐发生断裂。
  - *Evidence*: 历史中盲猜 `ThreatModel` 造成 14 项测试连环报错的教训。

---

## 12. Data / API / Type Contracts
- **`PoCSpecification`**:
  ```python
  poc_type: PoCType  # CURL | PYTHON
  method: str
  target_url: str
  headers: Dict[str, str]
  payload_bytes: Optional[bytes]
  expected_status_code: int = 200
  expected_markers: List[str]
  reproducible_curl: str
  ```
- **`FreshVerificationResult`**:
  承载物理新鲜度证明字段：`is_reproduced: bool`, `status_code: Optional[int]`, `raw_bytes: bytes`, `content_hash: str`, `invariant_evaluation: InvariantEvaluation`, `sandbox_id: str`, `session_fingerprint: str`, `credential_epoch: int`。
- **`FindingRecord` 严格 Schema 状态律 (待接入)**:
  - `verdict == Verdict.CONFIRMED`: 必须拥有非空 `severity`, `root_cause`, `evidence_refs`, `trace`，且 `unresolved_blocker is None`；
  - `verdict == Verdict.NEEDS_VALIDATION`: 严禁包含 `severity`，必须记录 `unresolved_blocker`。

---

## 13. Algorithms / Workflow
**Stage 7 物理实证与双门禁确权流**:
```text
Candidate Finding
    ↓
PoC Extraction (headers, method, payload, expected_status)
    ↓
FreshSandboxVerifier (Independent Session, Fresh Sandbox, TLS=True, -K Config)
    ↓
Physical Observation (Raw Bytes Artifact)
    ↓
Invariant Evaluation (Assert SecurityInvariant on Fresh Evidence)
    ↓
If is_reproduced == True:
    PromotionGate (Check 8 Prerequisites -> Promoted to CONFIRMED)
    BountyEligibilityGate (Check 7 Questions -> Novelty, Scope, Impact -> ELIGIBLE)
If is_reproduced == False:
    Retain NEEDS_VALIDATION (Record rationale, Severity=None)
```

---

## 14. Verified Tests
- `python/tests/test_fresh_verifier_contract.py`:
  - `test_01`: 验证全新隔离环境中 cURL 物理重放 PoC 实锤击穿不变量；
  - `test_02`: 验证服务端 403 明确拦截时，双盲复核坚决拒绝判定为突破；
  - `test_03`: 验证目标慢速超时被安全收敛为 inconclusive，绝不误判为实锤。
- 全仓回归：`cd python && uv run pytest` 输出 **`110 passed in 12.58s`**。

---

## 15. Failure / Pitfall Registry
- **Problem**: 盲猜模型类签名导致测试大面积瘫痪。
  - *Symptom*: AttributeError / TypeError 连环报错。
  - *Root Cause*: 违反探针律，在代码压缩骨架态下凭借经验幻想参数名。
  - *Correct Fix*: 强制执行 `tools/context/inspect.sh` 抓取第一手完整源码后再行实现。
  - *Future Prevention*: 严禁在未见真实源码前编写数据模型。
- **Problem**: 降级状态携带严重度导致 Schema 校验爆炸。
  - *Symptom*: `FindingSchemaError: needs_validation finding must not have severity`.
  - *Root Cause*: 初步探测发现过早被赋予了 `Severity.HIGH`。
  - *Correct Fix*: 发现阶段 `severity=None`，独立复验确权后方由门禁赋权。

---

## 16. Do Not Repeat
- ❌ **绝对不要在骨架态下猜测内部实现**；
- ❌ **绝对不要在没有独立物理复验前给漏洞标记 `CONFIRMED`**；
- ❌ **绝对不要在终端中使用多行 `python -c` 复杂命令**；
- ❌ **绝对不要使用系统全局 Python 或 pip**；
- ❌ **绝对不要向用户要求手工创建/复制文件（全部使用非交互式 Bash 脚本）**。

---

## 17. Invariants
- **Truth Oracle Exclusivity**: 漏洞是否成立唯一由形式化逻辑裁决器决定，LLM 绝无定性权；
- **Read-Only Graph**: `ResearchGraph` 仅作为客观物理事实的只读投影，绝不充当第二真理源；
- **OS Credential Isolation**: 发包凭据绝不裸露在 `argv` 中，必须经由 `0600` 临时配置文件注入；
- **Freshness Proof**: 双盲复验必须提供全新会话指纹 (`session_fingerprint`) 与沙箱标记。

---

## 18. Open Issues
- **Issue**: `FindingRecord` 与 `PromotionGate` 尚未在 Axiom 中物理落地。
  - *Impact*: 目前系统能完成双盲物理复验，但尚未形成最终技术确权与商业赏金裁决实体。
  - *Next Verification*: 执行探针命令回传 Invar 源码后，即刻落地。

---

## 19. Environment / Toolchain
- **OS**: Linux Mint 22.3 Cinnamon (x86_64, Kernel: 6.8.0)
- **Python**: 3.12.3 (由 `uv 0.12.21` 统管)
- **Rust**: 1.99.0 (Edition 2024, Resolver 3)
- **Node**: 22.18.0 (pnpm workspace)
- **Local Models**: `models/invar-intent-0.6b-v2` (纯 ONNX 神经推演)

---

## 20. Roadmap
- **Phase 1**: Stage 1 ~ Stage 6 Clean-Room Migration ➔ **[DONE]** (107 tests)
- **Phase 2**: Stage 7-A Fresh Sandbox Verifier ➔ **[DONE]** (110 tests)
- **Phase 3**: Stage 7-B Promotion & Bounty Gates ➔ **[CURRENT]**
- **Phase 4**: Stage 8 Multi-Dimensional Reporting (SARIF / OpenVEX) ➔ **[NEXT]**
- **Phase 5**: Live Target Canary Experiment ➔ **[PENDING]**

---

## 21. Recovery Protocol
新 AI 会话接管后必须依次执行：
1. 阅读本 `HANDOFF.md`；
2. 运行 `cd /home/zhz/Axiom/python && uv run pytest -q` 确认 110 项基线全绿；
3. 检查 `CURRENT OBJECTIVE`（推进 Stage 7-B 门禁体系）；
4. 严格执行 `NEXT SINGLE ACTION`（读取探针输出，编写门禁与测试）；
5. 验证测试全绿后推进下一步，严禁跳步。

---

## 22. AI Collaboration Protocol
- **中文优先**：沟通、解说与架构讨论默认使用中文；
- **专业术语规范**：首次出现遵循“中文 (English)”格式；
- **单步工程动作**：一次交互推进一个原子闭环动作；
- **剪贴板零摩擦**：命令输出端统一挂载 `2>&1 | tee /dev/tty | xclip -sel clip`；
- **零手工原则**：交付物必须为完整非交互式的原子写入脚本。

---

## 23. Security / Sensitive Data Boundary
- 严禁将真实网络访问 Token、企业 Cookie 硬编码入代码或文档；
- 本地测试桩严密限制在回环地址 `127.0.0.1` 随机动态端口；
- 真实外部目标发包必须受制于 `ResearchScope` 白名单与 RoE 规则。

---

## 24. Reproducibility Status
**FULLY REPRODUCIBLE**  
核心接口、算法、环境、依赖和 110 项契约测试均已通过自动化测试 100% 确认并锁死在仓库中。

---

## 25. Handoff Self-Check
- [x] 一个新 AI 是否知道当前到底在做什么？ (Stage 7-B 门禁与发现模型迁移)
- [x] 一个新 AI 是否知道最后一次成功状态？ (110 passed in 12.58s)
- [x] 一个新 AI 是否知道最后修改了哪些文件？ (`axiom.verifier.fresh_verifier`, `test_fresh_verifier_contract.py`)
- [x] 一个新 AI 是否知道为什么这么设计？ (时序因果正确、两权分立、隔离重放)
- [x] 一个新 AI 是否知道哪些行为不能破坏？ (Truth Oracle 独占裁决权、-K 凭据隔离)
- [x] 一个新 AI 是否知道当前唯一下一步？ (执行探针获取 `domain_contracts.py` 中间段并迁移门禁)
- [x] 一个新 AI 是否知道当前阶段不能做什么？ (禁止修改已绿模块，禁止提前做 Stage 8)
- [x] 一个新 AI 是否知道如何运行测试？ (`cd python && uv run pytest`)
- [x] 一个新 AI 是否知道哪些信息尚未确定？ (Invar 中 `domain_contracts.py` 的精确代码实现)
- [x] 一个新 AI 是否能够在源码缺失部分情况下依据文档继续恢复？ (是，因果链与契约已严格锁定)


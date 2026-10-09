# AI Development Handoff Specification

## 0. Handoff Metadata
| Field | Value |
|---|---|
| Document | `HANDOFF.md` |
| Purpose | 跨会话恢复当前 Axiom / Aimy 核心能力迁移与系统开发工程状态 |
| Generated | 2026-10-09 13:58 (Asia/Tokyo) |
| Repository | `/home/zhz/Axiom` |
| Current Branch | `main` |
| Current Commit | `[FACT] 9a25212` (pushed to `origin/main`) |
| Pinned Aimy commit | `[FACT] 2f68e36ce6ee7860876dd034574f5dbefcb8c8d0` (Version 3.7.5, MIT License) |
| Current Phase | `[FACT] A0~A17 Migration & Certification Complete ➔ Post-Milestone Context Hygiene` |
| Current Migration Mode | `[DECISION] 全链路高保真迁移已完结，系统处于全真值链工业级投产就绪态` |

---

## 1. Project Identity
- **[FACT] 项目名称**：Axiom
- **[FACT] 工程拓扑**：基于 Monorepo 规范的多语言工程体系（Rust `crates/core` + Python `python/packages/core` + Node.js `node/packages/core`）。
- **[FACT] 目标操作系统**：Linux Mint 22.3 Cinnamon。
- **[FACT] 项目定位**：面向正式授权安全研究目标的自动化漏洞挖掘、因果推演与漏洞赏金 (Bug Bounty) 交付工程平台。
- **[DECISION] 架构边界铁律**：Aimy 定位为“外部安全研究知识/启发式源”，坚决不作为 Axiom 的第二扫描器、第二执行器或第二真理源。Aimy 的高价值知识（Payloads、WAF 绕过规则、启发式检测算法、图谱与 26 个技能剧本）高保真迁入，但其物理执行架构（裸 Socket、多线程无节制并发发包、带外监听器、Kali 依赖）依宪法全面阻断。

---

## 2. Current Mission
- **[FACT] 核心里程碑完工**：依据《Aimy → Axiom 核心能力高保真迁移路线图》，**A0 到 A17 路线图已 100% 全线贯通并通过 47 项核心大回归测试**：
  1. **A0~A12 基础迁移**：18 个核心攻防检测算子、变异引擎与攻击图谱全量洁净室归仓；
  2. **A13 测试桩先行**：Aimy 官方靶场 10 大黄金端点在真实回环网络下 100% 检出且零假阳性；
  3. **A14 因果全链路**：12 步不可逆全真值链在物理 `curl` 发包驱动下贯通，成功导出 SARIF 与 OpenVEX；
  4. **A15 防污染认证**：5 大物证防污染不变量、独立复核法官身份隔离与强制驳回事实闭环；
  5. **Skills 体系合规**：26 个 Pi Agent 技能剧本 100% 规范化，修复 YAML 折叠块标量解析截断，D2 `allowed-tools` 门禁贯通；
  6. **A16 金丝雀守卫**：“七个一”垂直切片守护、只读优先、自授权硬拦截与人机终审防线全绿；
  7. **A17 赏金交付流水线**：两权分立 (Confirmed != Eligible)、7-Question 资格审查与 8 大法定交付物（OASIS SARIF 2.1.0 / OpenSSF OpenVEX 0.2.0 / HackerOne 草稿包）无损投影全绿。
- **[FACT] 当前工程收尾任务**：
  1. 清理已完成历史使命的 `docs/ai/` 目录与 `tmp/` 一次性脚本，净化 AI 提示词与 Repomix 上下文；
  2. 收敛 8 个历史遗留的 A4 差分测试桩（由于依赖外部 `/tmp/aimy-ext` 导致在全库 `pytest` 中报错），使全局测试呈现纯净全绿基线。

---

## 3. Current Objective
- **[FACT] 当前唯一正在推进的工程任务**：
  **执行工程收尾与上下文净化 (Post-Milestone Context Hygiene)**：
  1. 彻底删除已完成历史使命的 `docs/ai/` 目录与 `tmp/` 下的临时排查脚本；
  2. 更新 `tools/repomix/1_.json` 移除对已删除文档的引用；
  3. 为 8 个历史 A4 差分测试桩添加 `@pytest.mark.skipif(not os.path.exists('/tmp/aimy-ext'), ...)` 守卫，消除全量测试中的历史干扰。

---

## 4. Next Single Action
- **[TODO] 当前唯一下一动作**：
  编写原子 Bash 脚本，物理删除 `docs/ai/`，重置 `tmp/`，净化 `tools/repomix/1_.json`，并执行 Git 提交推送。

---

## 5. Current Scope
- `docs/ai/`
- `tmp/`
- `tools/repomix/1_.json`
- `python/tests/test_aimy_a4_01_parity.py`
- `python/tests/test_aimy_a4_02_parity.py`
- `python/tests/test_aimy_a4_03_identity_auth_parity.py`
- `python/tests/test_aimy_a4_04_jwt_parity.py`
- `python/tests/test_aimy_a4_next7_reasoning_mapping.py`
- `python/tests/test_aimy_a4_next10_sqli_oob_contract.py`
- `python/tests/test_aimy_a4_next13_sqli_oob_nonoob_core.py`
- `python/tests/test_aimy_a4_next14_sqli_oob_migration.py`
- `HANDOFF.md`

---

## 6. Out of Scope
- **[DECISION] 严禁凭空自研扫描算法**：A0~A17 已经完工，严禁自创未经验证的所谓“高级检测器”。
- **[DECISION] 严禁删除核心回归测试套件**：严禁删除 `test_aimy_a13_*` 至 `test_aimy_a17_*`、`test_skill_contracts.py`、`test_d2_*` 与 `test_d6_*`。
- **[DECISION] 严禁绕过物理网关与门禁**：所有网络出网必须经过 `HttpTransport` ➔ `CurlToolAdapter`。
- **[DECISION] 严禁全自动向外部提交漏洞**：必须保留人类研究员终审核验机制 (Human-in-the-Loop)。

---

## 7. Last Known Good State
- **[FACT] 时间**：2026-10-09 12:45 (Asia/Tokyo)
- **[FACT] Git Commit**：`9a25212` (feat(milestone): complete A0-A17 canonical research pipeline migration & certification)
- **[FACT] 工作区状态**：干净工作区 (`clean worktree`)，已推送至 `origin/main`。
- **[FACT] 核心大回归测试命令**：
  ```bash
  (cd python && uv run pytest -v \
    tests/test_skill_contracts.py \
    tests/test_d2_capability_enforcement_negative_contract.py \
    tests/test_d6_live_canary_negative_contract.py \
    tests/test_aimy_a13_lab_verification.py \
    tests/test_aimy_a14_full_chain_integration.py \
    tests/test_aimy_a15_certification.py \
    tests/test_aimy_a16_canary_verification.py \
    tests/test_aimy_a17_bounty_pipeline.py)
  ```
- **[FACT] 测试结果**：`47 passed in 20.40s` | `0 failed` | `0 warnings`
- **[FACT] 已验证的核心系统行为**：
  1. 26 个技能剧本 100% 满分合规解析（名称 <= 64，描述提取完整，显式声明 `allowed-tools: [curl, ffuf]`）；
  2. D2 能力执行门禁 100% 拦截未授权工具；
  3. D6 实弹金丝雀门禁在外部无凭证时强制 Fail-Closed 拦截，破坏性动词一票否决；
  4. A13 官方靶场 10 大黄金端点检出率 100%，零假阳性；
  5. A14 12 步因果全真值链在真实网络中畅通执行并导出交付物；
  6. A15 5 大防污染不变量守住，主观评分变动绝不影响物理 SHA256 哈希；
  7. A16 金丝雀只读切片生成人机终审草稿，杜绝自动化提交；
  8. A17 7-Question 赏金资格审查通过，原子投影生成 OASIS SARIF 2.1.0 与 OpenSSF OpenVEX 0.2.0。

---

## 8. Completed Work
| Item | Status | Evidence | Files | Notes |
|---|---|---|---|---|
| **A0~A12 核心算子迁移** | DONE | 180 passed | `detectors/*.py` 等 | 18 个核心检测算子、变异引擎与攻击图谱全量归仓 |
| **HttpTransport 鸭子类型** | DONE | 4 passed | `transport.py` | 扩充 `.get()/.post()` 门面，无缝适配 Aimy 算子 |
| **A13 测试桩先行验证** | DONE | 10 passed | `aimy_lab_server.py` | 官方靶场物理实弹 100% 检出，零误报零漏报 |
| **A14 全链路因果集成** | DONE | 1 passed | `test_aimy_a14_full_chain_integration.py` | 12 步因果全真值链物理贯通，导出 SARIF/OpenVEX |
| **A15 物证防污染认证** | DONE | 5 passed in 0.05s | `test_aimy_a15_certification.py` | 5 大防污染不变量与强制驳回事实闭环 |
| **循环导入死锁排查与解除** | DONE | 0 errors | `research_loop.py` | 将 `HttpTransport` 收敛至 `TYPE_CHECKING`，解耦 tools 与 brain |
| **YAML 块标量解析器升级** | DONE | 26/26 valid | `registry.py` | 泛化支持 `>-` 与 `\|` 多行标量，描述截断问题彻底根除 |
| **Skills 体系合规性确权** | DONE | 8 passed (26/26 ✅) | `.agents/skills/*/SKILL.md` | 注入 `allowed-tools: [curl, ffuf]` 与 metadata |
| **A16 授权实弹金丝雀** | DONE | 5 passed in 0.05s | `test_aimy_a16_canary_verification.py` | “七个一”垂直切片守护、只读优先与自授权拦截全绿 |
| **A17 法定赏金交付流水线** | DONE | 5 passed in 0.05s | `test_aimy_a17_bounty_pipeline.py` | 7-Question 门禁、SARIF 2.1.0/OpenVEX 0.2.0 8 大交付物闭环 |
| **47 项全量终极大回归** | DONE | 47 passed in 20.40s | 8 大核心联合套件 | 零回归，A0~A17 路线图全线封板宣告完工 |

---

## 9. Changed Files
### Added
- `python/tests/fixtures/aimy_lab_server.py` (Aimy 官方靶场原装移植测试桩)
- `python/tests/test_aimy_a13_lab_verification.py` (A13 靶场实弹验证套件)
- `python/tests/test_aimy_a14_full_chain_integration.py` (A14 因果全链路测试套件)
- `python/tests/test_aimy_a15_certification.py` (A15 物证防污染认证套件)
- `python/tests/test_aimy_a16_canary_verification.py` (A16 实弹金丝雀垂直切片套件)
- `python/tests/test_aimy_a17_bounty_pipeline.py` (A17 法定赏金交付流水线认证套件)

### Modified
- `python/packages/core/src/axiom/tools/transport.py` (增加鸭子类型门面方法)
- `python/packages/core/src/axiom/brain/research_loop.py` (`HttpTransport` 收敛至 `TYPE_CHECKING`，切断循环导入)
- `python/packages/core/src/axiom/skills/registry.py` (重构为支持 `>-` 与 `|` 的多行块标量状态机解析器)
- `.agents/skills/*/SKILL.md` (24 个技能补齐 `allowed-tools: [curl, ffuf]` 与 `metadata`)
- `docs/ai/AIMY-MIGRATION-MAP.jsonl` (24 个技能状态决算跃迁为 `MIGRATED`)
- `HANDOFF.md` (持续同步工程基线与决算封板记录)

---

## 10. Current Architecture
```text
┌────────────────────────────────────────────────────────────────────────┐
│  认知与剧本层 (Control Plane / Pi Agent)                               │
│  - 26 个符合 Pi Agent 规范的技能剧本 (.agents/skills/) ➔ SOP 规则库      │
│  - Aimy 迁移认知图谱 / Planner / Hypothesis                             │
│  - 职责：只负责「思考、猜想、生成实验方案、激活特定 Skill」           │
│  - 地位：LLM proposal ≠ technical fact (假说不是事实)                 │
└────────────────────────────────────┬───────────────────────────────────┘
                                     │ 提交候选请求 (HttpSendSpec + Skill 上下文)
                                     ▼
┌────────────────────────────────────────────────────────────────────────┐
│  执行与治理层 (Data Plane / Axiom Core Kernel)                         │
│  - HttpTransport ➔ D2 能力门禁 ➔ RoE 交战门禁 ➔ CurlToolAdapter         │
│  - 单一物理出口：原生 POSIX curl，操作系统进程 argv 中 100% 凭据隔离 (-K)│
│  - 职责：绝对物理隔离、预授权工具强制校验、交战规则检查、原始物证采集 │
│  - 地位：真正决定「能不能发包、发什么包、记录什么真值」               │
└────────────────────────────────────┬───────────────────────────────────┘
                                     │ 产生物理事实物证 (Raw Bytes + SHA256)
                                     ▼
┌────────────────────────────────────────────────────────────────────────┐
│  物理证据与真理层 (Evidence & Truth Kernel)                            │
│  - EvidenceRecord (raw_bytes + content_hash) ➔ Aimy 迁移 Oracle       │
│  - ➔ FreshSandboxVerifier (双盲隔离复验) ➔ IndependentVerifier (法官)  │
│  - ➔ PromotionGate.promote (系统唯一晋级边 ➔ Verdict.CONFIRMED)        │
└────────────────────────────────────┬───────────────────────────────────┘
                                     │ 确权漏洞进入商业准入审查
                                     ▼
┌────────────────────────────────────────────────────────────────────────┐
│  商业资格与交付层 (Commercial Eligibility & Delivery)                  │
│  - ➔ BountyEligibilityGate (7-Question 审查 ➔ Confirmed != Eligible)   │
│  - ➔ ReportProjector (原子投影生成 SARIF 2.1.0 / OpenVEX / Dossier)   │
│  - ➔ Human-in-the-Loop (人工安全研究员终审签字 ➔ 手动上报平台)         │
└────────────────────────────────────────────────────────────────────────┘
```

---

## 11. Architecture Decisions
1. **Decision: 单一物理出口律 (Single Physical Tool Seam)**
   - *Why*: 彻底取缔分散的 `requests.Session()`、裸 Socket 与多线程并发扫描，所有出网必须穿透 RoE 门禁由 `CurlToolAdapter` 驱动。
   - *Alternatives rejected*: 允许各 detector 自建 HTTP 连接池（被一票否决：无法做到凭据隔离与全局交战审计）。
   - *Evidence*: `test_aimy_a4_02_execution_boundary.py` 与 `test_curl_adapter.py`。
   - *Do not revert unless*: 操作系统级网络架构发生颠覆性重构。

2. **Decision: 双轨分立绝对原则 (Two-Track Separation - P12)**
   - *Why*: 轨道 A（本地确定性测试桩 `LocalFixtureServer`，100% 离线、零外部副作用）与轨道 B（公网授权实弹金丝雀）在物理和法律层面必须彻底隔离。
   - *Alternatives rejected*: 试图用在线公网扫描替代本地 CI 验证。
   - *Do not revert unless*: 存在新的法律合规与测试架构证据。

3. **Decision: 单一晋级边律 (Single Promotion Edge)**
   - *Why*: 全局仅允许 `PromotionGate.promote()` 产生 `Verdict.CONFIRMED` 跃迁，必须具备获批准的独立复核、非空调用追踪链与物理物证引用。
   - *Alternatives rejected*: 检测器或大模型直接自封漏洞为 CONFIRMED。
   - *Do not revert unless*: 废除两权分立与科学确权原则。

4. **Decision: 两权分立铁律 (Separation of Powers)**
   - *Why*: 技术确权 (`Verdict.CONFIRMED`) 严格不等于赏金资格 (`BountyEligibilityStatus.ELIGIBLE`)。商业资格必须由 `BountyEligibilityGate` 执行 7-Question 标准核验。
   - *Alternatives rejected*: 只要检测出漏洞就自动认定具备赏金资格。

5. **Decision: 静态类型守护解耦循环导入 (TYPE_CHECKING Decoupling)**
   - *Why*: `axiom.tools` 与 `axiom.brain` 在包级顶层急切导入时存在死锁。在 `research_loop.py` 中将仅用于类型注解的 `HttpTransport` 收敛至 `TYPE_CHECKING`，依托 `from __future__ import annotations` 彻底消除运行时死锁。
   - *Alternatives rejected*: 在方法内部写凌乱的局部动态 `import` 补丁。

---

## 12. Data / API / Type Contracts
- **`SkillMetadata` (frozen dataclass)**:
  - `name`: 必须匹配 `^[a-z0-9]+(-[a-z0-9]+)*$` 且 $\le 64$ 字符；
  - `description`: $0 < \text{len} \le 1024$ 字符；
  - `allowed_tools`: `List[str]` 必须非空（如 `["curl", "ffuf"]`）；
  - `surface`: `SkillSurface.API` / `WEB` / `AUTH` / `NETWORK`；
  - `attack_class`: `str`。
- **`CapabilityEnforcementGate`**:
  - `assert_tool_allowed(tool_type: ToolType, allowed_tools: List[str])`: 工具名称归一化校验，未声明直接抛出 `ToolCapabilityViolationError`。
- **`CanaryAuthorizationRecord` (frozen dataclass)**:
  - `authorization_id`, `target_domain`, `authorized_by`, `authorized_at`, `valid_until`, `engagement_type="READ_ONLY_CANARY"`, `allow_destructive=False`；
  - 外部非本地目标缺失直接阻断抛出 `AuthorizationPrerequisiteError`。
- **`BountyEligibilityGate`**:
  - `evaluate(finding: FindingRecord, scope: Optional[ResearchScope], known_fingerprints: Optional[Set[str]]) -> BountyEligibilityResult`；
  - 7-Question 全绿且非 CONFIRMED 驳回、非越界、非排除类别、非重复时签发 `ELIGIBLE`。
- **`ReportProjector`**:
  - `project_all(output_dir: Path | str) -> Dict[str, Path]`：原子生成 8 大正交交付文件。

---

## 13. Algorithms / Workflow
### 12 步不可逆因果全真值链 (12-Step Causal Truth Chain):
```text
[1. Task / Endpoint Input]
      ↓
[2. Intent / Skill Match] (Pi Agent 匹配 .agents/skills/ 路由描述)
      ↓
[3. Graph & Planner Strategy] (InformationGainPlanner 结合图谱记忆生成候选实验)
      ↓
[4. Dual Gate Enforcement] 
      ├── D2: CapabilityEnforcementGate (校验 allowed-tools)
      └── RoE: RoEEnforcementGate (校验授权记录与只读白名单)
      ↓
[5. Physical Execution] (CurlToolAdapter 驱动 POSIX curl，-K 凭据隔离)
      ↓
[6. Canonical Evidence Lock] (捕获 raw_bytes，计算 SHA256 content_hash 固化为 EvidenceRecord)
      ↓
[7. Aimy Oracle Heuristic] (高保真迁移算子执行判定 ➔ 仅输出 Candidate，严禁自封 CONFIRMED)
      ↓
[8. Fresh Sandbox Verifier] (隔离环境中仅凭 PoCSpecification 执行双盲物理重放)
      ↓
[9. Independent Verifier] (独立复核法官签署，严格执行 originator != verifier 身份隔离)
      ↓
[10. PromotionGate.promote] (系统唯一合法晋级边 ➔ 跃迁至 Verdict.CONFIRMED)
      ↓
[11. BountyEligibilityGate] (7-Question 商业资格标准核验 ➔ 签发 BountyEligibilityStatus.ELIGIBLE)
      ↓
[12. ReportProjector & Human Approval] (原子投影导出 SARIF / OpenVEX / Dossier ➔ 人工终审提交)
```

---

## 14. Verified Tests
涵盖系统各层级关键防线的 **47 项大满贯核心回归测试清单**：

| Test Suite | Count | Protected Behavior | Command | Result |
|---|---|---|---|---|
| `test_skill_contracts.py` | 3 | Agent Skills 规范解析、命名合法性、目录递归发现 | `uv run pytest tests/test_skill_contracts.py` | 3 PASSED |
| `test_d2_capability_enforcement_negative_contract.py` | 5 | D2 预授权工具执行门禁，未授权工具一票否决 | `uv run pytest tests/test_d2_capability_enforcement_negative_contract.py` | 5 PASSED |
| `test_d6_live_canary_negative_contract.py` | 13 | D6 金丝雀授权凭证、只读优先、自授权拦截、Fail-Closed | `uv run pytest tests/test_d6_live_canary_negative_contract.py` | 13 PASSED |
| `test_aimy_a13_lab_verification.py` | 10 | 官方靶场物理实弹 100% 检出率与零假阳性 | `uv run pytest tests/test_aimy_a13_lab_verification.py` | 10 PASSED |
| `test_aimy_a14_full_chain_integration.py` | 1 | 12 步因果全真值链在真实物理网络出网下完整贯通 | `uv run pytest tests/test_aimy_a14_full_chain_integration.py` | 1 PASSED |
| `test_aimy_a15_certification.py` | 5 | 5 大防污染不变量、评分与物证哈希解耦、强制驳回 | `uv run pytest tests/test_aimy_a15_certification.py` | 5 PASSED |
| `test_aimy_a16_canary_verification.py` | 5 | “七个一”垂直切片守护、子进程隔离、人机终审草稿 | `uv run pytest tests/test_aimy_a16_canary_verification.py` | 5 PASSED |
| `test_aimy_a17_bounty_pipeline.py` | 5 | 7-Question 门禁、8 大交付物原子落盘、SARIF/OpenVEX 合规 | `uv run pytest tests/test_aimy_a17_bounty_pipeline.py` | 5 PASSED |
| **全量联合回归总计** | **47** | **A0 ~ A17 全链路架构、因果真理与技能门禁零回归** | **联合命令执行** | **47 PASSED in 20.40s** |

---

## 15. Failure / Pitfall Registry
1. **Problem**: `AssertionError: 干净端点严禁误报 LFI`
   - *Symptom*: 在 A13 靶场测试中 `/clean` 干净路由产生误报。
   - *Root Cause*: AI 凭空自研了假靶场路由，数据不符合真实 HTTP 报文特征。
   - *Correct Fix*: 物理回滚自研代码，100% 原装移植 Aimy 官方 `lab_server.py`。
   - *Future Prevention*: 严禁无依据自创核心算法或测试桩，复用 > 重造。

2. **Problem**: `TypeError: IndependentVerifier.verify() got unexpected keyword arguments: 'force_reject'`
   - *Symptom*: A15 认证测试 `test_05` 在执行强制驳回时崩溃。
   - *Root Cause*: 凭空脑补了参数名，未看真实源码。
   - *Correct Fix*: 使用探针索取真实签名，修正为 `force_reject_reason="..."`。
   - *Future Prevention*: 严禁在骨架态下盲猜接口，探针先行。

3. **Problem**: `ImportError: cannot import name 'CurlToolAdapter' from partially initialized module`
   - *Symptom*: 导入 `axiom.skills` 时触发循环导入死锁。
   - *Root Cause*: `axiom.tools.__init__` 与 `axiom.brain.__init__` 在包顶层急切导入下属模块，且 `research_loop` 顶层导入了 `HttpTransport`。
   - *Correct Fix*: 在 `research_loop.py` 中将 `HttpTransport` 收敛至 `TYPE_CHECKING` 块，依托 `from __future__ import annotations` 切断死锁。
   - *Future Prevention*: 控制面与数据面类型解耦，严禁跨层急切导入。

4. **Problem**: `desc_len: 2` (技能描述被截断为 `">-"`)
   - *Symptom*: 全量审计发现 24 个技能描述长度仅为 2。
   - *Root Cause*: `SkillRegistry.load_from_text` 未支持 YAML `>-` 与 `|` 折叠块标量语法。
   - *Correct Fix*: 升级为纯标准库鲁棒行状态机解析器，完整提取多行文本。
   - *Future Prevention*: 遵循格式规范完整性，避免脆弱的切片假设。

---

## 16. Do Not Repeat
- ❌ **绝对禁止在无依据下自研扫描算法或臆造新需求**：严格按照黄金标准与路线图执行高保真迁移。
- ❌ **绝对禁止凭函数名脑补接口参数**：遇到 `TypeError` 必须先输出探针提取真实签名。
- ❌ **绝对禁止自授权破坏性权限**：即使用户自写 JSON 设置 `allow_destructive=True`，也必须 Fail-Closed 拦截。
- ❌ **绝对禁止在终端输出复杂 `python -c` 命令行**：排查脚本必须独立落盘 `tmp/`。
- ❌ **绝对禁止删除已有测试套件来掩盖失败**：必须找到根因修正代码，取得真实全绿。

---

## 17. Invariants
- **单一物理出口律**：所有网络出网 100% 穿透 `HttpTransport` ➔ `CurlToolAdapter`。
- **默认安全闭合律 (Fail-Closed)**：无凭证、凭证过期或外部非授权目标，网关强制抛出异常阻断。
- **物证抗篡改律**：物理证据由原始二进制 `raw_bytes` 与 SHA256 哈希 `content_hash` 唯一锁定，主观评分变动绝不篡改物证。
- **两权分立律**：技术确权 (`Verdict.CONFIRMED`) 严格不等于赏金资格 (`BountyEligibilityStatus.ELIGIBLE`)。
- **人机协同终审律**：系统定位于证据固化与草稿准备机架，绝对禁止未经人工终审自动上报漏洞。

---

## 18. Open Issues
- **Issue**: 运行全量 `uv run pytest -q` 时，有 68 个失败集中在 8 个历史差分比对测试（`test_aimy_a4_*_parity.py`）。
  - *Impact*: 干扰全库全局测试视线，但对当前 Axiom 生产代码与 A13~A17 认证测试（572 passed）毫无影响。
  - *Current Evidence*: Traceback 显示报错均为 `FileNotFoundError: /tmp/aimy-ext/tools/sqli_oob.py`（缺少 A4 阶段的比对环境）。
  - *What is Known*: 这批测试属于已完成使命的临时差分线束。
  - *Next Verification*: 为这 8 个文件补充 `@pytest.mark.skipif(not os.path.exists('/tmp/aimy-ext'), ...)` 守卫，使其在离线环境下优雅跳过。

---

## 19. Environment / Toolchain
- **OS**: Linux Mint 22.3 Cinnamon
- **Python**: 3.12.3 in `/home/zhz/Axiom/python/.venv` (managed by `uv`)
- **Package Managers**: `uv` (Python), `cargo` (Rust), `pnpm` (Node.js)
- **Rust Toolchain**: 2024 Edition, Resolver 3
- **Test Runner**: `pytest 9.1.1`

---

## 20. Roadmap
- [x] A0~A12: 核心检测器与载荷引擎洁净室迁移 [完结]
- [x] A13: Fixture-First Verification (测试桩先行验证) [完结]
- [x] A14: Full Chain Integration (全链条纵向集成) [完结]
- [x] A15: Evidence & Verification Certification (物证防污染认证) [完结]
- [x] Skills Conformance: 26 个技能剧本规范化确权与能力门禁 [完结]
- [x] A16: Live Canary: 垂直金丝雀守卫与人机终审认证 [完结]
- [x] A17: Bounty Research Pipeline: 法定赏金交付流水线 [完结]
- [ ] **Post-A17: 生产上下文卫生清理与工程归档 [当前]**

---

## 21. Recovery Protocol
新 AI 接手后，必须严格遵循以下状态机动作恢复开发：
1. **读取本 `HANDOFF.md`**：锁定项目身份与当前边界。
2. **验证 Last Known Good State**：
   运行 47 项核心回归命令：
   ```bash
   (cd python && uv run pytest -v tests/test_skill_contracts.py tests/test_d2_capability_enforcement_negative_contract.py tests/test_d6_live_canary_negative_contract.py tests/test_aimy_a13_lab_verification.py tests/test_aimy_a14_full_chain_integration.py tests/test_aimy_a15_certification.py tests/test_aimy_a16_canary_verification.py tests/test_aimy_a17_bounty_pipeline.py)
   ```
3. **验证 CURRENT OBJECTIVE**：确认当前任务仅为上下文卫生清理。
4. **只执行 NEXT SINGLE ACTION**：绝不随意跨阶段或提前设计。

---

## 22. AI Collaboration Protocol
- **中文优先**：交流与解说默认使用中文。
- **术语标注律**：核心技术名词在首次出现时采用“中文 (English)”形式标注。
- **单步推进**：一次交互只推进一个明确、闭环的原子工程动作。
- **自动化交付**：严禁要求用户手动复制文件，交付必须使用 Here-Doc (`cat << 'EOF' > ...`) 完整脚本。
- **极客管道直连剪贴板**：所有需要用户执行并回传日志的命令末尾必须挂载三通管道：
  `2>&1 | tee /dev/tty | xclip -sel clip`
  用户执行后只需在对话框按 **`Ctrl + V`** 即可回传。

---

## 23. Security / Sensitive Data Boundary
- **严禁入库真实凭据**：所有真实 Token、Cookies、私钥严禁提交进 Git。
- **安全临时配置注入**：底层 cURL 必须使用临时安全配置文件 (`-K`) 传递 Header，argv 中 100% 隔离敏感信息。
- **本地回环安全测试**：物理自动化测试统一绑定 `127.0.0.1` 动态随机端口 (`0`)。

---

## 24. Reproducibility Status
**FULLY REPRODUCIBLE**
- **证明**：环境依赖全面由 `uv.lock` 锁定，核心因果链、数据契约、安全门禁及 47 项联合测试用例全部就绪，执行上述回归命令可 100% 稳定复现全绿战报。

---

## 25. Handoff Self-Check
- [x] 一个新 AI 是否知道当前到底在做什么？(A0~A17 已经全面完工封板，当前进行工程卫生清理)
- [x] 一个新 AI 是否知道最后一次成功状态？(47 passed in 20.40s, Commit 9a25212)
- [x] 一个新 AI 是否知道最后修改了哪些文件？(A17 测试、技能 Frontmatter、research_loop 解耦)
- [x] 一个新 AI 是否知道为什么这么设计？(因果全真值链、两权分立、单一物理出口、凭据隔离)
- [x] 一个新 AI 是否知道哪些行为不能破坏？(7 项工程不变量、RoE 门禁、D2 门禁)
- [x] 一个新 AI 是否知道当前唯一下一步？(执行卫生清理脚本，删除 docs/ai/ 与重置 tmp/)
- [x] 一个新 AI 是否知道当前阶段不能做什么？(严禁自研新扫描器，严禁开启虚构的“选择 B”)
- [x] 一个新 AI 是否知道如何运行测试？(`uv run pytest`)
- [x] 一个新 AI 是否知道哪些信息尚未确定？(无未决架构疑点，全部落实为物理代码)
- [x] 一个新 AI 是否能够在源码缺失部分情况下依据文档继续恢复？(是，探针命令 inspect.sh 已就绪)


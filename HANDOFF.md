# AI Development Handoff Specification

> **Document purpose**
> This file is the canonical engineering state snapshot for Axiom.
> It enables any newly assigned AI system to fully reconstruct the project's factual state,
> invariants, contracts, and next action without guesswork, redesign, or drift.
> State model markers: `[FACT] / [DECISION] / [DERIVED] / [ASSUMPTION] / [UNKNOWN] / [TODO]`.

---

## 0. Handoff Metadata

| Item | Value | Level | Evidence / Notes |
|---|---|---|---|
| Project Name | Axiom | `[FACT]` | Repository root identifier |
| Project Identity | Security Research Capability Platform for Pi Agent | `[DECISION]` | AD-01 (D1) FROZEN |
| Architecture Status | D1–D7 Canonical Decisions Register FROZEN | `[DECISION]` | `docs/ai/AXIOM-ARCHITECTURE-DECISIONS.md` |
| Roadmap Status | Phases 0–7 Execution Core Complete (All Exit Gates Certified) | `[FACT]` | Verified via automated test suites |
| Current State | **MVP_PREFLIGHT_CERTIFIED / READY_FOR_AUTHORIZED_CANARY** | `[FACT]` | Full monorepo final acceptance sweep certified green |
| Last Known Good Baseline | Python: 254 passed (16.39s); Rust: 14 passed (0.08s); Node: 1 passed (0.59ms); Ruff: 0 errors | `[FACT]` | 100% offline regression green |
| Primary Product Shape | Pure Headless CLI & Process-Oriented Framework | `[DECISION]` | Zero GUI / Web noise (ADR-004) |
| Snapshot Timestamp | 2026-10-06T22:44:58+08:00 | `[FACT]` | Clean-room certified state snapshot (D6 live-canary authorization hardening cycle) |

---

## 1. Project Identity

Axiom 是专属于本地 **Pi Agent** 的确定性安全研究与漏洞确权机架 (Deterministic Cognitive OS / Security Research Capability Platform)。
- **核心定位**：Pi 拥有通用推理、规划与意图；Axiom 拥有底层受控物理执行与不可篡改证据固化能力；人类专家拥有独占的最终提交批准权。
- **哲学基石**：不相信大模型的猜忌，不依赖脆弱的正则。唯有套接字原始二进制字节 (`raw_bytes`) 击穿安全不变量 (`Security Invariants`)，方可确立为客观技术事实。
- **产品形态**：100% 极客无头 CLI 架构，坚决剔除任何前端或桌面 UI（Tauri / React）杂音。

---

## 2. Current Mission

完成全工作区跨语言最终验收 (Full Monorepo Final Release Acceptance)，锁定 `v0.1.0-mvp` 交付基线，验证全三语言工作区（Rust `crates/*` + Python `python/*` + Node.js `node/*`）的自洽性与一致性。

---

## 3. Current Objective

执行工作区多语言协同验收指令，验证 Node.js 扩展基准、Rust 监督器编排与 Python 核心算法引擎的协同稳定，固化发布版本摘要。

---

## 4. Next Single Action

`[DONE]` → **`[TODO]`**
> **Unique Next Action: Plan the first authorized live canary slice.**
> Full monorepo multi-language release acceptance sweep already certified green (Rust 14/14, Node 1/1, Python 254/254, Ruff 0 errors). The MVP preflight baseline is locked and fail-closed live authorization is certified. The next single action is to design and scope the first authorized external live-canary slice (legal authorization record + read-only `GET`/`HEAD` only, `allow_destructive=False`), per AD-07.

---

## 5. Current Scope

- **工程层级**：Monorepo 工作区根目录集成与发布验收。
- **涉及模块**：
  - `crates/core`（Rust 监督器与 IPC 编排）
  - `python/packages/core`（Python 核心算法、网关、图谱、门禁与交付投影）
  - `node/packages/core`（Node.js Agent 适配桩契约）
- **核心契约**：跨语言 Stdio IPC、8 大正交交付产物、12 步因果全真值链。

---

## 6. Out of Scope

- ❌ 严禁向外部未授权互联网目标发起无书面凭据的网络发包（严禁破坏实弹金丝雀法定授权前置红线）；
- ❌ 严禁引入任何 GUI、Web 界面或图形化组件；
- ❌ 严禁随意重构既有的目录三界律边界；
- ❌ 严禁回退已建立的 8 大阶段安全不变量。

---

## 7. Last Known Good State

```text
[Verification Baseline Snapshot]
  ├─ Python uv workspace:  uv run pytest -q ➔ 254 passed in 16.39s (0 failed, 0 skipped)
  ├─ Python Ruff linter:   uv run ruff check packages tests scripts ➔ All checks passed! (0 errors, 0 warnings)
  ├─ Rust cargo workspace: cargo test --workspace ➔ 14 passed in 0.08s (0 failed)
  ├─ Node pnpm workspace:  pnpm --dir node test ➔ core package exports marker constant (1/1 passed)
  └─ Working tree status:  Clean / Hermetic configuration locked
```

---

## 8. Completed Work (Phases 0–7 Roadmap Matrix)

| Phase | Objective | Status | Evidence & Protected Behavior | Files / Modules |
|---|---|:---:|---|---|
| **Phase 0** | P0 Conformance Closure | `DONE` | 消除 D5 第二物理路径与 D6 时序倒置；`PromotionGate.promote()` 成为 `CONFIRMED` 唯一来源；AST 审计证明 0 违规出网 | `axiom.recon.download`<br>`axiom.gates.verification` |
| **Phase 1** | D2 Capability Enforcement | `DONE` | 将 `allowed-tools` 转化为 `CapabilityEnforcementGate`；在 `HttpTransport` 与 `CurlToolAdapter` 强制实行 Fail-Closed 门禁 | `axiom.tools.contracts`<br>`axiom.tools.transport`<br>`axiom.tools.curl_adapter` |
| **Phase 2** | D3 Research Boundary | `DONE` | 证明图谱投影纯度（阻断空物证与空哈希注入）；`InformationGainPlanner` 物理剔除增益归零的死循环假说；`max_turns=0` 确定性截断 | `axiom.graph.engine`<br>`axiom.planner.engine`<br>`axiom.brain.research_loop` |
| **Phase 3** | D4 Cross-Language IPC | `DONE` | 冻结 7 字段强类型 `ResearchTask` 契约，废除静默兜底；Rust 监督器结构化解析 Worker 错误回传；端到端 Stdio 互通 | `crates/core/src/orchestrator.rs`<br>`axiom.recon.research_adapter`<br>`axiom.recon.research_worker` |
| **Phase 4** | Track A Vertical MVP | `DONE` | 在 `LocalFixtureServer` 本地端口上端到端打通 12 步不可逆因果全真值链，彻底淘汰测试桩手工伪造直接赋权漏洞 | `tests/test_benchmark_track_a_e2e.py`<br>`axiom.verifier.fresh_verifier`<br>`axiom.gates.bounty_eligibility` |
| **Phase 5** | Delivery Projection | `DONE` | 证明只读双零纯度；实现 OpenSSF OpenVEX 0.2.0 与 OASIS SARIF 2.1.0 标准导出；交付清单升阶为 8 大正交产物 | `axiom.reporting.projector`<br>`axiom.reporting.knowledge`<br>`axiom.reporting.models` |
| **Phase 6** | Track B Live Canary | `DONE` | 确立 `CanaryAuthorizationRecord` 法定外部授权前置拦截；确立 `allow_destructive=False` 只读优先策略，物理阻断未授权 `DELETE` | `axiom.brain.scope`<br>`tests/test_d6_live_canary_negative_contract.py` |
| **Phase 7** | Production Hardening | `DONE` | 纠正将 429 限流与网络断流误判为防守成功的真值归纳漏洞，确定性单射为 `RATE_LIMITED` / `TRANSPORT_FAILED`；验证撕裂日志自愈与哈希防漂移 | `axiom.brain.research_loop`<br>`axiom.audit.checkpoint`<br>`axiom.audit.trace` |

---

### 8.1 本周周期已完成安全加固 (D6 Live Canary Authorization Hardening)

- **Fail-Closed 外部目标授权硬拦截**：`RoEEnforcementGate.assert_allowed()` 对非本地 (非 `127.0.0.1` / `localhost`) 的实弹目标，在物理发包前强制校验 `CanaryAuthorizationRecord`；无授权记录或授权不覆盖目标主机时立即抛 `AuthorizationPrerequisiteError` 拒绝 (Fail-Closed)。
- **封死特权自授**：CLI 标准授权输入声明 `allow_destructive=true` 即被一票否决，普通授权记录无法自我升级为破坏性授权。
- **贯通 CLI `--authorization-record` 授权供应链**：`--authorization-record` 指向的 JSON 法定授权凭证完整绑定至 `ResearchScope.authorization_record`，端到端可追溯。
- **scripts/ 静态 Lint 债务清零**：`assemble_triage_tasks.py` 与 `triage_dual_track_comparator.py` 的 F401 / B904 / B905 / F841 全部修复，`ruff check packages tests scripts` 全仓 0 errors。

## 9. Changed Files

### Added
- `python/tests/test_d2_capability_enforcement_negative_contract.py` (D2 能力权限负向防线)
- `python/tests/test_d3_research_boundary_negative_contract.py` (D3 投影纯度与死循环熔断防线)
- `python/tests/test_d4_ipc_contract.py` (D4 跨语言 7 字段传输防线)
- `python/tests/test_d4_track_a_lineage_negative_contract.py` (Track A 全因果链防线)
- `python/tests/test_d5_delivery_projection_negative_contract.py` (Phase 5 交付投影防线)
- `python/tests/test_d6_live_canary_negative_contract.py` (Track B 实弹授权与只读防线)
- `python/tests/test_d7_production_hardening_contract.py` (Phase 7 容错自愈与 429 限流防线)

### Modified
- `python/pyproject.toml` (注入 hermetic 封闭静态分析配置与单测规则豁免)
- `python/packages/core/src/axiom/tools/contracts.py` (实现 `CapabilityEnforcementGate` 与 `ToolCapabilityViolationError`)
- `python/packages/core/src/axiom/tools/transport.py` (绑定 `skill_context` 并前置能力权限校验)
- `python/packages/core/src/axiom/tools/curl_adapter.py` (入口加固能力门禁，修复计时时序与循环变量)
- `python/packages/core/src/axiom/graph/engine.py` (强制物证 ID 与抗篡改哈希非空断言)
- `python/packages/core/src/axiom/planner/engine.py` (硬剔除收益归零与已终结假说候选)
- `python/packages/core/src/axiom/recon/research_adapter.py` (废除静默兜底，强制 7 字段强校验)
- `crates/core/src/orchestrator.rs` (Rust 监督器结构化解析 Worker 错误回传)
- `python/packages/core/src/axiom/reporting/projector.py` (实现 `render_openvex_json` 并原子落盘 8 大交付物)
- `python/packages/core/src/axiom/brain/scope.py` (增加 `CanaryAuthorizationRecord`，确立只读优先默认策略)
- `python/packages/core/src/axiom/brain/research_loop.py` (实现 429 限流与断流的确定性真值单射)
- `python/tests/test_benchmark_track_a_e2e.py` (权威升级贯通 12 步因果全真值链)
- `python/tests/test_reporting_projections_contract.py` (断言 8 大交付物)
- `python/tests/test_targeted_audit_contract.py` (断言 8 大交付物)

---

## 10. Current Architecture

### 10.1 Monorepo 三界律拓扑
```text
project-root/
├── crates/             # Rust Workspace: 监督器 (Supervisor)、批处理编排、进程生命周期
├── python/             # Python uv Workspace: AI/ML 模型、AST 解析、工具网关、证据内核、确权门禁
├── node/               # Node.js pnpm Workspace: Agent Harness、CLI 扩展工具生态
├── configs/            # 声明式五层级联配置中心 (base -> profile -> local -> env -> CLI)
├── docs/               # durable 架构白皮书、ADR 记录、Roadmap 与防偏航宪法
└── tools/              # 长期工程工具 (inspect.sh 探针、Repomix 打包配置)
```

### 10.2 不可逆因果 12 步全真值链 (The 12-Stage Fact Lineage)
```text
[1. Skill Match] (.agents/skills/*/SKILL.md)
       ↓
[2. Capability Gate] (CapabilityEnforcementGate.assert_tool_allowed)
       ↓
[3. Planner] (InformationGainPlanner.plan() - 收益归零死循环硬剔除)
       ↓
[4. Tool Gateway] (CurlToolAdapter - -K 凭据进程隔离，默认 TLS 校验)
       ↓
[5. Canonical Evidence] (ToolResult.raw_bytes ➔ EvidenceRecord / content_hash)
       ↓
[6. Truth Oracle] (DeterministicDenialClassifier / InvariantEvaluator)
       ↓
[7. Candidate] (FindingRecord: verdict=NEEDS_VALIDATION, severity=None)
       ↓
[8. PoC Container] (PoCSpecification - 最小自洽无探测历史污染)
       ↓
[9. Fresh Verification] (FreshSandboxVerifier - 双盲物理穿越，TLS=True，新鲜度证明)
       ↓
[10. Independent Verification] (IndependentVerifier - originator_id != verifier_id)
       ↓
[11. Single Promotion Edge] (PromotionGate.promote() ➔ 唯一合法产生 CONFIRMED)
       ↓
[12. Bounty Gate & Projection] (BountyEligibilityGate ➔ ReportProjector 输出 8 大交付物)
```

---

## 11. Architecture Decisions (ADR Register Highlights)

### AD-01 (D1) Product Boundary
- **Decision**: Axiom 是专属于 Pi Agent 的安全能力平台，不自建通用认知智能体。
- **Why**: 意图属于 Pi，执行属于 Axiom，底线属于 Core，授权属于人类。
- **Do not revert unless**: 出现颠覆性的独立产品定位重构。

### AD-02 (D2) Skill & Tool Capability Boundary
- **Decision**: 技能声明式 `allowed-tools` 必须在 Tool Gateway 强制物理鉴权。
- **Why**: 消除“解析不等于执行”漏洞，阻断未声明工具越权调用。
- **Do not revert unless**: Agent Skills 规范发生重大版本标准变迁。

### AD-03 (D3) Research Engine ↔ Core Boundary
- **Decision**: 套接字 `raw_bytes` 与 `content_hash` 是唯一真值源，图谱为只读单向投影。
- **Why**: 防止大模型或图谱反向捏造漏洞事实。
- **Do not revert unless**: 引入形式化密码学硬件物证体系。

### AD-04 (D4) Cross-Language IPC Boundary
- **Decision**: Rust 统管进程生命周期与批处理，Python 统管算法与领域模型，严格冻结 7 字段传输契约。
- **Why**: 强类型监督器保障系统容错，单 Worker 崩溃绝不击垮整批调度。
- **Do not revert unless**: 统一重构为共享内存或跨语言 FFI。

### AD-05 (D5) Single Physical Execution Path
- **Decision**: 全局唯一物理发包通道收敛至 `CurlToolAdapter`，彻底消灭第二物理网络出口。
- **Why**: 统一实施凭据隔离、RoE 门禁、超时控制与原始物证哈希采集。
- **Do not revert unless**: 引入经过五大铁律审查的新型物理执行引擎扩展。

### AD-06 (D6) Canonical Fact Lineage & Single Promotion Edge
- **Decision**: 全局仅允许 `PromotionGate.promote()` 产生 `Verdict.CONFIRMED`，严禁私自盖章与时序倒置。
- **Why**: 保证漏洞结论必须经过独立复核，杜绝自复核作弊。
- **Do not revert unless**: 出现多法官共识协议升级。

### AD-07 (D7) Real Authorized Target & Canary Boundary
- **Decision**: 离线测试桩 (Track A) 与外网实弹 (Track B) 物理绝对隔离；实弹切片必须具备外部法定授权凭据，且默认执行排除 `DELETE` 的只读优先策略。
- **Why**: 杜绝生产破坏与未授权网络攻击风险。
- **Do not revert unless**: 获得书面明确授权的高危破坏性专项交战演练。

---

## 12. Data / API / Type Contracts

### 12.1 跨语言核心契约 (`ResearchTask` 7-Field Schema)
- `task_id: str` (任务唯一标识)
- `endpoint_id: str` (规范路由标识 `METHOD:PATH`)
- `coverage_id: str` (审计单元覆盖标识)
- `hypothesis_id: Optional[str]` (绑定的认知假说 ID)
- `profile: str` (测试攻击策略画像)
- `method: str` (HTTP 动词大写)
- `path: str` (RFC 3986 资源路径)

### 12.2 能力门禁契约 (`CapabilityEnforcementGate`)
- `is_tool_allowed(tool_type: ToolType | str, allowed_tools: Sequence[str]) -> bool`
- `assert_tool_allowed(tool_type, allowed_tools, skill_name=None) -> None`
  - 异常：`ToolCapabilityViolationError(ValueError)`

### 12.3 8 大正交交付产物体系
1. `findings.json` (机器可读全量发现账本)
2. `sarif.json` (OASIS SARIF 2.1.0 国际通用缺陷交换格式标准)
3. `openvex.json` (OpenSSF OpenVEX 0.2.0 脆弱性状态声明标准)
4. `REPORT.md` (决策层总览审计战报)
5. `FINDINGS-DETAIL.md` (实锤漏洞深度技术细节与调用流)
6. `NEEDS-VALIDATION.md` (存疑待攻坚任务清单，绝不虚标严重度)
7. `coverage-summary.md` (审计覆盖账本全景明细)
8. `BOUNTY-SUBMISSION.md` (HackerOne / Bugcrowd 法定赏金提交草稿)

---

## 13. Algorithms / Workflow State Machine

```text
Input (EndpointIR / Task)
  ↓
RoE Enforcement Gate (域名/排除路径/只读优先校验)
  ↓
Skill Capability Check (allowed-tools 预授权校验)
  ↓
Information Gain Planning (香农增益排队，收益<=0死循环硬熔断)
  ↓
Physical Tool Dispatch (CurlToolAdapter - -K凭据隔离发包)
  ↓
Raw Wire Observation (raw_bytes ➔ content_hash 派生)
  ↓
Truth Oracle Evaluation (语义等价三值逻辑 / 不变量形式化求值)
  ↓
Candidate Creation (Verdict.NEEDS_VALIDATION, severity=None)
  ↓
PoC Encapsulation (PoCSpecification 最小自洽无历史污染)
  ↓
Fresh Sandbox Verification (独立环境重放，物理新鲜度证明)
  ↓
Independent Verification (originator_id != verifier_id 独立复核)
  ↓
Single Promotion Edge (PromotionGate.promote() ➔ CONFIRMED 签署)
  ↓
Bounty Eligibility Gate (7-Question 商业合规核验底账)
  ↓
Read-Only Delivery Projection (双零纯度生成 8 大正交交付物)
```

---

## 14. Failure / Pitfall Registry

### Pitfall 1: 缺少 Hermetic 配置导致 Ruff 报出 1127 处规则噪音
- **Symptom**: `ruff check packages tests` 刷屏 1127 处 `UP` / `RUF` / `I` 告警。
- **Root Cause**: `python/pyproject.toml` 未声明 `[tool.ruff]`，解释器自动向外层发散查找到开发机全局配置，启用了激进代码现代化规则。
- **Correct Fix**: 在 `pyproject.toml` 显式固化封闭的 `[tool.ruff]`，聚焦语法与潜在 Bug（`E`, `F`, `W`, `B`），声明式豁免单测 `E402`。

### Pitfall 2: 模块循环导入锁定
- **Symptom**: `ImportError: cannot import name 'CurlToolAdapter' from partially initialized module`。
- **Root Cause**: `axiom.skills` ➔ `operators` ➔ `axiom.tools` ➔ `curl_adapter` ➔ `brain.scope` ➔ `brain` ➔ `research_loop` ➔ `transport` ➔ `curl_adapter`，导致类定义中途被反向引用。
- **Correct Fix**: 遵循测试工程基线，在测试文件顶部显式优先导入 `from axiom.brain.scope import ResearchScope, RoEEnforcementGate` 解耦包初始化链。

### Pitfall 3: 429 限流与断流被误判为“防守成功”
- **Symptom**: 遇到 429 或断网时，系统输出 `verdict=REJECTED`, `rationale="Defense held"`。
- **Root Cause**: `research_loop.py` 在未突破时无差别回退为 `REJECTED`。
- **Correct Fix**: 记录微观状态码，若全为 429 映射为 `RATE_LIMITED`；若网络异常且无响应映射为 `TRANSPORT_FAILED`，坚决不谎报为防守坚固。

### Pitfall 4: 盲目全局文本替换引发属性未定义
- **Symptom**: `UnboundLocalError: 't_start'` 与 `NameError: 'v'`。
- **Root Cause**: 使用粗暴字符串替换，误伤了 `curl_adapter.py` 第 130 行向 `-K` 写入 Header 的合法 `for k, v in ...`。
- **Correct Fix**: 精准重构循环变量，将计时前移至 `try` 块开头，消除未绑定异常。

---

## 15. Do Not Repeat (终极行为红线)

1. ❌ **严禁脑补接口与函数体实现**：在骨架态下严禁猜测私有逻辑，必须使用 `tools/context/inspect.sh` 索取源码；
2. ❌ **严禁手工创建与翻找文件**：必须通过自寻址 Bash 脚本与 `xclip` 管道自动化交付；
3. ❌ **严禁执行 `python -c`**：临时逻辑写入 `tmp/` 独立执行；
4. ❌ **严禁单案例特判打补丁**：特判出现第二处时必须退回抽象层重新设计；
5. ❌ **严禁在门禁外私自盖章**：`Verdict.CONFIRMED` 唯一合法来源是 `PromotionGate.promote()`；
6. ❌ **严禁伪造独立复核**：`originator_id == verifier_id` 一票否决；
7. ❌ **严禁实弹金丝雀默认开放破坏性动词**：`allow_destructive` 默认必须为 `False`。

---

## 16. Engineering Invariants

1. **套接字原始物证唯真律**：套接字不可篡改的原始二进制字节 (`raw_bytes`) 和内容哈希 (`content_hash`) 是唯一的客观技术事实。
2. **两权绝对分立律**：技术确权 (`PromotionGate`) 与商业合规 (`BountyEligibilityGate`) 绝对解耦。
3. **验证绝对独立律**：发现者绝对禁止自我复核 (`originator_id != verifier_id`)。
4. **凭据物理隔离律**：凭据绝对不进入进程命令行参数（`argv`），仅通过 `0600` 临时配置文件注入并在 `finally` 块物理销毁。
5. **尝试计数物理单调律**：`attempts_count == len(case.attempts)`。
6. **单一物理发包通道律**：全系统仅允许通过 `CurlToolAdapter` 驱动出网，严禁第二执行器。
7. **交付投影双零纯度律**：投影生成期间 0 网络发包、0 状态篡改。
8. **死循环增益归零律**：已收敛假说信息增益期望恒为 0，严禁批准进入执行计划。

---

## 17. Open Issues

- `[UNKNOWN]` Node.js 域无头 Agent Harness (`@axiom/node-core`) 目前仅有基础骨架，未来接入生产级调度时需进一步完善其 TypeScript 领域契约；
- `[UNKNOWN]` 外部目标 `ikuai8.com` 的真实商业授权书属于外部依赖，实弹发包测试须在获得法人正式授权后方可执行。

---

## 18. Environment / Toolchain

- **OS**: Linux Mint 22.3 Cinnamon (Kernel 6.8+, x86_64)
- **Python**: 3.12.3 via workspace-level `uv` (requires `>=3.11,<3.14`)
- **Rust**: 2024 Edition (toolchain `stable`, workspace resolver 3)
- **Node.js**: `>=22.18.0` via `pnpm`
- **Linters**: Ruff `>=0.12`, Clippy, TypeScript 5.8
- **Core CLI tools**: `curl` (POSIX with `-K` support), `xclip`

---

## 19. Roadmap (Status: Phases 0–7 Complete)

```text
Phase 0: P0 Conformance Closure [CLOSED ✅]
Phase 1: D2 Capability Enforcement [CLOSED ✅]
Phase 2: D3 Research Boundary Hardening [CLOSED ✅]
Phase 3: D4 Cross-Language IPC Hardening [CLOSED ✅]
Phase 4: Track A Offline Single-Endpoint Vertical MVP [CLOSED ✅]
Phase 5: Authoritative Delivery Projection [CLOSED ✅]
Phase 6: Track B Authorized Live Canary Boundary [CLOSED ✅]
Phase 7: Production Hardening & Recovery [CLOSED ✅]
  │
  ▼
Final Acceptance & Operable MVP Tagging [CURRENT 🟢]
```

---

## 20. Recovery Protocol

任何新会话或新 AI 接手后，必须严格按照以下顺序执行：
1. **读取本文件 (`HANDOFF.md`)**：全面掌握项目身份、最后已知完好状态与不可破坏约束；
2. **物理验证当前基线**：
   ```bash
   REPO_ROOT="$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
   (cd "$REPO_ROOT/python" && uv run pytest -q && uv run ruff check packages tests)
   (cd "$REPO_ROOT" && cargo test --workspace)
   ```
   确认必须输出 `254 passed`、`0 errors`、`14 passed`；
3. **核准 CURRENT OBJECTIVE 与 NEXT SINGLE ACTION**；
4. **仅执行单步动作**，严禁跨阶段抢跑或大范围推倒重构。

---

## 21. AI Collaboration Protocol

- **语言**：沟通与解释默认使用中文；专业技术名词首次出现标注 `中文 (English)`；真实代码、字段与路径保留英文；
- **单步推进**：一次交互只推进一个闭环的原子动作；
- **交付介质**：优先交付自寻址 Bash 脚本（`REPO_ROOT="$(git rev-parse --show-toplevel 2>/dev/null || pwd)"`）与 Here-Doc；
- **剪贴板零摩擦**：任何需要用户回传战报的命令，末尾必须严格挂载三通剪贴板管道：
  `<核心命令> 2>&1 | tee /dev/tty | xclip -sel clip`

---

## 22. Security / Sensitive Data Boundary

- 严禁提交任何真实公网 Token、私钥或密码；
- 所有测试用例使用本地回环 (`127.0.0.1` / `LocalFixtureServer`) 或虚构脱敏凭据；
- 敏感凭据在日志与审计流中必须通过 `sanitize()` 物理脱敏（替换为 `<REDACTED>`、`<JWT-REDACTED>`）。

---

## 23. Reproducibility Status

> **`FULLY REPRODUCIBLE`**  
> 核心接口、因果全真值链、状态机、跨语言编译与 269 项自动化回归测试 (Python 254 + Rust 14 + Node 1) 均在本地环境 100% 离线确定性通过。

---

## 24. Handoff Self-Check

- [x] 新 AI 是否清楚当前到底在做什么？（清楚：Phase 0–7 核心全部封版，进行最终全工作区发布验收）
- [x] 新 AI 是否知道最后一次成功状态？（清楚：Python 254 passed, Rust 14 passed, Node 1 passed, Ruff 0 errors）
- [x] 新 AI 是否知道最后修改了哪些文件？（清楚：详见 Changed Files 清单）
- [x] 新 AI 是否知道为什么这么设计？（清楚：详见 ADR Register 与 failure registry）
- [x] 新 AI 是否知道哪些行为不能破坏？（清楚：详见 Engineering Invariants）
- [x] 新 AI 是否知道当前唯一下一步？（清楚：详见 NEXT SINGLE ACTION）
- [x] 新 AI 是否知道当前阶段不能做什么？（清楚：详见 OUT OF SCOPE 与 Do Not Repeat）
- [x] 新 AI 是否知道如何运行测试？（清楚：详见 Last Known Good State 与 Recovery Protocol）
- [x] 新 AI 是否知道哪些信息尚未确定？（清楚：详见 Open Issues）
- [x] 新 AI 是否能够依据文档继续恢复开发？（清楚：详见 Recovery Protocol 7 步法）


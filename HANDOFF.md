# AI Development Handoff Specification

## 0. Handoff Metadata
| Item | Value | Level | Evidence |
|---|---|---|---|
| Project | Axiom (Clean-Room Security Cognitive OS) | `[FACT]` | `Cargo.toml`, `python/pyproject.toml`, `package.json` |
| Snapshot Date | 2026-10-06 12:02 JST | `[FACT]` | System Clock |
| Canonical Root | `/home/zhz/Axiom` | `[FACT]` | POSIX PWD |
| Golden Reference | `/home/zhz/Invar` | `[FACT]` | Source Archaeology Repository |
| Python Test Baseline | **197 passed in 15.54s** (0 failed, 0 warnings) | `[FACT]` | `cd python && uv run pytest -v` |
| Rust Test Baseline | **15 passed in 0.00s~1.20s** (0 failed, 0 warnings) | `[FACT]` | `cargo test --package axiom-core` |
| Primary LLM Backend | `127.0.0.1:8080/v1` (Ornith 35B GGUF / Stubbed in CI) | `[FACT]` | `axiom/brain/model_provider.py` |

---

## 1. Project Identity
- `[FACT]` **Axiom** 是一套 **以物理证据为单一真值源、以严格契约为边界、以独立复核为闭环、以人工最终批准为提交闸门的安全研究与漏洞确权机架 (Deterministic Security Cognitive OS)**。
- `[DECISION]` **洁净室精选迁移 (Clean-Room Selective Migration)**：以 `/home/zhz/Invar` 为黄金参考源（Source Archaeology / Contract Oracle），在 Axiom 中构建强类型、高内聚、零技术债的独立运行时，严禁在运行时通过 `sys.path` 或 `import` 依赖 Invar。
- `[DECISION]` **纯无头极客架构 (Pure Headless Architecture - ADR-004)**：永久剔除桌面端 GUI (`apps/desktop` / Tauri / React)，100% 定位为纯命令行 (CLI) 与多语言工作区架构（Rust `crates/` + Python `python/` + Node `node/`）。
- `[DECISION]` **故意剔除的历史技术债**：永久废弃并拒绝迁入 Invar 中已标记为 `@DEPRECATED` 的单体胶水模块：`harness/sandbox_executor.py`（已被纯函数 `run_research_loop` 取代）、`harness/feedback.py`、`harness/mutation_policy.py`、`harness/method_tamper.py`（已被 F1~F3 `TypedOperators` 取代）。

---

## 2. Current Mission
`[FACT]` **完成 S0~S11 全阶段核心武器库迁移与双引擎（Rust + Python）跨语言协同闭环，进入全工作区联合验收与受控运营准备阶段。**
截至本快照，Invar 黄金标杆库中的 **42 项核心 Python 模块** 与 **Rust 高性能跨语言主控 (`crates/core`)** 已 100% 迁入 Axiom 并通过全量契约测试（Python 197 passed + Rust 15 passed）。

---

## 3. Current Objective
`[TODO]` **执行三语言工作区（Python + Rust + Node.js）大一统联调回归，并清理 `tmp/` 目录下的临时迁移探针脚本，锁定纯净的生产级交付基线。**

---

## 4. Next Single Action
`[TODO]` **当前唯一下一步 (Next Single Action)**：
在项目根目录下执行三语言统一健康检查与临时探针清理脚本：验证 `uv run pytest`（197 passed）、`cargo test --workspace`（15 passed）与 `pnpm node:test` 全部绿通，并清空 `tmp/*.py` 一次性修补脚本。

---

## 5. Current Scope
当前正在维护与验收的模块边界：
- **Rust 跨语言主控域**：`crates/core/src/orchestrator.rs`, `crates/core/src/lib.rs`, `crates/core/tests/*`
- **Python 跨语言 Worker 域**：`python/packages/core/src/axiom/recon/ast_worker.py`, `research_adapter.py`, `research_worker.py`
- **Python 生产硬化与跨轮次对账域**：`python/packages/core/src/axiom/audit/checkpoint.py`, `trace.py`, `multi_run.py`
- **Python 报告投影与 OpenVEX 域**：`python/packages/core/src/axiom/reporting/models.py`, `projector.py`, `knowledge.py`
- **Python 生产主控管线**：`python/scripts/run_targeted_audit.py`

---

## 6. Out of Scope
当前阶段明确禁止触碰的范围（Redlines）：
- ❌ 严禁回迁 Invar 已废弃的 `AdaptiveSandboxExecutor`、`feedback.py`、`mutation_policy.py` 或 `method_tamper.py`；
- ❌ 严禁引入任何桌面 UI (`apps/desktop` / Tauri / React)；
- ❌ 严禁在单元测试或 CI 中向任何真实互联网目标发起网络请求；
- ❌ 严禁创建第二执行器、第二传输门面（所有网络动作必须经过 `HttpTransport` ➔ `CurlToolAdapter`）；
- ❌ 严禁绕过 `FreshSandboxVerifier` 直接将初创 `FindingRecord` 标记为 `Verdict.CONFIRMED`。

---

## 7. Last Known Good State
```text
Last Known Good State (2026-10-06 12:02 JST)
    ├── Python Workspace:
    │     cd python && uv run pytest -v
    │     ➔ 197 passed in 15.54s (warnings = 0, errors = 0, failures = 0)
    │
    └── Rust Workspace:
          cargo test --package axiom-core
          ➔ 15 passed in ~1.10s (1 unit + 1 smoke + 11 contract + 1 process_executor + 1 pipeline_e2e)
          ➔ warnings = 0, errors = 0, failures = 0
```
**已验证锁定的核心系统行为**：
1. **S1~S6 基础契约与物理网关**：`FindingRecord` 严格 Schema、`IndependentVerifier`、`PromotionGate`（7 大断言）、`BountyEligibilityGate`（7 问核验）、`EvidenceRecord`（128-bit 哈希与跨运行五维防污染门禁 `CrossRunEvidenceAdmissibilityGate`）、`IdentityMatrix`、`RoEEnforcementGate`、`CurlToolAdapter`（`-K` 临时 `0600` 配置文件凭据隔离）全部绿通；
2. **S7 纯函数研究主循环**：`run_research_loop` 串联 `AdaptiveExperimentSelector`、F1~F3 变换族、`SemanticEquivalenceEvaluator`（三值逻辑防 200 首页误报）、同态物理重放与 `EvidenceChain` 装配；
3. **S8/S11 战报投影与国际标准**：`BountySubmissionPackage`、`ReportProjector`（一键原子生成 7 大正交交付物，含 OASIS SARIF 2.1.0）、`KnowledgePromoter`（生成符合 OpenSSF OpenVEX 0.2.0 规范的 JSON-LD 声明）；
4. **S9 本地 E2E 基准与主控管线**：`test_benchmark_track_a_e2e.py` 在真实 `LocalFixtureServer` 物理端口上无 Mock 跑通全链路；`run_targeted_audit.py` 支持单金丝雀与批量任务实证审计；
5. **S10 生产硬化、断点自愈与跨轮次对账**：`AuditCheckpoint`（计划摘要 `plan_digest` 防漂移、`save_atomic`、`repair_trace_tail` 撕裂尾行自愈）、`ExecutionTraceRecorder`（实时 `os.fsync`、敏感字段与 JWT/Bearer 脱敏、Enum 解包）、`MultiRunReconciler`（跨版本源码哈希比对、实锤平移、变动源码 3.0x 加权复测、未决盲区强制浮现）；
6. **生产真理加固 (G1~G5)**：默认强制 `verify_tls=True`、非敏感 2xx 拒绝误报、PoC 完整保真、透传原始 `SecurityInvariant`（消灭 `dummy_inv`）、严守初创 `NEEDS_VALIDATION` 时序铁律；
7. **Rust ➔ Python 跨语言 IPC**：`crates/core` 通过 POSIX Stdio 管道驱动 `axiom.recon.ast_worker` 与 `axiom.recon.research_worker` 完成 AST 提炼与批量研究审计。

---

## 8. Completed Work
| Item | Status | Evidence | Files | Notes |
|---|---|---|---|---|
| **S1: Finding Contract** | `DONE` | `test_finding_record.py` | `axiom/findings/models.py` | 锁定 `Candidate`, `FindingRecord`, `FindingSchemaValidator`。 |
| **S2: Verification & Promotion** | `DONE` | `test_verification_and_promotion_gate.py`, `test_fresh_verifier_contract.py` | `axiom/gates/verification.py`, `axiom/verifier/fresh_verifier.py` | 支持 `finding_candidate` 快速重放通路与双盲隔离复验。 |
| **S3: Bounty Eligibility Gate** | `DONE` | `test_bounty_eligibility_gate_contract.py` | `axiom/gates/bounty_eligibility.py` | 7-Question 商业合规核验，与技术真值严格两权分立。 |
| **S4: Canonical Evidence Kernel** | `DONE` | `test_cross_run_evidence_isolation_contract.py`, `test_research_evidence_all.py` | `axiom/evidence/models.py`, `mapper.py`, `chain.py` | 锁定 `attempts_count == len(attempts)` 与跨 Run 证据防渗透。 |
| **S5: Scope / RoE / Identity** | `DONE` | `test_roe_enforcement_gate_contract.py`, `test_identity_matrix_contract.py` | `axiom/brain/scope.py`, `identity.py` | `assert_tenant_isolation` 统一返回 `TenantIsolationResult`。 |
| **S6: Tool Gateway & Transport** | `DONE` | `test_tool_contracts.py`, `test_curl_adapter.py`, `test_http_transport.py` | `axiom/tools/contracts.py`, `curl_adapter.py`, `transport.py` | `-K` 凭据隔离，默认强制 `verify_tls=True`。 |
| **S7: Pure Research Loop** | `DONE` | `test_agent_loop_types_contract.py`, `test_research_loop_contract.py` | `axiom/brain/loop_types.py`, `research_loop.py`, `axiom/oracle/transform.py` | 修复 `urlunsplit` 导入与测试桩拦截顺位，达成突破闭环。 |
| **S8: Reporting & SARIF 2.1.0** | `DONE` | `test_bounty_submission_package_contract.py`, `test_reporting_projections_contract.py` | `axiom/reporting/models.py`, `projector.py` | 原子输出 7 大交付物（含 `sarif.json` 与 `BOUNTY-SUBMISSION.md`）。 |
| **S9: Track A E2E & Audit CLI** | `DONE` | `test_benchmark_track_a_e2e.py`, `test_targeted_audit_contract.py` | `python/scripts/run_targeted_audit.py` | 基于 `LocalFixtureServer` 跑通端到端物理闭环。 |
| **S10: Checkpoint, Trace & Multi-Run** | `DONE` | `test_audit_checkpoint_contract.py`, `test_execution_trace_contract.py`, `test_multi_run_continuity.py` | `axiom/audit/checkpoint.py`, `trace.py`, `multi_run.py` | 具备崩溃尾行自愈、实时脱敏落盘与跨版本增量对账。 |
| **S11: OpenVEX, Flywheel & G1~G5** | `DONE` | `test_knowledge_promoter_contract.py`, `test_bounty_poc_flywheel_contract.py`, `test_production_truth_hardening_contract.py` | `axiom/reporting/knowledge.py` | 达成 OpenSSF OpenVEX 0.2.0 导出与 G1~G5 生产真理加固。 |
| **Rust IPC Orchestrator** | `DONE` | `cargo test --package axiom-core` (15 passed) | `crates/core/src/orchestrator.rs`, `axiom/recon/research_adapter.py`, `research_worker.py` | 打通 Rust 主控与 Python Stdio Worker 双向强类型管道。 |

---

## 9. Changed Files

### Added
- `python/packages/core/src/axiom/reporting/__init__.py`
- `python/packages/core/src/axiom/reporting/models.py`
- `python/packages/core/src/axiom/reporting/projector.py`
- `python/packages/core/src/axiom/reporting/knowledge.py`
- `python/packages/core/src/axiom/audit/__init__.py`
- `python/packages/core/src/axiom/audit/checkpoint.py`
- `python/packages/core/src/axiom/audit/trace.py`
- `python/packages/core/src/axiom/audit/multi_run.py`
- `python/packages/core/src/axiom/recon/research_adapter.py`
- `python/packages/core/src/axiom/recon/research_worker.py`
- `python/scripts/run_targeted_audit.py`
- `python/tests/test_bounty_submission_package_contract.py`
- `python/tests/test_reporting_projections_contract.py`
- `python/tests/test_benchmark_track_a_e2e.py`
- `python/tests/test_targeted_audit_contract.py`
- `python/tests/test_audit_checkpoint_contract.py`
- `python/tests/test_execution_trace_contract.py`
- `python/tests/test_knowledge_promoter_contract.py`
- `python/tests/test_bounty_poc_flywheel_contract.py`
- `python/tests/test_production_truth_hardening_contract.py`
- `python/tests/test_multi_run_continuity.py`
- `crates/core/src/orchestrator.rs`
- `crates/core/tests/orchestrator_contract_test.rs`
- `crates/core/tests/process_executor_contract_test.rs`
- `crates/core/tests/pipeline_e2e_test.rs`

### Modified
- `python/packages/core/src/axiom/oracle/transform.py`（补齐 `from urllib.parse import urlparse, urlunparse, urlsplit, urlunsplit`）
- `python/packages/core/src/axiom/brain/hypothesis.py`（补齐 `Hypothesis.statement`、`ResearchCase.record_attempt`、`ResearchExecutionResult`）
- `python/packages/core/src/axiom/brain/identity.py`（对齐 `assert_tenant_isolation` 直接返回 `TenantIsolationResult`）
- `python/packages/core/src/axiom/gates/verification.py`（为 `IndependentVerifier.verify` 补齐 `finding_candidate` 快速复验分支）
- `python/packages/core/src/axiom/findings/models.py`（为 `FindingRecord.from_candidate` 与 `Candidate.to_finding_record` 赋予 `run_id="RUN-UNKNOWN"` 默认值，并修正 `finding.verification = v_summary` 属性挂载）
- `python/packages/core/src/axiom/recon/ast_worker.py`（补齐 `if __name__ == "__main__": sys.exit(run_ast_worker())`）
- `python/tests/test_research_loop_contract.py`（调整 `MockTransport` 重写头匹配优先级高于根路径拦截）
- `python/tests/test_identity_matrix_contract.py`（对齐 `test_04` 返回值断言）
- `crates/core/Cargo.toml`（新增 `serde`, `serde_json` 依赖，声明 `[lib] name = "axiom_core"`）
- `crates/core/src/lib.rs`（导出 `orchestrator` 模块与核心结构体）

### Deleted / Moved
- 无生产文件删除或移动。

### Structure
```text
/home/zhz/Axiom/
├── crates/core/                        # Rust 高性能系统编排与跨语言 IPC 引擎 (axiom_core)
│   ├── src/{lib.rs, orchestrator.rs}
│   └── tests/{smoke.rs, orchestrator_contract_test.rs, process_executor_contract_test.rs, pipeline_e2e_test.rs}
├── python/
│   ├── packages/core/src/axiom/        # Python 安全认知与真值裁决核心包
│   │   ├── ast/                        # Tree-sitter JS 端点提取与词法作用域恢复
│   │   ├── audit/                      # 断点自愈 (checkpoint)、执行流脱敏追踪 (trace)、跨轮次对账 (multi_run)
│   │   ├── brain/                      # 假说引擎、身份矩阵、RoE 门禁、纯函数研究主循环 (research_loop)
│   │   ├── evidence/                   # 物理证据记录、尝试映射器、跨运行五维准入门禁
│   │   ├── findings/                   # 候选实体、去重合并器、FindingRecord 严格 Schema
│   │   ├── gates/                      # IndependentVerifier、PromotionGate、BountyEligibilityGate
│   │   ├── graph/                      # 单向只读因果图谱 (ResearchGraph)
│   │   ├── oracle/                     # 拒绝分类、三值语义等价、IDOR 对象比对、安全不变量评估、F1~F3 变换
│   │   ├── planner/                    # 香农信息增益规划器与自适应实验选择器
│   │   ├── recon/                      # Katana 归一化、JS 存证下载、风险引擎、Stdio Workers (ast/research)
│   │   ├── reporting/                  # BountySubmissionPackage、ReportProjector (SARIF)、KnowledgePromoter (OpenVEX)
│   │   ├── skills/                     # Pi Agent Skills 注册表与强类型纯函数算子
│   │   ├── tools/                      # CurlToolAdapter (-K 凭据隔离) 与 HttpTransport 门面
│   │   ├── triage/                     # ONNX 双正交头推演与三池分流调度器
│   │   └── verifier/                   # FreshSandboxVerifier (PoC-Only 双盲隔离重放)
│   ├── scripts/                        # CLI 生产管线脚本 (run_targeted_audit.py 等)
│   └── tests/                          # 41 个契约与集成测试文件 (197 test cases)
├── node/                               # Node.js / TypeScript 工作区 (@axiom/node-core)
├── configs/                            # 声明式五层级联配置中心
├── docs/                               # 架构白皮书、开发总路线图与防偏航铁律
└── tmp/                                # 临时探针空间 (严禁作为生产依赖)
```

---

## 10. Current Architecture
```text
[Rust Orchestrator (crates/core)]
   │ (POSIX Stdio JSON IPC)
   ├──► ProcessAstExtractor ──► python -m axiom.recon.ast_worker ──► Vec<ResearchTask>
   └──► ProcessResearchExecutor ──► python -m axiom.recon.research_worker
                                         │
                                         ▼
              [PythonTargetedAudit / ResearchTaskAdapter]
                                         │
   ┌─────────────────────────────────────┴─────────────────────────────────────┐
   ▼                                                                           ▼
[RoEEnforcementGate] (前置硬拦截)                                    [AuditCheckpoint & Trace]
   │                                                                 (plan_digest / fsync / sanitize)
   ▼
[run_research_loop] (纯函数状态机)
   ├── AdaptiveExperimentSelector (启发式加权剪枝)
   ├── HttpTransport ➔ CurlToolAdapter (-K 凭据隔离, verify_tls=True)
   ├── SemanticEquivalenceEvaluator (三值逻辑防 200 首页误报)
   └── ReplayRecord (同态物理重放) ➔ EvidenceChain
   │
   ▼
[FindingRecord] (初创态: verdict=NEEDS_VALIDATION, severity=None)
   │
   ▼
[FreshSandboxVerifier] (PoC-Only 双盲重放, 透传原始 SecurityInvariant [G4])
   │ (is_reproduced == True)
   ▼
[PromotionGate] (7 项技术断言 ➔ verdict=CONFIRMED [G5])
   │
   ├──► [KnowledgePromoter] ──► openvex.json (OpenSSF OpenVEX 0.2.0)
   ├──► [BountyEligibilityGate] (7-Question 商业合规审查)
   └──► [ReportProjector] ──► 7 Deliverables (findings.json, sarif.json, BOUNTY-SUBMISSION.md, etc.)
```

---

## 11. Architecture Decisions

### AD-01: 纯函数研究主循环取代单体沙箱胶水
- **Decision**: 废弃 Invar 的 `AdaptiveSandboxExecutor`，全面采用 `axiom.brain.research_loop.run_research_loop` 纯函数状态机。
- **Why**: 将网络副作用严格收敛于 `HttpTransport`，事件副作用严格收敛于 `ResearchEventSink`，使探索逻辑 100% 确定性可测。
- **Alternatives rejected**: 保留带内部可变状态的 `AdaptiveSandboxExecutor`。
- **Evidence**: `test_research_loop_contract.py`, `test_targeted_audit_contract.py`。
- **Do not revert unless**: 系统转向全异步分布式 Actor 执行模型。

### AD-02: 生产真理因果时序 (G1~G5 Invariants)
- **Decision**: 初步探测成立仅允许生成 `Verdict.NEEDS_VALIDATION`（且 `severity=None`）；唯有经过 `FreshSandboxVerifier` 使用原始绑定的 `SecurityInvariant` 独立复验成功后，才可晋升为 `Verdict.CONFIRMED`。
- **Why**: 杜绝“未复验先盖章”的时序倒置与 `dummy_inv` 命题掉包导致的假阳性战报。
- **Alternatives rejected**: 在发现分支直接实例化 `Verdict.CONFIRMED` 后再做复核。
- **Evidence**: `test_production_truth_hardening_contract.py` (6 passed)。
- **Do not revert unless**: 永不回退（核心宪法原则 P03/P04）。

### AD-03: Rust 负责系统级进程监护与批量调度，Python 负责认知与协议验证
- **Decision**: `crates/core` 通过 `ProcessAstExtractor` 与 `ProcessResearchExecutor` 以 Stdio JSON 管道调度 Python Worker。
- **Why**: 隔离底层 C 扩展（Tree-sitter / ONNX Runtime）潜在的段错误或 OOM，子进程崩溃时 Rust 主控可捕获退出码并安全收敛为 `process_failed`。
- **Alternatives rejected**: PyO3 进程内强耦合绑定（会导致子模块崩溃直接击穿宿主进程）。
- **Evidence**: `crates/core/src/orchestrator.rs`, `pipeline_e2e_test.rs`。
- **Do not revert unless**: 出现零开销且具备进程级故障隔离的新型沙箱机制。

---

## 12. Data / API / Type Contracts

1. **Rust ⇄ Python 跨语言任务契约 (`ResearchTask`)**：
   - **生产者**: `axiom.ast.task.ResearchTask.to_rust_task_dict()` / `ProcessAstExtractor`
   - **消费者**: `axiom_core::ResearchTask` / `axiom.recon.research_adapter.ResearchTaskAdapter`
   - **JSON Schema**:
     ```json
     {
       "task_id": "POST:/api/orders",
       "endpoint_id": "POST:/api/orders",
       "coverage_id": "api-orders-authorization",
       "hypothesis_id": "H-AUTH-1",
       "profile": "auth_boundary",
       "method": "POST",
       "path": "/api/orders"
     }
     ```
   - **兼容性要求**: Rust 端支持 `#[serde(alias = "case_id")]`，缺失字段使用 `#[serde(default)]`。

2. **Rust ⇄ Python 跨语言结果契约 (`ResearchResult`)**：
   - **生产者**: `ResearchTaskAdapter.result_to_dict()`
   - **消费者**: `axiom_core::ResearchResult` / `ResearchOrchestrator::audit()`
   - **JSON Schema**:
     ```json
     {
       "task_id": "POST:/api/orders",
       "status": "completed",
       "attempts": 3,
       "decision": {
         "status": "vulnerable | confirmed | inconclusive | failed",
         "rationale": "string"
       },
       "evidence_history_count": 0
     }
     ```

3. **租户隔离断言契约 (`IdentityMatrix.assert_tenant_isolation`)**：
   - **输入**: `(victim_principal, victim_response, attacker_principal, attacker_response, attacker_status_code)`
   - **输出**: `TenantIsolationResult(is_isolated: bool, verdict: "DEFENSE_HELD" | "VULNERABLE", rationale: str, leaked_tenant: Optional[str], observed_attacker_tenant: Optional[str])`
   - **严禁行为**: 严禁在检测到泄露时抛出 `TenantIsolationViolationError` 中断调用方，必须返回 `TenantIsolationResult(is_isolated=False, verdict="VULNERABLE", ...)`。

4. **候选转发现契约 (`Candidate.to_finding_record` & `FindingRecord.from_candidate`)**：
   - `run_id` 默认值为 `"RUN-UNKNOWN"`，`verdict` 默认值为 `Verdict.NEEDS_VALIDATION`；
   - `FindingRecord.from_candidate` **不接收** `verification` 或 `verification_summary` 关键字参数；`Candidate.to_finding_record` 在实例化 `finding` 后通过 `finding.verification = v_summary` 绑定复核摘要。

---

## 13. Algorithms / Workflow

### 核心工作流 1：靶向实证审计与自愈主控流 (`run_targeted_audit.py`)
```text
Input: tasks.json + --base-url + --output-dir + --max-tasks
  → Transform: 解析 target_domain 构造 ResearchScope；计算 compute_plan_digest(tasks, options)
  → Execution (Per Task):
      1. 初始化 CoverageUnit (status=IN_PROGRESS) 与 ResearchCase
      2. ExecutionTraceRecorder.begin_task()
      3. 发送基线探测 ➔ DeterministicDenialClassifier.classify()
      4. 驱动 run_research_loop(context, config, transport, emit=trace_recorder.on_event)
  → Decision & Verification:
      - 若 breakthrough_achieved == True:
          a. 初创 FindingRecord (verdict=NEEDS_VALIDATION, severity=None) [G5]
          b. 提取 PoCSpecification 与 case.invariants[0] [G4]
          c. 调用 FreshSandboxVerifier.verify_poc()
          d. 若 is_reproduced == True:
               晋升 verdict=CONFIRMED, severity=HIGH
               执行 PromotionGate.assert_promotable() 与 BountyEligibilityGate.evaluate()
      - 构造 ResearchDecision ("vulnerable" | "confirmed" | "inconclusive") 绑定至 case
  → Side Effects (Per Task Atomic Flush):
      1. trace_recorder.finalize_task() ➔ JSONL 写入 + flush + os.fsync()
      2. checkpoint.save_atomic() ➔ 写入 .tmp + flush + os.fsync() + replace("audit_checkpoint.json")
  → Outputs (Final Projection):
      ReportProjector.project_all(output_dir) ➔ 原子生成 7 大交付物
```

### 核心工作流 2：跨轮次历史差异对账流 (`MultiRunReconciler.reconcile`)
```text
Input: current_run, prior_run, prior_ledger, prior_findings, current_endpoints
  → Check: is_source_identical (比对 raw_input_hash 或 commit + !worktree_dirty)
  → Rule 1 (未决盲区必浮现):
      prior_ledger 中 BLOCKED/DEFERRED 单元 ➔ 状态重置为 PLANNED，权重 x1.5
      prior_findings 中 NEEDS_VALIDATION 发现 ➔ 建立 reval-gap-{fp} 单元，权重 2.0
  → Rule 2 (实锤发现分流):
      若端点存活且 source_identical == True ➔ 直接平移入 carried_findings
      若端点存活且 source_identical == False ➔ 建立 reval-confirmed-{fp} 复测单元，权重 3.0
  → Rule 3 (新端点基线规划):
      调用 CoverageLedger.plan_from_endpoints 补充新增路由单元
  → Output: MultiRunReconciliationResult
```

---

## 14. Verified Tests

### Python 测试套件 (`cd python && uv run pytest -v` ➔ **197 passed**)
| Test File | Count | Purpose & Behavior Protected |
|---|---|---|
| `test_bounty_submission_package_contract.py` | 2 | 保护 `BountySubmissionPackage.compose_from_finding` 与 Markdown 渲染及缺省主体降级。 |
| `test_reporting_projections_contract.py` | 3 | 保护 `ReportProjector.project_all` 7 大交付物生成、OASIS SARIF 2.1.0 Schema 与 PoC 独立渲染。 |
| `test_benchmark_track_a_e2e.py` | 1 | 保护 `LocalFixtureServer` 上从技能匹配、图谱投影、香农规划、双盲复验、门禁到报告的离线全链路。 |
| `test_targeted_audit_contract.py` | 1 | 保护 `run_targeted_audit.py` 主控管线端到端执行、7 大交付物及 `audit_checkpoint.json` / `execution.jsonl` 落盘。 |
| `test_audit_checkpoint_contract.py` | 8 | 保护断点原子读写、`plan_digest` 防漂移、崩溃恢复、未落盘漏洞拒止及 `repair_trace_tail` 撕裂尾行修复。 |
| `test_execution_trace_contract.py` | 7 | 保护逐任务 JSONL 落盘、append 续写、JWT/Bearer/敏感键脱敏 (`sanitize`) 及 Enum 无前缀解包。 |
| `test_knowledge_promoter_contract.py` | 8 | 保护三类假说升华为 `KnowledgeCard` 及 OpenSSF OpenVEX 0.2.0 `affected` / `not_affected` 规范声明。 |
| `test_bounty_poc_flywheel_contract.py` | 2 | 保护跨租户 BOLA 差分断言、独立复核器 Candidate 快速签署、PromotionGate 晋级与赏金包合成。 |
| `test_production_truth_hardening_contract.py` | 6 | 保护 G1/G1b 强制 TLS、G2 防 2xx 假突破、G3 PoC 容器保真、G4 原始不变量透传、G5 初创待验证时序。 |
| `test_multi_run_continuity.py` | 4 | 保护跨版本源码哈希比对、实锤平移、变动源码 3.0x 加权复测及历史未决盲区 100% 浮现。 |
| *S1~S7 Foundational Suites (31 files)* | 155 | 保护 AST、Katana、JS 下载、ONNX 分流、威胁模型、图谱、规划器、算子、cURL 网关、Oracle、复验器等全部基础契约。 |

### Rust 测试套件 (`cargo test --package axiom-core` ➔ **15 passed**)
| Test Target | Count | Purpose & Behavior Protected |
|---|---|---|
| `src/lib.rs (orchestrator::tests)` | 1 | 保护 `ResearchOrchestrator` 可替换执行器抽象特征。 |
| `tests/smoke.rs` | 1 | 保护 `WorkspaceCore` 基础编译绑定。 |
| `tests/orchestrator_contract_test.rs` | 11 | 保护 `ResearchTask` / `ResearchResult` JSON 往返、`case_id` 别名兼容、批量重写与 `AuditReport` 统计。 |
| `tests/process_executor_contract_test.rs` | 1 | 保护 `ProcessResearchExecutor` 通过 `uv run` 拉起 `axiom.recon.research_worker` 的跨语言 Stdio 契约。 |
| `tests/pipeline_e2e_test.rs` | 1 | 保护 Rust 串联 `ast_worker` 提取 JS 任务并移交 `research_worker` 产出 `AuditReport` 的全链路。 |

---

## 15. Failure / Pitfall Registry

1. **Problem 1: `transform.py` 缺失 `urlunsplit` 导入导致 `NameError`**
   - **Symptom**: `NameError: name 'urlunsplit' is not defined` (at `axiom/oracle/transform.py:64`)。
   - **Root Cause**: `transform.py` 混用了 6 元组的 `urlparse/urlunparse` 与 5 元组的 `urlunsplit`，初次修复仅导入了前两者。
   - **Correct Fix**: 完整导入 `from urllib.parse import urlparse, urlunparse, urlsplit, urlunsplit`。
   - **Regression Test**: `test_research_loop_contract.py`。

2. **Problem 2: `MockTransport` 条件顺位拦截了 F3 路径重写请求**
   - **Symptom**: `test_01_pure_loop_dispatches_events_and_achieves_breakthrough` 中 `breakthrough_achieved` 为 `False`。
   - **Root Cause**: F3 重写算子 (`X-Rewrite-URL: /api/admin`) 会将请求 URL 改写为根路径 `https://target.local/`；而 `MockTransport` 将 `if url.endswith("/"): return 403` 放在了第 1 顺位，导致重写探测被直接当成普通根路由 403 拦截。
   - **Correct Fix**: 在 `MockTransport` 中优先判断 `headers` 是否包含 `X-REWRITE-URL` / `X-ORIGINAL-URL`，其次再兜底判断根路径。
   - **Regression Test**: `test_research_loop_contract.py`。

3. **Problem 3: 贪婪正则 `re.sub(..., flags=re.DOTALL)` 吞噬相邻类定义**
   - **Symptom**: `ImportError: cannot import name 'CandidateConsolidator' from 'axiom.findings.models'`。
   - **Root Cause**: 在脚本中使用 `r"    def to_finding_record\(.*?\n(?=    def |\Z)"` 配合 `re.DOTALL` 替换 `Candidate` 的最后一个方法时，因后面紧跟的是 `class CandidateConsolidator:` 而非 `    def `，正则一直贪婪匹配到了下一个类内部的方法，吞掉了类头。
   - **Correct Fix**: 立即通过 `git checkout` 无损还原文件，改用精确的起止锚点切片（`start_idx = text.find("    def to_finding_record(")` 到 `end_idx = text.find("\nclass CandidateConsolidator")`）或全量重写文件。
   - **Future Prevention**: **严禁使用跨行贪婪正则修改 Python 类方法**；优先全量落盘文件或使用精确边界断言。

4. **Problem 4: `FindingRecord.from_candidate` 参数猜测导致 `TypeError`**
   - **Symptom**: `TypeError: FindingRecord.from_candidate() got an unexpected keyword argument 'verification'`（及 `'verification_summary'`）。
   - **Root Cause**: 未先查阅 `from_candidate` 源码签名便盲猜其接收复核摘要参数。实际上 `from_candidate` 根本不接收复核参数。
   - **Correct Fix**: 用 `grep -n -A 30 "def from_candidate"` 查明真实签名，在 `Candidate.to_finding_record` 中先调用 `from_candidate` 生成实例，再执行 `finding.verification = v_summary` 属性赋值。
   - **Regression Test**: `test_bounty_poc_flywheel_contract.py`。

5. **Problem 5: `run_targeted_audit.py` 中 `case` 变量作用域时序倒置**
   - **Symptom**: `UnboundLocalError: cannot access local variable 'case' where it is not associated with a value`。
   - **Root Cause**: G4 加固在突破分支中读取 `case.invariants`，但 `case = ResearchCase(...)` 的初始化语句写在了突破分支之后。
   - **Correct Fix**: 将 `case = ResearchCase(...)` 移至任务循环顶部（`endpoint` 创建之后立即初始化）。
   - **Regression Test**: `test_targeted_audit_contract.py`。

---

## 16. Do Not Repeat
- ❌ **严禁使用 `sed` 按行号盲插代码，严禁使用跨行贪婪正则 (`re.DOTALL`) 替换类方法**；
- ❌ **严禁在 Python 修复脚本中嵌套未转义的三引号 `"""..."""`**（会导致 `SyntaxError`）；
- ❌ **严禁在未用 `grep` 或 `inspect.sh` 查看函数真实签名前盲猜关键字参数名**；
- ❌ **严禁向用户输出多行拼接的 `python -c "..."` 命令**（所有探测逻辑必须写成独立脚本放入 `tmp/`）；
- ❌ **严禁在日常单步测试脚本中擅自捆绑重写 `HANDOFF.md`**（仅在用户明确下达生成交接文档指令时执行）；
- ❌ **严禁在 `dataclass` 的 `__init__` 上直接用 `patch.object` 挂载带 `self` 的 spy 函数**（应拦截 `@classmethod from_candidate`）。

---

## 17. Invariants
1. **Single Source of Truth (P01)**: 物理网络返回的 `raw_bytes` 与 `content_hash` 是唯一真值源；图谱、Finding、SARIF、OpenVEX 均为只读单向投影。
2. **Attempt Count Invariant (S4)**: `attempts_count == len(case.attempts)`，严禁维护第二套自增计数器。
3. **Causal Verification Order (G5)**: 初创 `FindingRecord` 必须为 `Verdict.NEEDS_VALIDATION` 且 `severity=None`；未经独立复验通过，严禁置为 `CONFIRMED`。
4. **Original Invariant Provenance (G4)**: 进入 `FreshSandboxVerifier.verify_poc` 的必须是原始 `SecurityInvariant`，严禁使用硬编码 `dummy_inv`。
5. **Secure TLS Default (G1/G1b)**: `ToolExecutionPolicy.verify_tls` 默认必须为 `True`。
6. **Separation of Technical Truth & Bounty Eligibility (P05)**: `BountyEligibilityGate` 打回（如重复漏洞）绝不篡改底层 `FindingRecord.verdict == CONFIRMED` 的技术事实。

---

## 18. Open Issues
- `[ISSUE-01]` **临时探针文件清理**:
  - **Impact**: `tmp/` 目录下存留了本轮会话用于源码考古与迁移的临时脚本（如 `tmp/extract_*.py`, `tmp/fix_*.py`），虽被 `.gitignore` 忽略且不影响测试，但需清理以保持工作区整洁。
  - **Next Verification**: 在 `NEXT SINGLE ACTION` 中执行 `rm -f tmp/*.py` 并运行三语言联调测试确认无任何生产代码依赖 `tmp/`。

---

## 19. Environment / Toolchain
- **OS**: Linux Mint 22.3 Cinnamon (POSIX x86_64)
- **Python**: `3.12.3` (Managed exclusively via `uv`, virtualenv at `python/.venv`)
- **Pytest**: `pytest 9.1.1` (Configured in `python/pyproject.toml`, `pythonpath = ["packages/core/src"]`)
- **Rust**: `cargo` / `rustc` supporting Edition 2024, Workspace Resolver 3 (`rust-toolchain.toml`: channel = `stable`)
- **Node.js**: `>=22.18.0` with `pnpm` workspace (`node/packages/core`)
- **Local ONNX Model**: `models/invar-intent-0.6b-v2` (`system_one_unified.onnx` + `tokenizer.json`)

---

## 20. Roadmap
- **S0~S8**: 宪法锁定、发现契约、独立复核、赏金门禁、证据内核、身份与范围、工具网关、纯函数研究循环、只读战报投影 ➔ **`[DONE]`**
- **S9 Track A**: 本地确定性测试桩全链路 E2E 基准与主控管线 (`run_targeted_audit.py`) ➔ **`[DONE]`**
- **S10**: 生产硬化、断点自愈 (`AuditCheckpoint`)、微观追踪 (`ExecutionTraceRecorder`) 与跨轮次对账 (`MultiRunReconciler`) ➔ **`[DONE]`**
- **S11**: OpenSSF OpenVEX 0.2.0 声明、赏金 PoC 飞轮与 G1~G5 生产真理加固 ➔ **`[DONE]`**
- **Cross-Language IPC**: Rust `crates/core` 主控与 Python Stdio Worker 双引擎合体 ➔ **`[DONE]`**
- **Next Phase (Operational Readiness)**: 三语言工作区联合回归验收、清理临时探针、由人工操作员按需启动受控金丝雀任务 ➔ **`[CURRENT]`**

---

## 21. Recovery Protocol
新 AI 接手后，必须严格按以下顺序恢复工程上下文：
1. 完整读取本 `HANDOFF.md`，重点审阅 **Section 15 (Pitfall Registry)** 与 **Section 16 (Do Not Repeat)**；
2. 检查真实源码目录结构，确认与 **Section 9** 一致；
3. 执行 **NEXT SINGLE ACTION** 验证三语言工作区（Python 197 passed + Rust 15 passed + Node smoke test）处于 Last Known Good State；
4. 若任何测试失败，优先使用 `grep -n` 或 `bash tools/context/inspect.sh` 检查真实源码，严禁凭空猜测修复。

---

## 22. AI Collaboration Protocol
- **语言与术语規範**：默认使用中文沟通；专业技术术语首次出现时标注 `中文 (English)`，源码与路径保持纯正英文。
- **单步原子推进 (Single-Step Engineering Action)**：每次交互只推进一个明确、闭环的工程动作，严禁一次性倾倒跨越多层级的未验证代码。
- **彻底消灭手工操作**：严禁要求用户手动创建、打开或复制粘贴源码文件；所有写入与测试必须通过非交互式 Bash 脚本 (`cat << 'EOF' > ...`) 交付。
- **剪贴板零摩擦管道 (xclip 统治法则)**：所有需要用户回传终端输出的命令，末尾必须挂载 `2>&1 | tee /dev/tty | xclip -sel clip`，以便用户直接按 `Ctrl + V` 回传完整第一手日志。
- **Python 隔离铁律**：严禁使用系统全局 `python3` 或 `pip`，一切 Python 执行必须通过 `uv run` 调度；严禁输出 `python -c` 单行复杂命令。

---

## 23. Security / Sensitive Data Boundary
- `[FACT]` 本档案与代码库中不包含任何真实生产凭据、私钥或未脱敏的 Cookie / Bearer Token。
- `[FACT]` 所有物理发包凭据在运行时均通过 `CurlToolAdapter` 的 `0600` 临时文件 (`-K`) 注入并在 `finally` 块中物理销毁；所有落盘日志均经过 `axiom.audit.trace.sanitize` 自动脱敏为 `<REDACTED>`。
- `[DECISION]` 自动化测试与 CI 验证 100% 绑定于本地回环测试桩 (`LocalFixtureServer` on `127.0.0.1`) 或内存 Mock，严禁在自动化测试中触碰外部真实域名。

---

## 24. Reproducibility Status
**`FULLY REPRODUCIBLE` (100% 完全可复现)**
- **依据**：
  1. Python 域全部 42 个核心模块与 41 个测试文件（197 项测试）均在本地虚拟环境 (`python/.venv`) 中离线确定性通过；
  2. Rust 域 `crates/core` 全部 15 项单元、契约与跨语言子进程管道测试均在本地确定性通过；
  3. 无任何外部未决网络依赖或缺失的私有依赖包。

---

## 25. Handoff Self-Check
- [x] 一个新 AI 是否知道当前到底在做什么？（完成全武器库迁移后的三语言工作区联调验收与 `tmp/` 探针清理）
- [x] 一个新 AI 是否知道最后一次成功状态？（Python 197 passed in 15.54s + Rust 15 passed）
- [x] 一个新 AI 是否知道最后修改了哪些文件？（已详列于 Section 9 Changed Files）
- [x] 一个新 AI 是否知道为什么这么设计？（已详列于 Section 11 Architecture Decisions）
- [x] 一个新 AI 是否知道哪些行为不能破坏？（已详列于 Section 16 & 17 Invariants）
- [x] 一个新 AI 是否知道当前唯一下一步？（已明确于 Section 4 Next Single Action）
- [x] 一个新 AI 是否知道当前阶段不能做什么？（已明确于 Section 6 Out of Scope）
- [x] 一个新 AI 是否知道如何运行测试？（`cd python && uv run pytest -v` 及 `cargo test --package axiom-core`）
- [x] 一个新 AI 是否知道哪些信息尚未确定？（已明确于 Section 18 Open Issues）
- [x] 一个新 AI 是否能够在源码缺失部分情况下依据文档继续恢复？（是，核心契约、签名陷阱与数据流均已精确记录）


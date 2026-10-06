# AI Development Handoff Specification

> **Document purpose**
>
> This file is an engineering state snapshot, not a meeting summary, README, or conversation transcript.
> A new AI session must be able to use this document together with the current source tree, tests, configuration, and architecture documents to recover the project state without guessing, redesigning previously settled decisions, or repeating completed work.
>
> **State model**: `[FACT] / [DECISION] / [DERIVED] / [ASSUMPTION] / [UNKNOWN] / [TODO]`.
>
> **Critical rule**: when this file conflicts with newer, directly verifiable source/test/command evidence, do not guess. Record the conflict and prefer the newest verifiable evidence.

---

## 0. Handoff Metadata

| Item | Value | Level | Evidence / Notes |
|---|---|---|---|
| Project | Axiom | `[FACT]` | Repository metadata and project docs |
| Current project family | Security Research Capability Platform | `[DECISION]` | D1 architecture decision frozen in current architecture-alignment session |
| Historical identity | Clean-Room Security Cognitive OS / canonical security-research engine | `[FACT]/[HISTORICAL]` | Existing `HANDOFF.md`, `docs/ai/Axiom 开发总路线图.md`, `docs/ai/Axiom架构白皮书.md` |
| Canonical root | `/home/zhz/Axiom` | `[FACT]` in source snapshot | Existing handoff metadata; actual repository root was not mounted in this execution environment |
| Golden Reference | `/home/zhz/Invar` | `[FACT]` in source snapshot | Existing handoff; Invar is source archaeology / contract oracle only |
| Source snapshot date | `2026-10-06 12:02 JST` | `[FACT]` | Previous repository `HANDOFF.md` |
| Handoff refresh date | `2026-10-06` | `[FACT]` | Current session date |
| Current branch | `UNKNOWN` | `[UNKNOWN]` | Git repository was not accessible from the current execution environment |
| Current commit | `UNKNOWN` | `[UNKNOWN]` | Git repository was not accessible from the current execution environment |
| Current git working-tree status | `UNKNOWN` | `[UNKNOWN]` | Must be checked from the actual repository before source modification |
| Python workspace version | `0.1.0` | `[FACT]` | `python/pyproject.toml` |
| Python core package | `axiom-core 0.1.0` | `[FACT]` | `python/packages/core/pyproject.toml` |
| Rust workspace version | `0.1.0` | `[FACT]` | `Cargo.toml` |
| Rust crate | `axiom-core 0.1.0` | `[FACT]` | `crates/core/Cargo.toml` |
| Node package | `@axiom/node-core 0.1.0` | `[FACT]` | `node/packages/core/package.json` |
| Current architecture phase | Architecture Alignment | `[DECISION]` | D1 frozen; D2 is next architecture decision |
| Implementation status | Existing S0–S11 / Rust-Python IPC implementation exists in source snapshot | `[FACT]` | Existing `HANDOFF.md`; this does **not** mean final architecture is frozen |
| Final Roadmap status | Not generated yet | `[DECISION]` | Blocked until D2–D7 are frozen |

### Important handoff freshness rule

The previous repository `HANDOFF.md` contained an older operational objective: three-language regression plus `tmp/` cleanup. That objective is now **historical/stale** relative to the current architecture-alignment state.

This document supersedes the prior `CURRENT MISSION`, `CURRENT OBJECTIVE`, and `NEXT SINGLE ACTION` for future AI continuation. Historical test baselines and historical implementation facts are retained below as evidence.

---

# 1. Project Identity

## 1.1 What Axiom is

`[DECISION — D1 FROZEN]`

> **Axiom is a Security Research Capability Platform for Pi Agent.**

Axiom provides specialized, bounded, evidence-grounded security research capabilities through:

```text
Axiom
├── Skills
├── Tools
├── Research Engine
└── Core
```

Semantic layers:

```text
Platform
= overall Axiom product/capability boundary

Research Engine
= bounded research capability: hypothesis handling, experiment planning,
  bounded research-state transitions, and execution orchestration inside policy

Core
= execution / policy / physical-evidence / technical-truth boundary
```

## 1.2 What Axiom is not

`[DECISION — D1 FROZEN]`

Axiom is not:

- General Agent
- Conversation Agent
- Autonomous Assistant
- Independent Agent Runtime
- A general-purpose autonomous research entity

The architecture must not create a second general agent behind Pi by merely renaming an agent-like loop as `Brain`, `Planner`, `Controller`, `ResearchLoop`, or `IntelligenceEngine`.

## 1.3 Axiom vs Pi

`[DECISION — D1 FROZEN]`

The authoritative control split is:

```text
Human
  └─ Authorization / Final Submission Approval

Pi Agent
  └─ General Research Goal / Direction

Axiom
  └─ Bounded Research Execution

Axiom Core / Policy
  └─ Physical / Scope / Policy Boundary

Oracle / Independent Verification
  └─ Technical Truth Evaluation
```

Core principle:

> **Axiom may control bounded execution, but it must not own independent research intent.**

## 1.4 Desktop / Tauri position

`[DECISION — D1 FROZEN]`

Axiom Core is the canonical headless capability. Desktop/Tauri, if built in the future, is an optional Operator / Projection Surface.

It must never become:

```text
Second Runtime
Second Physical Executor
Second Evidence Store
Second State Owner
Second Truth Engine
```

The concrete Desktop product design is intentionally deferred to a future architecture decision.

## 1.5 LLM position

`[DECISION — D1 FROZEN / DEFERRED DETAIL]`

Frozen now:

```text
Axiom does not own an Independent Agent Runtime.
```

Not frozen in D1:

```text
Whether Axiom may use bounded model-assisted capabilities in the future.
```

A future model-assisted flow would still require deterministic schema/policy validation before physical execution. Do not prematurely convert this deferred question into an implementation commitment.

## 1.6 State / memory position

`[DECISION — D1 FROZEN BOUNDARY / DEFERRED OWNERSHIP]`

Axiom may maintain bounded research state, such as task state, experiment state, hypothesis state, and evidence references.

Axiom must not silently evolve that state into general-purpose autonomous memory or an independent long-term agent memory system.

Exact ownership and lifecycle of `ResearchGraph`, hypothesis state, run state, and related objects are deferred to D3 + D6.

---

# 2. Current Mission

`[DECISION]`

The project is currently in **Architecture Alignment**, not implementation.

The purpose of the current phase is to turn the accumulated implementation, source archaeology, tests, and two-sided AI architectural review into a frozen canonical architecture before generating the final implementation roadmap.

The current decision chain is:

```text
D1  Product Boundary                         FROZEN
D2  Pi ↔ Axiom Skill / Tool Contract       OPEN   ← current
D3  Research Engine ↔ Core                  OPEN
D4  Rust / Python / Node Ownership          OPEN
D5  Single Physical Execution Path          OPEN
D6  Evidence / Verification / Finding      OPEN
D7  Real Authorized Target MVP              OPEN

D1–D7 all FROZEN
        ↓
Canonical Architecture
        ↓
ADR Register
        ↓
Final Roadmap
        ↓
Implementation
```

## Critical process decision

`[DECISION]`

**No implementation work begins merely because a module already exists.** Existing code is evidence and migration material, not a vote on the final architecture.

The final `AXIOM-ROADMAP.md` must be derived from frozen architecture decisions, not reverse-engineered from the current directory structure.

---

# 3. CURRENT OBJECTIVE

`[TODO]`

## D2 — Freeze the formal Pi ↔ Axiom Skill / Tool Contract boundary.

D2 must define, with evidence from the existing source and tests:

```text
Who selects a Skill?
Who owns Skill lifecycle?
What exactly does a Skill contain?
What may a Skill request?
What is a Tool?
Who validates Tool input?
Who owns Tool execution permission?
What may flow from Pi into Axiom?
What may flow from Axiom back to Pi?
What is the canonical schema at the boundary?
Where are scope / identity / policy checks applied?
Can Pi bypass Skill/Tool contracts?
Can Skill directly perform physical I/O?
Can Tool be called outside the canonical gateway?
```

D2 is an architecture/source-inspection task first. It is not permission to redesign the Skill or Tool implementation before the contract is frozen.

---

# 4. NEXT SINGLE ACTION

`[TODO]`

> **Current unique next action: perform source inspection of the existing Skill and Tool contracts and their tests, then return the concrete evidence needed to close D2.**

The inspection must cover, at minimum:

```text
python/packages/core/src/axiom/skills/contracts.py
python/packages/core/src/axiom/skills/registry.py
python/packages/core/src/axiom/skills/operators.py
python/packages/core/src/axiom/tools/contracts.py
python/packages/core/src/axiom/tools/transport.py
python/packages/core/src/axiom/tools/curl_adapter.py
python/tests/test_skill_contracts.py
python/tests/test_typed_operators.py
python/tests/test_tool_contracts.py
python/tests/test_curl_adapter.py
python/tests/test_http_transport.py
```

Also inspect the actual `.agents/skills/*/SKILL.md` files in the real repository, because the packaged source snapshot contains their directory entries but not their full file bodies.

### D2 output required after inspection

Produce a decision table covering:

```text
Boundary element
Producer / owner
Consumer
Input schema
Output schema
Failure behavior
Side effects
Authority
Security gate
Current evidence
Open ambiguity
```

Do **not** modify source code as part of this action unless an existing contract cannot be understood without a minimal test-only probe.

---

# 5. CURRENT SCOPE

## 5.1 Architecture scope

Current scope is limited to:

- Pi ↔ Skill interface semantics
- Pi ↔ Tool interface semantics
- Skill metadata and SOP semantics
- Skill Registry ownership and selection semantics
- Typed Operator boundary
- ToolRequest / ToolResult boundary
- Scope / Identity / Policy gate placement around Tool use
- Canonical physical execution handoff semantics
- Serialization and compatibility at the Pi/Axiom capability boundary

## 5.2 Source scope

Primary source files:

```text
python/packages/core/src/axiom/skills/contracts.py
python/packages/core/src/axiom/skills/registry.py
python/packages/core/src/axiom/skills/operators.py
python/packages/core/src/axiom/tools/contracts.py
python/packages/core/src/axiom/tools/transport.py
python/packages/core/src/axiom/tools/curl_adapter.py
```

Primary tests:

```text
python/tests/test_skill_contracts.py
python/tests/test_typed_operators.py
python/tests/test_tool_contracts.py
python/tests/test_curl_adapter.py
python/tests/test_http_transport.py
```

Supporting architecture evidence:

```text
/.agents/skills/**/SKILL.md
docs/ai/防偏航铁律.md
docs/ai/Axiom 开发总路线图.md
docs/ai/Axiom架构白皮书.md
```

## 5.3 Current implementation authority

Existing implementation facts remain authoritative where directly test-backed, but they do not override D1 or future ADRs.

---

# 6. OUT OF SCOPE

During D2, do **not**:

- implement D3 Research Engine ↔ Core redesign;
- redesign `ResearchGraph` ownership;
- redesign canonical Evidence / Verification / Finding models (D6);
- decide Rust/Python/Node ownership beyond what is necessary to understand the existing D2 boundary (D4);
- create a new physical executor;
- create a new HTTP transport;
- create a Browser execution path;
- add a second Tool Gateway;
- introduce a new Agent framework;
- introduce a General Agent Runtime inside Axiom;
- create Desktop/Tauri implementation;
- create a new report schema;
- create an evidence database;
- perform a large-scale package move;
- perform performance optimization unrelated to the contract boundary;
- clean unrelated technical debt;
- start an Authorized Live Canary;
- start a new bounty-platform integration;
- generate the final implementation roadmap yet.

### Special prohibition

If a proposed change cannot be justified as a direct D2 contract clarification, do not implement it during D2.

---

# 7. LAST KNOWN GOOD STATE

## 7.1 Source snapshot LKG

`[FACT]` from the repository handoff snapshot dated `2026-10-06 12:02 JST`:

```text
Python:
  cd python && uv run pytest -v
  → 197 passed
  → 0 failed
  → 0 errors
  → 0 warnings

Rust:
  cargo test --package axiom-core
  → 15 passed
  → 0 failed
  → 0 errors
  → 0 warnings
```

The source handoff reported approximately 15 Rust tests across unit, smoke, contract, process-executor, and pipeline E2E coverage.

## 7.2 Important limitation of this refresh

`[FACT]`

The actual `/home/zhz/Axiom` repository was **not mounted/accessibly reachable in the current execution environment used to generate this handoff**. Therefore this session did **not** rerun the test suites and did **not** independently verify the current Git working tree.

Do not rewrite the LKG numbers as “freshly executed now”. They are the latest directly recorded project baseline available in the supplied project snapshot.

## 7.3 Recovery anchor

The LKG is the recovery anchor for source regressions. If a new change causes a failure, first compare against:

```text
Python 197 passed / 0 warnings
Rust 15 passed / 0 warnings
```

Then inspect the relevant source/test contract before attempting a fix.

---

# 8. COMPLETED WORK

The following items are recorded as completed in the supplied project snapshot. Status means “implemented and test-backed in the source snapshot”, not “final architecture cannot later refine the boundary”.

| Item | Status | Evidence | Files | Notes |
|---|---|---|---|---|
| S1 Finding Contract | `DONE` | `python/tests/test_finding_record.py` | `axiom/findings/models.py` | Candidate / FindingRecord / schema contract exists |
| S2 Verification & Promotion | `DONE` | `test_verification_and_promotion_gate.py`, `test_fresh_verifier_contract.py` | `axiom/gates/verification.py`, `axiom/verifier/fresh_verifier.py` | Independent verification and PromotionGate are test-backed |
| S3 Bounty Eligibility | `DONE` | `test_bounty_eligibility_gate_contract.py` | `axiom/gates/bounty_eligibility.py` | Technical truth and bounty eligibility are separated |
| S4 Canonical Evidence Kernel | `DONE` | `test_cross_run_evidence_isolation_contract.py`, `test_research_evidence_all.py` | `axiom/evidence/*` | Attempt-count and cross-run evidence isolation are test-backed |
| S5 Scope / RoE / Identity | `DONE` | `test_roe_enforcement_gate_contract.py`, `test_identity_matrix_contract.py` | `axiom/brain/scope.py`, `identity.py` | Scope and identity abstractions exist |
| S6 Tool Gateway / Transport | `DONE` | `test_tool_contracts.py`, `test_curl_adapter.py`, `test_http_transport.py` | `axiom/tools/*` | Single HTTP gateway path and credential isolation are test-backed |
| S7 Research Loop | `DONE` | `test_agent_loop_types_contract.py`, `test_research_loop_contract.py` | `axiom/brain/loop_types.py`, `research_loop.py`, `axiom/oracle/transform.py` | Pure loop and event contracts exist |
| S8 Reporting / SARIF | `DONE` | `test_bounty_submission_package_contract.py`, `test_reporting_projections_contract.py` | `axiom/reporting/*` | Reporting is projection-oriented |
| S9 Track A E2E | `DONE` | `test_benchmark_track_a_e2e.py`, `test_targeted_audit_contract.py` | `python/scripts/run_targeted_audit.py` | LocalFixtureServer path reaches evidence/verification/report projection |
| S10 Audit hardening | `DONE` | `test_audit_checkpoint_contract.py`, `test_execution_trace_contract.py`, `test_multi_run_continuity.py` | `axiom/audit/*` | Checkpoint, trace, reconciliation are test-backed |
| S11 OpenVEX / flywheel / truth hardening | `DONE` | `test_knowledge_promoter_contract.py`, `test_bounty_poc_flywheel_contract.py`, `test_production_truth_hardening_contract.py` | `axiom/reporting/knowledge.py` + related | Production truth hardening and delivery artifacts exist |
| Rust/Python Stdio IPC | `DONE` | Rust contract + E2E tests | `crates/core/*`, `axiom/recon/*worker.py` | Rust orchestrates Python workers through JSON/stdin/stdout |
| D1 Product Boundary | `DONE / FROZEN` | Current two-sided architecture alignment decision | Architecture state, not yet encoded in a new ADR file | Defines Platform / Engine / Core, control ownership, headless core, desktop projection boundary |

### Important distinction

`[DERIVED]`

“S0–S11 implemented” does **not** mean “the final architecture is frozen”. Architecture alignment is a separate state machine from implementation maturity.

---

# 9. CHANGED FILES

## 9.1 Historical additions recorded by the previous handoff

These files were recorded as added during the prior implementation/migration phase:

```text
python/packages/core/src/axiom/reporting/__init__.py
python/packages/core/src/axiom/reporting/models.py
python/packages/core/src/axiom/reporting/projector.py
python/packages/core/src/axiom/reporting/knowledge.py
python/packages/core/src/axiom/audit/__init__.py
python/packages/core/src/axiom/audit/checkpoint.py
python/packages/core/src/axiom/audit/trace.py
python/packages/core/src/axiom/audit/multi_run.py
python/packages/core/src/axiom/recon/research_adapter.py
python/packages/core/src/axiom/recon/research_worker.py
python/scripts/run_targeted_audit.py
python/tests/test_bounty_submission_package_contract.py
python/tests/test_reporting_projections_contract.py
python/tests/test_benchmark_track_a_e2e.py
python/tests/test_targeted_audit_contract.py
python/tests/test_audit_checkpoint_contract.py
python/tests/test_execution_trace_contract.py
python/tests/test_knowledge_promoter_contract.py
python/tests/test_bounty_poc_flywheel_contract.py
python/tests/test_production_truth_hardening_contract.py
python/tests/test_multi_run_continuity.py
crates/core/src/orchestrator.rs
crates/core/tests/orchestrator_contract_test.rs
crates/core/tests/process_executor_contract_test.rs
crates/core/tests/pipeline_e2e_test.rs
```

## 9.2 Historical modifications recorded by the previous handoff

```text
python/packages/core/src/axiom/oracle/transform.py
python/packages/core/src/axiom/brain/hypothesis.py
python/packages/core/src/axiom/brain/identity.py
python/packages/core/src/axiom/gates/verification.py
python/packages/core/src/axiom/findings/models.py
python/packages/core/src/axiom/recon/ast_worker.py
python/tests/test_research_loop_contract.py
python/tests/test_identity_matrix_contract.py
crates/core/Cargo.toml
crates/core/src/lib.rs
```

The previous handoff records these as specific fixes or contract alignments; see Section 15 for their failure roots.

## 9.3 Current session modifications

`[FACT]`

No production source, tests, or configuration were intentionally modified during the current architecture-alignment conversation.

This refreshed `HANDOFF.md` is the only artifact being generated for the current handoff operation.

## 9.4 Current working-tree status

`[UNKNOWN]`

Because the actual repository was not accessible in the current execution environment, the following are unknown until a fresh `git status --short --branch` is run in `/home/zhz/Axiom`:

- uncommitted source changes
- staged changes
- untracked files
- current branch
- current commit

Do not assume a clean tree.

## 9.5 Structure contract

Existing directory boundaries are an engineering contract:

```text
crates/          Rust systems / native capability
python/          Python research / data / evaluation / security contracts
node/            Node.js / TypeScript harnesses / extensions / tooling
configs/         Declarative configuration
scripts / tools/ Developer tooling
artifacts/       Generated outputs
models/          External/large model assets
memory/data/     Target-scoped runtime or research data as defined by repository

docs/            Durable architecture / AI handoff knowledge
```

Do not collapse language boundaries or place shared implementation in ad-hoc root-level language directories.

---

# 10. CURRENT ARCHITECTURE

## 10.1 Canonical capability boundary

```text
                         HUMAN
                  Authorization / Approval
                           │
                           ▼
                        PI AGENT
                           │
                Research Goal / Direction
                           │
                           ▼
              AXIOM SECURITY RESEARCH CAPABILITY
                           │
        ┌──────────────────┼──────────────────┐
        │                  │                  │
      Skills             Tools          Research Engine
        │                  │                  │
        └──────────────────┼──────────────────┘
                           │
                           ▼
                      AXIOM CORE
                           │
          ┌────────────────┼────────────────┐
          │                │                │
        Scope            Policy          Identity
          │                │                │
          └────────────────┼────────────────┘
                           │
                    Tool Gateway
                           │
                SINGLE PHYSICAL PATH
                           │
                           ▼
                 Physical Execution
                           │
                           ▼
                     Raw Artifact
                           │
                           ▼
                       Evidence
                           │
                           ▼
                        Oracle
                           │
                           ▼
                      Candidate
                           │
                           ▼
              Independent Verification
                           │
                           ▼
                        Finding
                           │
                           ▼
                 Bounty Eligibility
                           │
                           ▼
                Submission Package
                           │
                           ▼
                    HUMAN APPROVAL
```

## 10.2 Existing concrete runtime path

`[FACT]` from source snapshot:

```text
Rust orchestrator
  ↓ POSIX Stdio JSON
Python AST worker / Research worker
  ↓
Python research pipeline
  ↓
Scope / RoE
  ↓
run_research_loop
  ↓
HttpTransport
  ↓
CurlToolAdapter
  ↓
Raw bytes / ToolResult
  ↓
Evidence / Oracle / Finding
  ↓
FreshSandboxVerifier
  ↓
PromotionGate
  ↓
BountyEligibilityGate
  ↓
ReportProjector / KnowledgePromoter / Submission Package
```

Existing Rust entry points are visible in `crates/core/src/orchestrator.rs`:

```text
ResearchTask
ResearchDecision
ResearchResult
AuditReport
ResearchExecutor
ResearchOrchestrator
ProcessAstExtractor
ProcessResearchExecutor
```

The Rust/Python boundary uses serialized JSON over process stdin/stdout and is covered by contract/E2E tests.

## 10.3 Existing single HTTP path

`[FACT]`

`HttpTransport` is documented as the canonical HTTP facade. It constructs `ToolRequest` and delegates actual physical execution to `CurlToolAdapter`.

`CurlToolAdapter` performs the final Scope/RoE check, scheme check, credential isolation, physical curl invocation, raw-byte collection, and result construction.

No new parallel HTTP executor may be created.

## 10.4 Research state vs truth

`[DECISION]`

Research planning / hypothesis / graph state is subordinate to physical evidence. It must never become a second source of truth.

Existing architecture documents explicitly treat `ResearchGraph`, `Finding`, `Report`, UI, and knowledge objects as projections rather than independent truth sources.

---

# 11. ARCHITECTURE DECISIONS

## AD-01 — D1 Product Boundary

**Status:** `FROZEN`

**Decision**

```text
Axiom = Security Research Capability Platform
Research Engine = bounded research capability
Core = execution / policy / physical-evidence / technical-truth boundary
```

**Why**

This separates the product boundary from the internal bounded research mechanism and prevents the Research Engine from being mistaken for a second general Agent.

**Alternatives rejected**

- Axiom as a General Agent
- Axiom as an independent autonomous assistant
- Axiom as only a low-level HTTP engine
- Axiom as a second LLM runtime

**Evidence**

Current two-sided architecture alignment decision plus existing architecture documents and source topology.

**Do not revert unless**

A new architecture decision is explicitly recorded with stronger evidence and approved through the architecture-alignment process.

---

## AD-02 — General research intent belongs outside Axiom

**Status:** `FROZEN`

**Decision**

Pi owns general research goal and direction. Axiom owns bounded execution inside the authorized research space.

**Why**

Prevents an implicit second Agent even when Axiom contains Planner / Controller / Loop components.

**Alternatives rejected**

- Axiom autonomously generating long-lived research goals
- Axiom autonomously expanding Scope
- Axiom independently maintaining a general agent lifecycle

**Evidence**

D1 Control Ownership Test established during architecture alignment.

**Do not revert unless**

D1 itself is deliberately reopened through an explicit ADR change.

---

## AD-03 — Human owns authorization and final submission

**Status:** `FROZEN`

**Decision**

Axiom can prepare a technically grounded submission package; Human remains the final authorization and submission authority.

**Why**

Separates automated evidence preparation from external-platform side effects and final human judgment.

**Alternatives rejected**

- Axiom autonomous platform submission
- Axiom autonomous account/session management for final submission

**Evidence**

Existing submission/reporting contracts plus D1 alignment.

**Do not revert unless**

A future platform-integration ADR explicitly changes the authority boundary.

---

## AD-04 — Desktop is optional projection/operator surface

**Status:** `FROZEN boundary / deferred product design`

**Decision**

Axiom Core remains headless and canonical. Future Desktop/Tauri may exist only as a projection/operator surface.

**Why**

Preserves one runtime, one evidence store, one truth chain, and one physical execution path.

**Alternatives rejected**

- Desktop as canonical runtime
- Desktop-owned evidence store
- Desktop-owned verdict engine
- Desktop-owned physical executor

**Evidence**

Existing headless architecture plus D1 alignment.

**Do not revert unless**

A separate architecture decision explicitly changes the product/runtime boundary.

---

## AD-05 — Independent Agent Runtime is prohibited

**Status:** `FROZEN`

**Decision**

Axiom must not become a second General Agent runtime. Future bounded model-assisted capabilities remain a deferred decision, provided they do not create an independent Agent lifecycle or source of truth.

**Why**

Separates “model-assisted capability” from “independent agent authority”.

**Alternatives rejected**

- Axiom-managed general agent loop with independent long-lived goals
- Axiom-owned general agent memory
- model assertion as technical truth

**Evidence**

D1 alignment and existing architecture invariants that prohibit LLM-generated technical truth.

**Do not revert unless**

The product identity is intentionally reopened.

---

## AD-06 — Architecture decisions precede final roadmap

**Status:** `FROZEN`

**Decision**

Do not generate the final implementation roadmap until D1–D7 are frozen.

**Why**

Prevents current directory structure or existing implementation from silently defining future architecture.

**Alternatives rejected**

- “Write roadmap now and revise later”
- “Let implementation discover the architecture”

**Evidence**

Current architecture-alignment process.

**Do not revert unless**

The entire architecture-alignment methodology is explicitly replaced.

---

# 12. DATA / API / TYPE CONTRACTS

This section records contracts directly supported by the supplied source snapshot. D2 must extend it with the Pi ↔ Skill / Tool boundary.

## 12.1 Skill contract

`python/packages/core/src/axiom/skills/contracts.py`

### `SkillSurface`

Current known enum values:

```text
API
WEB
AUTH
NETWORK
```

### `SkillMetadata`

Known fields:

```text
name: str
description: str
surface: SkillSurface
attack_class: str
allowed_tools: List[str]
license: Optional[str]
compatibility: Optional[str]
disable_model_invocation: bool
triggers: List[str]
required_context: List[str]
success_conditions: List[str]
stop_conditions: List[str]
evidence_requirements: List[str]
extra_metadata: Dict[str, Any]
```

### `SkillDefinition`

Known fields:

```text
metadata: SkillMetadata
sop_markdown: str
source_path: Optional[str]
```

Known behavior includes:

```text
skill_id
matches_triggers(observed_signals)
```

## 12.2 Skill Registry contract

`python/packages/core/src/axiom/skills/registry.py`

Known operations:

```text
register(skill)
get(skill_id)
list_all()
match_skills(signals)
load_from_text(text, source_path=None)
load_from_directory(dir_path)
```

Current parser behavior documented in source includes:

- Markdown frontmatter parsing
- `name` and `description` required validation
- compatibility mapping from legacy `id` to `name`
- nested metadata handling
- `allowed-tools` / `allowed_tools` parsing
- source-path tracking

The actual `.agents/skills/**/SKILL.md` bodies were not present in the supplied source snapshot and must be read from the real repository before D2 is frozen.

## 12.3 Typed Operators

`python/packages/core/src/axiom/skills/operators.py`

Current families:

```text
F1 PathNormalizationOperator
F2 MethodTunnelOperator
F3 HeaderTrustOperator
```

The operators are designed as deterministic pure functions that produce typed `HttpSendSpec` values and do not directly perform network I/O.

Known method examples include:

```text
generate_specs(method, url, headers=None, ...)
```

## 12.4 Tool gateway contract

`python/packages/core/src/axiom/tools/contracts.py`

### `ToolType`

Current known enum values include:

```text
CURL
FFUF
NUCLEI
KATANA
HTTPX
PLAYWRIGHT
```

### `ToolExecutionStatus`

```text
SUCCESS
FAILED
TIMEOUT
PARSE_FAILURE
BLOCKED_BY_ROE
```

### `SecretHandle`

```text
handle_id: str
credential_ref: str
redacted_preview: str = "<REDACTED>"
```

### `HttpSendSpec`

Known fields:

```text
method: str
url: str
headers: Dict[str, str]
payload_bytes: Optional[bytes]
follow_redirects: bool
proxy_url: Optional[str]
```

The source describes this as a closed structure with no `extra_args` escape hatch.

### `ToolExecutionPolicy`

Known defaults:

```text
timeout_seconds = 10
verify_tls = True
max_response_bytes = 10 * 1024 * 1024
allowed_schemes = ("http", "https")
```

### `ToolRequest`

Known fields:

```text
tool_type: ToolType
spec: HttpSendSpec
policy: ToolExecutionPolicy
task_id: Optional[str]
principal_id: Optional[str]
```

### `ToolResult`

Known facts include:

```text
status: ToolExecutionStatus
raw_bytes: bytes
content_hash: str
status_code: Optional[int]
response_headers: Dict[str, str]
response_body_text: Optional[str]
is_binary: bool
latency_ms: float
redacted_command: str
command_fingerprint: str
error_message: Optional[str]
```

The source computes `content_hash` from the physical raw bytes.

## 12.5 HttpTransport contract

`python/packages/core/src/axiom/tools/transport.py`

`HttpTransport` is the canonical HTTP facade.

Known behavior:

```text
normalize method
↓
serialize JSON for POST/PUT/PATCH
or query params for GET/DELETE-style requests
↓
construct HttpSendSpec
↓
construct ToolExecutionPolicy(verify_tls=True)
↓
construct ToolRequest(tool_type=CURL)
↓
CurlToolAdapter.execute()
```

No parallel `requests`/`httpx` physical path is allowed by the current architecture contract.

## 12.6 Rust/Python ResearchTask contract

`crates/core/src/orchestrator.rs`

Known core fields include:

```text
task_id
endpoint_id
coverage_id
hypothesis_id
profile
method
path
```

Rust accepts a Python-compatible case/task identifier alias and legacy construction through `ResearchTask::from_legacy`.

## 12.7 Rust/Python ResearchResult contract

Known result fields include:

```text
task_id
status
attempts
decision
```

Decision includes a status/rationale pair in the source snapshot.

## 12.8 Current contract status

These are implemented contracts. They are not yet the fully frozen D2 Pi ↔ Skill / Tool protocol.

D2 must explicitly define the outer boundary around these existing primitives before any redesign.

---

# 13. ALGORITHMS / WORKFLOW

## 13.1 Canonical security research causal chain

`[DECISION]`

```text
Authorization
→ Scope / RoE
→ Typed Action
→ Tool Gateway
→ Physical Execution
→ Canonical Evidence
→ Truth Oracle
→ Candidate / Finding
→ Independent Verification
→ PromotionGate
→ BountyEligibilityGate
→ Submission Package
→ Human Approval
→ Manual Submission
```

## 13.2 Existing targeted audit flow

`[FACT]` from `python/scripts/run_targeted_audit.py`:

```text
Input
→ tasks.json + base URL + output directory + max tasks

Transform
→ determine target scope
→ compute plan_digest
→ create ResearchRun / CoverageLedger

Per task
→ create CoverageUnit + ResearchCase
→ begin execution trace
→ baseline request
→ deterministic denial classification
→ run_research_loop

If breakthrough
→ create FindingRecord as NEEDS_VALIDATION
→ obtain PoCSpecification and original SecurityInvariant
→ FreshSandboxVerifier
→ PromotionGate
→ BountyEligibilityGate

Persistence
→ execution.jsonl with flush/fsync
→ audit_checkpoint.json via atomic save

Projection
→ ReportProjector
→ submission/report deliverables
```

## 13.3 Research loop boundary

`[FACT]`

The existing loop is intended to be a deterministic state machine. It can choose bounded next experiments, but cannot define technical truth independently from physical evidence.

Conceptual state flow:

```text
Hypothesis
→ Candidate Action
→ Typed Action / Operator
→ Physical Result
→ Evidence
→ Oracle Evaluation
→ Updated Research State
→ Next bounded Action
```

## 13.4 Current D2 workflow

The D2 workflow is not implementation-first. It is:

```text
Read Skill contracts
→ read actual SKILL.md files
→ read Skill Registry
→ read Typed Operators
→ read Tool contracts
→ read Tool transport / executor
→ read related tests
→ map producer / consumer / owner
→ identify duplicate authority risks
→ freeze Pi ↔ Skill / Tool boundary
```

---

# 14. VERIFIED TESTS

## 14.1 Python baseline

`[FACT]` source snapshot result:

```text
cd python && uv run pytest -v
→ 197 passed in 15.54s
→ 0 failures
→ 0 warnings
```

## 14.2 Rust baseline

`[FACT]` source snapshot result:

```text
cargo test --package axiom-core
→ 15 passed
→ 0 failures
→ 0 warnings
```

## 14.3 High-value behavior contracts

| Test | Purpose | Behavior protected | Result in source snapshot |
|---|---|---|---|
| `test_finding_record.py` | Finding schema | Candidate → Finding lifecycle and schema constraints | PASS in 197-test baseline |
| `test_verification_and_promotion_gate.py` | Promotion truth | Self-verification rejection, independent verification, promotability | PASS |
| `test_fresh_verifier_contract.py` | Fresh verification | Isolated PoC reproduction semantics | PASS |
| `test_bounty_eligibility_gate_contract.py` | Commercial eligibility | Seven-question bounty gate without mutating technical truth | PASS |
| `test_cross_run_evidence_isolation_contract.py` | Evidence isolation | Prevent cross-run contamination | PASS |
| `test_research_evidence_all.py` | Evidence kernel | Evidence chain / attempt consistency | PASS |
| `test_roe_enforcement_gate_contract.py` | Scope/RoE | Block unauthorized actions before execution | PASS |
| `test_identity_matrix_contract.py` | Identity | Differential auth/tenant reasoning | PASS |
| `test_tool_contracts.py` | Tool schema | Typed ToolRequest / ToolResult contracts | PASS |
| `test_curl_adapter.py` | Physical transport | Credential isolation / raw artifact behavior | PASS |
| `test_http_transport.py` | HTTP facade | Single canonical transport semantics | PASS |
| `test_research_loop_contract.py` | Research loop | Deterministic multi-step research semantics | PASS |
| `test_benchmark_track_a_e2e.py` | Fixture E2E | End-to-end local physical evidence path | PASS |
| `test_targeted_audit_contract.py` | Production orchestration | Checkpoint/trace/report pipeline | PASS |
| Rust `orchestrator_contract_test.rs` | Cross-language contract | JSON round-trip / batching / decision context | PASS |
| Rust `pipeline_e2e_test.rs` | Rust→Python pipeline | AST extraction + worker execution + report contract | PASS |

## 14.4 Test discipline

- Do not delete a failing regression test merely to make CI green.
- Test behavior is part of the system contract.
- New contracts follow `Red → Green → Refactor`.
- Current architecture work must not silently change semantics that are not part of the active ADR.

---

# 15. FAILURE / PITFALL REGISTRY

## P-01 — Missing `urlunsplit` import

- **Problem**: `NameError: urlunsplit is not defined`.
- **Root Cause**: Mixed `urlparse/urlunparse` with `urlsplit/urlunsplit` without importing all required functions.
- **Wrong Approach**: Fix one import at a time without reading all call sites.
- **Correct Fix**: import the complete required function set.
- **Regression Test**: `test_research_loop_contract.py`.
- **Future Prevention**: inspect the full function usage before patching.

## P-02 — Mock transport matched F3 root URL before rewrite headers

- **Problem**: F3 path-rewrite test failed to reach breakthrough.
- **Root Cause**: root-path fallback executed before `X-Rewrite-URL` / `X-Original-URL` handling.
- **Wrong Approach**: Add another special-case after the fact without understanding condition order.
- **Correct Fix**: prioritize explicit rewrite headers, then root-path fallback.
- **Regression Test**: `test_research_loop_contract.py`.
- **Future Prevention**: inspect dispatch precedence before changing mocks.

## P-03 — Greedy multiline regex deleted adjacent class structure

- **Problem**: `CandidateConsolidator` import disappeared.
- **Root Cause**: `re.DOTALL` replacement matched beyond the intended method boundary.
- **Wrong Approach**: Cross-class source surgery with greedy regular expressions.
- **Correct Fix**: restore from git, then use exact anchors or rewrite the file.
- **Regression Test**: relevant finding-model suite.
- **Future Prevention**: never use broad `re.DOTALL` class-method replacement.

## P-04 — Guessed `FindingRecord.from_candidate` keyword arguments

- **Problem**: `TypeError` for unsupported `verification` / `verification_summary` kwargs.
- **Root Cause**: source signature was not inspected first.
- **Wrong Approach**: infer API from surrounding semantics.
- **Correct Fix**: inspect actual signature, instantiate first, then assign `finding.verification`.
- **Regression Test**: `test_bounty_poc_flywheel_contract.py`.
- **Future Prevention**: source inspection before signature-level changes.

## P-05 — `case` initialization happened after first use

- **Problem**: `UnboundLocalError` in targeted audit breakthrough branch.
- **Root Cause**: G4 code referenced `case.invariants` before `ResearchCase` existed.
- **Correct Fix**: instantiate `ResearchCase` immediately after endpoint creation.
- **Regression Test**: `test_targeted_audit_contract.py`.
- **Future Prevention**: preserve object lifecycle ordering in pipeline code.

## P-06 — Old handoff objective can cause future AI drift

- **Problem**: prior handoff still said the next action was three-language regression + `tmp` cleanup.
- **Root Cause**: architecture-alignment work happened after the previous handoff was written.
- **Correct Fix**: this handoff supersedes the old current objective while preserving its historical facts.
- **Regression Prevention**: always verify `CURRENT OBJECTIVE` against the newest architecture state before continuing work.

---

# 16. DO NOT REPEAT

1. Do not guess function/class signatures; inspect source first.
2. Do not infer current status from filenames or directory names alone.
3. Do not create a second executor, transport, evidence store, or truth engine.
4. Do not let a Skill call host/network APIs directly.
5. Do not let Brain/Planner bypass the canonical Tool Gateway.
6. Do not let a report projector re-scan, re-request, or re-decide vulnerability truth.
7. Do not use a UI, graph, report, or knowledge card as a second truth source.
8. Do not make a single-endpoint hardcoded special case part of production architecture.
9. Do not silently turn a bounded research controller into an independent Agent.
10. Do not turn Axiom research state into general-purpose autonomous memory without a dedicated ADR.
11. Do not create a Desktop/Tauri runtime that duplicates Core capabilities.
12. Do not use `sed`/greedy regex for broad source surgery without precise anchors and immediate tests.
13. Do not execute complex multi-line `python -c` one-liners as a debugging substitute.
14. Do not send real network requests during ordinary CI/unit testing.
15. Do not copy secrets, tokens, cookies, or private credentials into handoff documents.
16. Do not begin implementation merely because the roadmap contains a task.
17. Do not generate the final implementation roadmap while D2–D7 remain open.
18. Do not reopen D1 casually; change requires an explicit architecture decision.

---

# 17. INVARIANTS

## 17.1 Architecture invariants

1. **Axiom ≠ General Agent.**
2. **Pi owns general research intent/direction.**
3. **Axiom owns bounded research execution.**
4. **Human owns authorization and final submission approval.**
5. **Axiom Core remains the canonical headless execution/evidence boundary.**
6. **Desktop, if introduced, is projection/operator surface only.**
7. **No independent Axiom Agent Runtime.**

## 17.2 Truth invariants

8. Physical raw artifacts and evidence lineage are the source of technical truth.
9. ResearchGraph/Finding/Report/UI/KnowledgeCard are projections or evidence-derived domain records, not independent physical truth sources.
10. A `CONFIRMED` finding must have valid independent verification and traceable evidence.
11. Technical Truth and Bounty Eligibility remain separate decisions.
12. Reporting cannot create or mutate technical truth.

## 17.3 Physical execution invariants

13. All real network actions go through Scope/RoE + Identity/Policy + Tool Gateway + Physical Executor.
14. There must be one canonical physical execution path.
15. `HttpTransport` delegates physical HTTP execution to `CurlToolAdapter`.
16. TLS verification defaults to enabled (`verify_tls=True`).
17. Credentials must not enter process command-line arguments; current curl path uses temporary `-K` configuration with restrictive file permissions.

## 17.4 Evidence invariants

18. `attempts_count == len(attempts)`.
19. Evidence remains bound to run/task/attempt identity and content hash.
20. Cross-run evidence contamination must be rejected.
21. Initial finding state is `NEEDS_VALIDATION`; technical confirmation requires the intended verification sequence.
22. The original bound `SecurityInvariant` must be preserved into fresh verification; do not replace it with `dummy_inv` or equivalent placeholders.

## 17.5 Engineering invariants

23. Language boundaries are contractual: Rust in `crates/`, Python in `python/`, Node/TypeScript in `node/`.
24. Tests are behavior contracts, not optional documentation.
25. One logical engineering action at a time.
26. If the canonical owner / truth source / contract boundary cannot be proven, stop and inspect source instead of guessing.
27. Current architecture phase is authoritative; do not jump to future phases.

---

# 18. OPEN ISSUES

## D2 — Pi ↔ Skill / Tool Contract

**Impact:** Without a frozen boundary, the system can drift into duplicated capability ownership or direct Tool/HTTP access from Pi/Skill.

**Known:** Skill and Tool primitives already exist in Python and are test-backed.

**Unknown:** Exact canonical ownership and wire/semantic contract between Pi and those primitives.

**Next Verification:** Read actual Skill files, registry tests, tool contract tests, and map producer/consumer/authority.

---

## D3 — Research Engine ↔ Core

**Impact:** Could allow Planner/ResearchLoop/Graph state to evolve into an implicit Agent or duplicate truth layer.

**Known:** ResearchLoop, Planner, Brain, Graph and Core primitives exist.

**Unknown:** Final state ownership and exact authority boundary.

**Next Verification:** After D2, trace task/state ownership and execution handoff through concrete types and tests.

---

## D4 — Rust / Python / Node ownership

**Impact:** Could create duplicate orchestration, domain truth, or execution paths.

**Known:** Rust currently owns a process-level orchestration/IPC role; Python owns domain research logic; Node currently exposes a small stable package boundary.

**Unknown:** Final long-term ownership contract for each language.

**Next Verification:** Audit capabilities by responsibility, not by language preference.

---

## D5 — Single physical execution path

**Impact:** Second executor/transport/browser path would break evidence lineage and security invariants.

**Known:** Current HTTP path is `HttpTransport → CurlToolAdapter`.

**Unknown:** Whether every future external tool capability is fully constrained to this same canonical path and what the browser boundary will be.

**Next Verification:** Capability-level execution-path audit.

---

## D6 — Canonical Evidence / Verification / Finding model

**Impact:** Multiple truth copies would make confirmation and reporting non-auditable.

**Known:** Raw bytes, content hash, EvidenceRecord, Findings, Verification, Promotion, and Bounty Eligibility contracts already exist.

**Unknown:** Final canonical model and ownership rules after architecture alignment.

**Next Verification:** Full source/model graph audit across evidence → oracle → verification → finding → submission.

---

## D7 — Real Authorized Target MVP

**Impact:** Without a vertical slice, the final roadmap may optimize existing modules rather than prove the real product boundary.

**Known:** Local deterministic fixture E2E is documented as working; authorized live testing is a separate track.

**Unknown:** Final MVP slice, target contract, identity matrix, skill/tool chain, and acceptance criteria.

**Next Verification:** Define after D2–D6 freeze, using an explicitly authorized target and explicit RoE.

---

# 19. ENVIRONMENT / TOOLCHAIN

## 19.1 Project environment recorded in source snapshot

| Component | Recorded value | Level |
|---|---|---|
| OS | Linux Mint 22.3 Cinnamon, POSIX x86_64 | `[FACT]` from previous handoff |
| Python | 3.12.x; previous handoff recorded 3.12.3 | `[FACT]` from snapshot; exact current runtime UNKNOWN |
| Python manager | `uv` | `[FACT]` |
| Pytest | previous handoff recorded 9.1.1 | `[FACT]` from snapshot; exact current runtime UNKNOWN |
| Rust | stable channel, Edition 2024 | `[FACT]` |
| Rust resolver | Workspace Resolver 3 | `[FACT]` |
| Node.js | `>=22.18.0` | `[FACT]` |
| Package manager | `pnpm` | `[FACT]` |
| TypeScript | `^5.8.0` in Node core | `[FACT]` |
| Python core package | `axiom-core 0.1.0` | `[FACT]` |
| Rust crate | `axiom-core 0.1.0` | `[FACT]` |
| Node core | `@axiom/node-core 0.1.0` | `[FACT]` |

## 19.2 Standard project commands

### Python

```bash
cd python
uv run pytest -v
uv run ruff check .
uv run mypy packages
```

### Rust

```bash
cargo check --workspace
cargo test --workspace
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features
```

For the recorded LKG specifically:

```bash
cargo test --package axiom-core
```

### Node / TypeScript

```bash
pnpm install
pnpm node:typecheck
pnpm node:test
pnpm node:build
```

### Context packaging

```bash
npx repomix -c tools/repomix/1_.json
```

The generated context bundle is disposable and belongs under `tmp/repomix/`.

## 19.3 Runtime assumptions

- Python commands must run through `uv`; do not use system-global `python3` or `pip` for project execution.
- Actual LLM/model endpoints must be treated as environment-specific and not required for deterministic fixture tests unless a contract explicitly says so.
- External live-target actions require explicit authorization and scope.
- No real secrets belong in repository-tracked handoff or test fixtures.

---

# 20. ROADMAP

This is an **architecture-alignment roadmap**, not the final implementation roadmap.

## Phase A — D1 Product Boundary

Status: `FROZEN`

Completed decisions:

- Axiom = Security Research Capability Platform
- Axiom ≠ General Agent
- Pi owns research intent/direction
- Axiom owns bounded execution
- Human owns authorization/final submission
- Core is canonical headless capability
- Desktop is optional projection/operator surface
- Independent Agent Runtime rejected

## Phase B — D2 Skill / Tool Contract

Status: `CURRENT`

Freeze:

- Skill semantics
- Skill selection/lifecycle ownership
- Tool semantics
- Pi → Axiom input contract
- Axiom → Pi output contract
- policy/error semantics
- side-effect boundary
- typed action boundary

## Phase C — D3 Research Engine / Core

Status: `NOT STARTED`

Freeze ownership of:

- Planner
- ResearchLoop
- Hypothesis
- ResearchGraph
- run/task/experiment state
- stop/continue authority
- bounded state lifecycle

## Phase D — D4 Language Ownership

Status: `NOT STARTED`

Freeze responsibility of:

- Rust
- Python
- Node/TypeScript

by capability, not convenience.

## Phase E — D5 Physical Execution

Status: `NOT STARTED`

Prove one canonical physical execution path for HTTP and define future Browser/CLI/external-tool attachment rules without adding parallel executors.

## Phase F — D6 Canonical Fact Model

Status: `NOT STARTED`

Freeze:

```text
RawArtifact
→ Evidence
→ Oracle
→ Candidate
→ Verification
→ Finding
→ Eligibility
→ Submission Package
```

and all state ownership / serialization / lineage rules.

## Phase G — D7 Real Authorized MVP

Status: `NOT STARTED`

Define one vertical slice from authorized target through evidence, verification, finding, eligibility, and human-approved submission package.

## Phase H — Canonical Architecture Freeze

Gate:

```text
D1–D7 = FROZEN
```

Outputs:

```text
AXIOM-CANONICAL-ARCHITECTURE.md
AXIOM-ARCHITECTURE-DECISIONS.md
```

## Phase I — Final Roadmap Generation

Only after Phase H.

The roadmap must be derived from frozen architecture and must contain:

- architecture-to-module mapping;
- ownership matrix;
- contract inventory;
- migration/deprecation plan;
- implementation phases;
- per-phase exit gates;
- Red → Green → Refactor test plan;
- fixture vs authorized-live test tracks;
- security gates;
- recovery and failure handling;
- observability;
- deliverables;
- MVP DoD;
- production-readiness criteria;
- explicitly forbidden scope.

## Phase J — Implementation

Blocked until Phase I is complete.

---

# 21. RECOVERY PROTOCOL

A new AI must follow this exact sequence:

1. Read this `HANDOFF.md` completely.
2. Read `docs/ai/防偏航铁律.md`.
3. Read the relevant sections of `docs/ai/Axiom 开发总路线图.md` and `docs/ai/Axiom架构白皮书.md`.
4. Inspect the actual source files listed under the current objective.
5. Inspect the corresponding tests.
6. Check the actual repository Git state:
   ```bash
   cd /home/zhz/Axiom
   git status --short --branch
   git rev-parse --short HEAD
   ```
7. Verify the Last Known Good State if the actual repository is available.
8. Check whether D1 remains consistent with source and documents.
9. Continue only with `NEXT SINGLE ACTION`.
10. Do not infer additional work from the future roadmap.

### Conflict handling

If HANDOFF and source disagree:

```text
Do not guess.
Record the conflict.
Prefer newest directly verifiable source evidence.
```

If HANDOFF and tests disagree:

```text
Inspect the newest real test behavior first.
```

If source is incomplete:

```text
UNKNOWN
```

Do not invent an implementation.

---

# 22. AI COLLABORATION PROTOCOL

## 22.1 Communication

- Default language: Chinese.
- Preserve source code, file paths, symbols, JSON keys, enum values, and CLI commands in their exact English form.
- Separate `[FACT]`, `[DECISION]`, `[DERIVED]`, `[ASSUMPTION]`, `[UNKNOWN]`, `[TODO]` explicitly when material to a decision.

## 22.2 Engineering motion

- One logical/atomic engineering action at a time.
- Never present multiple unverified implementation stages as a single action.
- Before changing a signature or contract, inspect the real source and relevant tests.
- After a change, verify it before moving to the next logical action.
- Report:
  - what changed;
  - which contract it belongs to;
  - test result;
  - unresolved issues;
  - whether the action crossed architecture phases;
  - next single action.

## 22.3 Architecture-alignment mode

Until D1–D7 are frozen:

```text
No production implementation.
No speculative refactor.
No roadmap-driven coding.
No “temporary” second path.
```

The AI pair is being used as cross-audit material. Agreement must be converted into explicit ADRs before becoming implementation authority.

## 22.4 User feedback loop

When command execution is required from a developer/operator:

- provide only the current action;
- do not assume success;
- wait for actual command output in the next interaction;
- use the returned output as evidence.

---

# 23. SECURITY / SENSITIVE DATA BOUNDARY

## 23.1 Never store

Do not place in this file:

- production tokens;
- passwords;
- API keys;
- private keys;
- session cookies;
- bearer tokens;
- real credential values;
- unnecessary personal data;
- unnecessary live-target details.

## 23.2 Describe instead

Use:

```text
redacted
fixture
mock
localhost
environment variable
SecretHandle
credential_ref
```

## 23.3 Current credential boundary

`[FACT]` from source snapshot:

- `SecretHandle` is used as a credential reference abstraction.
- `CurlToolAdapter` writes sensitive headers through an execution-time temporary curl configuration.
- The temporary credential file is restricted to `0600`.
- Secrets must not enter process argv.
- Audit traces sanitize sensitive fields.

## 23.4 Network safety

- Unit/CI tests must remain on local fixtures or mocks.
- Authorized Live Canary is a separate track.
- No live target may be treated as implicitly authorized merely because a task exists in a JSON file.
- Scope/RoE must be checked before physical request execution.

---

# 24. REPRODUCIBILITY STATUS

## Current rating: `CONDITIONALLY REPRODUCIBLE`

### Why not `FULLY REPRODUCIBLE` for this handoff refresh?

The supplied source snapshot records a fully passing Python/Rust baseline and contains the toolchain/project configuration required for local reproduction. However, the actual `/home/zhz/Axiom` repository was not accessible in the current execution environment, so the new handoff generation did not independently rerun the test suites or inspect the current Git working tree.

### What is reproducible from the supplied snapshot

- Project topology
- Python/Rust/Node package metadata
- Core interfaces listed in Section 12
- Historical Python 197-pass baseline
- Historical Rust 15-pass baseline
- Canonical research/verification/reporting flow
- D1 architecture decision state from the current alignment process

### What must be re-verified in the next real repository session

- current Git branch and commit;
- current uncommitted changes;
- current exact test counts/timings;
- actual `.agents/skills/**/SKILL.md` contents;
- current `tmp/` contents;
- exact current dependency lock state;
- whether any source drift occurred after the 2026-10-06 12:02 JST snapshot.

---

# 25. HANDOFF SELF-CHECK

Before using this handoff as the next-session recovery anchor, confirm:

- [x] A new AI knows what Axiom currently is.
- [x] A new AI knows that Axiom is not a General Agent.
- [x] A new AI knows the D1 control-ownership model.
- [x] A new AI knows D1 is FROZEN.
- [x] A new AI knows D2 is the only current objective.
- [x] A new AI knows the exact D2 source/test scope.
- [x] A new AI knows the previous LKG test results.
- [x] A new AI knows those LKG results were not freshly rerun during this handoff refresh.
- [x] A new AI knows Git state is currently UNKNOWN in this execution environment.
- [x] A new AI knows what not to touch during D2.
- [x] A new AI knows the major historical completed work.
- [x] A new AI knows the key data / API / type contracts already present.
- [x] A new AI knows the failure/pitfall roots from the previous implementation phase.
- [x] A new AI knows the architecture invariants that must not be broken.
- [x] A new AI knows D2–D7 are prerequisites for the final roadmap.
- [x] A new AI knows exactly how to recover from HANDOFF/source/test conflicts.
- [x] A new AI knows the environment/toolchain commands.
- [x] A new AI knows that secrets and unnecessary live-target details must not be copied into handoff material.

---

# Final Recovery Rule

> **Read this file → verify the real source → verify tests → verify Git state → confirm D1 → execute only D2's NEXT SINGLE ACTION.**

Do not redesign Axiom from memory.
Do not derive architecture from filenames.
Do not let existing implementation silently override a frozen ADR.
Do not jump to the final roadmap before D2–D7 are frozen.
Do not implement because a future task exists in this document.

The purpose of this file is to preserve the state machine, not the conversation.

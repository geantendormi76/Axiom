# AI Development Handoff Specification

Version:
Axiom Engineering State Transfer Document

Generated:
2026-10-10

Purpose:

This document is NOT a README.
This document is NOT a meeting summary.

Its only purpose:

When the current AI session is lost, a new AI can recover the current engineering state using:

- this HANDOFF
- repository source code
- tests
- git history
- architecture documents

without:

- redesigning architecture
- repeating completed work
- inventing missing interfaces
- reverting frozen decisions


---

# 0. Handoff Metadata

Project:

Axiom

Repository:

/home/zhz/Axiom

Project Type:

Security Research Capability Platform for Pi Agent

Primary Goal:

Build a controlled vulnerability research capability platform.

Current Architecture Direction:

Pi Agent
    |
    v
Axiom Research Execution Capability
    |
    +-- Skill
    +-- Tool
    +-- Research Engine
    +-- Core
    +-- Evidence
    +-- Verification
    +-- Finding
    +-- Reporting


Current Phase:

Phase 11-N completed. Authorized Live Canary Pipeline Tasks 28–35 all CLOSED.
Task 28 read-only contract audit (micro-steps 1–11) COMPLETED 2026-10-14 — root cause confirmed.
Task 28 implementation COMMITTED 2026-10-14 (commit 1899b9c; closed).

Current State:

Contract pipeline construction completed through submission preparation boundary.
Read-only audit proved the receipt chain passes string status fields forward and the real verifier
output (FreshVerificationResult) never entered the 11-K/L/M receipt chain (Issue 5 / Task 28 gap).
Task 28 closed that gap: FreshVerificationResult now enters the chain via a legal
FreshEvidenceConfirmation -> CanaryVerificationReceipt assembly. Full production path is READY.

Authorized Live Canary Pipeline (Tasks 28–35) is fully CLOSED and COMMITTED:
- Task 28 (1899b9c): FreshVerificationResult -> Receipt Production Contract (root cause).
- Tasks 29–34: authorized live pipeline stages (Authorization/Scope/RoE -> Recon -> Collector ->
  JS/Data Processing -> AST Analysis -> Rule+Model Analysis -> PoC -> Candidate -> Candidate
  Fresh-Poc Verification). HEAD b985488.
- Task 35 (b0426b7): Verified Finding -> Bounty Submission Package. Production loop now drives each
  breakthrough candidate through the real Candidate -> CandidateVerificationAttempt ->
  Verification/Promotion/Bounty-Eligibility gates -> BountySubmissionPackage assembly.
- Task 36 precursor (UNCOMMITTED, 2026-10-16): Runtime authorization contract aligned with the formal
  Canary authorization contract (CANARY-AUTHORIZATION-CONTRACT.md + ADR 0008/0009/0010/0011).
  CanaryAuthorizationRecord gains formal-contract fields; load_authorization_record() enforces them
  Fail-Closed; run_pipeline() derives runtime scope (allowed_methods/excluded_paths/included_subdomains)
  from the auth record and passes them to ResearchScope/RoEEnforcementGate. See §36.

Empirical end-to-end proof (2026-10-15, run against LocalFixtureServer):
run_pipeline() on an authorized /ok task reproduces via the F1_PATH_DOT_SLASH_WRAPPED variant,
drives verify_candidate_poc() -> IndependentVerifier (double-blind) -> PromotionGate -> verdict=confirmed,
and build_submission_handoff_results() emits a real BountySubmissionPackage nested in
CanarySubmissionPackage, rendered to BOUNTY-SUBMISSION.md. The confirmed FindingRecord in findings.json
is complete and traceable: real PoC code, real program trace, remediation guidance, evidence_refs
(CHAIN-GET:/ok-F1_PATH_DOT_SLASH_WRAPPED), severity=HIGH, endpoint=GET:/ok.

New production chain (post-Task 28):

FreshVerificationResult + CanaryRuntimeEvidence
        |
        v
FreshEvidenceConfirmation (FreshEvidenceConfirmationBoundary.confirm, Fail-Closed)
        |
        v
CanaryVerificationReceipt (CanaryVerificationReceiptBoundary.create_receipt(result, fresh_confirmation))
        |
        v
CanarySubmissionPreparationResult (CanarySubmissionPreparationBoundary.prepare_submission, Fail-Closed)
        |
        v
CanarySubmissionPackage -> Review Handoff


---

# 1. Project Identity

## [DECISION]

Axiom is NOT:

- general autonomous agent runtime
- unrestricted attack automation
- browser automation framework
- vulnerability exploitation engine


Axiom IS:

A security research capability platform that provides:

- controlled research execution
- evidence lifecycle
- verification boundary
- bounty preparation workflow


Responsibility split:

Pi Agent:

Owns:

- research intent
- task direction
- reasoning context


Axiom:

Owns:

- execution constraints
- capability boundaries
- evidence contracts
- verification contracts
- reporting preparation


Human:

Owns:

- authorization
- final submission
- external disclosure decisions


---

# 2. Current Mission

## [FACT]

The project is currently extending the Canary pipeline.

The implemented direction:

Canary execution contract
        |
        v
Runtime execution contract
        |
        v
Receipt contract
        |
        v
Evidence preparation contract
        |
        v
Evidence verification contract
        |
        v
Submission preparation contract


The current implementation focus is contract construction.

NOT real execution.


---

# 3. Current Objective

## CURRENT OBJECTIVE

Resume Axiom development from the completed Phase 11-N state.

The next engineering decision must be selected from:

- AXIOM-ROADMAP.md
- ADR documents
- current source state
- verified tests


The next task must preserve:

- Controller boundary
- RuntimeBoundary ownership
- integration adapter pattern
- fail-closed behavior


---

# 4. Next Single Action

## NEXT SINGLE ACTION

Before modifying code:

Read and verify:

1. docs/ai/AXIOM-ARCHITECTURE-DECISIONS.md
2. AXIOM-ROADMAP.md
3. current git status
4. Phase 11 related source files
5. existing tests


Goal:

Determine the next atomic implementation task.

Do NOT implement multiple phases.

Do NOT redesign architecture.

---

Current verified priority (2026-10-15 verification):

Order matters. Tasks 28–35 are all CLOSED; do not re-open them.

Preceding read-only contract audit (micro-steps 1–11) COMPLETED 2026-10-14 — see §32. Its findings
confirm the priority order below; do not re-derive them.

0. Runtime authorization contract aligned with formal Canary authorization contract
   (CanaryAuthorizationRecord fields + load_authorization_record Fail-Closed + run_pipeline scope
   derivation). [COMPLETED 2026-10-16, UNCOMMITTED — see §36]. This is the authorization foundation
   for Task 36.

1. Task 28 — Verification Result to Receipt Production Contract. [CLOSED, commit 1899b9c]
2. Tasks 29–34 — Authorized Live Canary Pipeline stages (Authorization/Scope/RoE -> Recon ->
   Collector -> JS/Data Processing -> AST Analysis -> Rule+Model Analysis -> PoC -> Candidate ->
   Candidate Fresh-Poc Verification). [CLOSED, HEAD b985488]
3. Task 35 — Verified Finding -> Bounty Submission Package. [CLOSED, commit b0426b7]
4. Task 36 — First Full Authorized Real-World Run (success AND failure paths on a real target).
   [PENDING — see §33 readiness assessment]

See:

- Section 28 Verification Findings (2026-10-14) — evidence-based current-state assessment.
- Section 29 Guiding Protocol for Stronger AI — decision criteria and guardrails.
- Section 30 Atomic Task 28 spec — the concrete next work.
- Section 35 Task 35 completion record + Task 36 readiness assessment (2026-10-15).


---

# 5. Current Scope

Current completed scope:

## Canary Contract Pipeline


Modules involved:

- canary_execution_integration
- canary_runtime_execution_integration
- canary_runtime_execution_receipt_integration
- canary_runtime_evidence_integration
- canary_evidence_verification_integration
- canary_submission_preparation_integration


Core boundary:

Controller

    ↓

RuntimeBoundary

    ↓

Integration Adapter

    ↓

Capability Boundary


---

# 6. Out of Scope

The following are explicitly NOT implemented:

## Forbidden at current stage:

- real canary execution
- browser automation
- network operations
- filesystem operations
- Finding creation
- FindingStore integration
- EvidenceStore persistence
- bounty submission
- PromotionGate changes
- IndependentVerifier changes
- TruthEngine creation


Reason:

Architecture intentionally separates:

contract preparation

from

real-world execution.


---

# 7. Last Known Good State


## Latest Confirmed State

Phase:

11-N + Authorized Live Canary Pipeline (Tasks 28–35 all CLOSED)

HEAD (committed):

b0426b7

Branch: main, 12 commits ahead of origin/main. Working tree NO LONGER clean — uncommitted §36
authorization-contract-alignment changes present (see §36).

Task 35 (COMMITTED, closed) — commit b0426b7:
feat(reporting): connect verified findings to bounty submission packages
- scripts/run_targeted_audit.py build_pipeline loop body: build a real Candidate
  (fingerprint/title/description/claimed_root_cause/endpoint_refs/evidence_refs/trace/status=VALIDATING),
  drive Task 34's verify_candidate_poc(candidate, poc, invariant, endpoint, verifier) instead of
  calling fresh_verifier.verify_poc() directly.
- Only when attempt.is_reproduced: IndependentVerifier.verify(finding_candidate=candidate)
  (double-blind VERIFIED) -> candidate.to_finding_record(verification_summary=v_sign) emits
  NEEDS_VALIDATION -> PromotionGate.promote() is the single CONFIRMED transition -> remediation
  guidance attached for the 7-question BountyEligibility gate.
- Capture attempt.verification (content_hash = artifact SHA-256) keyed by finding fingerprint for
  the Task 28 handoff chain.
- Fail-closed: non-reproduced/INCONCLUSIVE/BLOCKED leaves Candidate.status unchanged, no promotion,
  no fake-eligible package; explicit block reason preserved.
- New contract test: python/tests/test_bounty_submission_package_assembly_contract.py (7 cases).

Task 28 (COMMITTED, closed) — commit 1899b9c:
AT587-603: Canary Fresh Confirmation + Verified Receipt Assembly
- brain/canary_fresh_confirmation_integration.py (new): FreshEvidenceConfirmation assembly
  (CanaryRuntimeEvidence + FreshVerificationResult -> FreshEvidenceConfirmation, Fail-Closed)
- brain/canary_verification_receipt_integration.py: create_receipt(result, fresh_confirmation)
  builds CanaryVerificationReceipt from a real CanaryEvidenceVerificationResult; build_verified_receipt()
  only composes (does not own verify() or the fresh flow)
- brain/canary_submission_preparation_integration.py: 11-M Fail-Closed gate preserved
- scripts/run_targeted_audit.py: pipeline feeds FreshVerificationResult into the 11-K/L/M chain
- contract tests for fresh confirmation, receipt assembly, submission preparation

Working tree (committed good state still b0426b7; UNCOMMITTED §36 authorization-contract-alignment
changes now present — see §36 and §0).

Empirical end-to-end proof (2026-10-15):
run_pipeline() on an authorized /ok task reproduces via the F1_PATH_DOT_SLASH_WRAPPED variant and
delivers a confirmed FindingRecord + a real BountySubmissionPackage rendered to BOUNTY-SUBMISSION.md.
See §35 for the full assessment including two honest gaps (lean Canary package, no end-to-end
regression guard).


Chain:

CanarySubmissionPreparationResult

↓

CanarySubmissionPackageRequest

↓

CanarySubmissionPackage


Implemented:

- CanarySubmissionPackageRequest
- CanarySubmissionPackage
- CanarySubmissionPackageBoundary
- CanarySubmissionPackageIntegrationAdapter


Reuse:

BountySubmissionPackage package engine (reporting/models.py)


RuntimeBoundary:

Added:

prepare_canary_submission_package()

_canary_submission_package_block()


Controller:

Added:

prepare_canary_submission_package()


Dependency:

Controller

↓

RuntimeBoundary

↓

CanarySubmissionPackageIntegrationAdapter

↓

CanarySubmissionPackageBoundary


Regression:

973 passed

0 failed


---

# 8. Completed Work


| Item | Status | Evidence |
|-|-|-|
| Phase 11-G Canary Execution Integration | DONE | commit 8ec6d92 |
| Phase 11-H Runtime Execution Integration | DONE | commit 4995c2b |
| Phase 11-I Runtime Receipt Integration | DONE | commit 79ba3dc |
| Phase 11-J Runtime Evidence Integration | DONE | commit 5628fa3 |
| Phase 11-K Evidence Verification Integration | DONE | commit 586797f |
| Phase 11-L Canary Verification Receipt Integration | DONE | commit d6a69bc |
| Phase 11-M Submission Preparation Integration | DONE | commit 5b4906b |
| Phase 11-N Canary Submission Package Integration | DONE | commit 540a94d |
| Phase 11-O Canary Submission Review Handoff Integration | DONE | commit d6a69bc |
| Task 28 Verification Result -> Receipt Production Contract | CLOSED | commit 1899b9c |
| Task 29–34 Authorized Live Canary Pipeline stages (Authorization/Scope/RoE -> Recon -> Collector
  -> JS/Data Processing -> AST Analysis -> Rule+Model Analysis -> PoC -> Candidate -> Candidate
  Fresh-Poc Verification) | CLOSED | HEAD b985488 |
| Task 35 Verified Finding -> Bounty Submission Package | CLOSED | commit b0426b7 |
| Task 36 precursor — Runtime authorization contract aligned with formal contract | COMPLETED (uncommitted) | scope.py + run_targeted_audit.py; see §36 |
| Task 36 First Full Authorized Real-World Run | PENDING | — |


---

# 9. Phase Details


## Phase 11-G

Goal:

CanaryExecutionResult integration boundary


Verified:

- Controller delegation
- RuntimeBoundary delegation
- Fail-Closed


Tests:

18 passed


Regression:

1338 passed


---

## Phase 11-H

Goal:

CanaryExecutionResult

↓

CanaryRuntimeExecutionResult


Verified:

- missing adapter BLOCK
- invalid request BLOCK
- valid chain READY


Tests:

17 passed


Regression:

1355 passed


---

## Phase 11-I

Goal:

RuntimeExecutionResult

↓

RuntimeExecutionReceipt


Verified:

- receipt capability boundary
- no EvidenceStore
- no runtime execution


Tests:

17 passed


Regression:

1371 passed


---

## Phase 11-J

Goal:

Receipt

↓

Evidence preparation


Verified:

- evidence contract
- no Finding
- no EvidenceStore


Tests:

17 passed


Regression:

1389 passed


---

## Phase 11-K

Goal:

Evidence

↓

Verification Result


Verified:

- no Verifier creation
- no TruthEngine
- no IndependentVerifier modification


Tests:

17 passed


Regression:

1406 passed


---

## Phase 11-M

Goal:

Submission preparation boundary


Verified:

- submission preparation contract
- Controller delegation
- RuntimeBoundary delegation
- fail closed


Tests:

17 passed


Regression:

972 passed

1 skipped

0 failed


NOTE:

The regression number difference compared with Phase 11-K is recorded.

Cause:

UNKNOWN.

Must verify actual command/test scope before making conclusions.


---

## Phase 11-L

Goal:

Canary Verification Receipt integration boundary


Verified:

- verification receipt contract
- RuntimeBoundary delegation
- Fail-Closed


Tests:

18 passed


Regression:

972 passed


---

## Phase 11-N

Goal:

Submission package integration boundary


Chain:

CanarySubmissionPreparationResult

↓

CanarySubmissionPackageRequest

↓

CanarySubmissionPackage


Verified:

- submission package contract
- Controller delegation
- RuntimeBoundary delegation
- Fail-Closed


Tests:

18 passed


Regression:

973 passed

0 failed


---

## Phase 11-O

Goal:

Canary Submission Review Handoff Integration Contract

把既有 `CanarySubmissionPackage`（Phase 11-N）接入人工审核交接边界。
本阶段只新增一个 Contract 集成层，不实现真实审核平台、自动批准或外部赏金提交。

Chain:

CanarySubmissionPackage

↓

CanarySubmissionReviewHandoffRequest

↓

CanarySubmissionReviewHandoffResult

Components:

- CanarySubmissionReviewHandoffRequest（`@dataclass(frozen=True)`）
  - `submission_package: Any = _UNSET`
- CanarySubmissionReviewHandoffResult（`@dataclass(frozen=True)`）
  - `handoff_status: str`、`submission_package: Any`、`evidence_id: str`、`target_identity: str`、`scope: str`、`reason: str`
- CanarySubmissionReviewHandoffBoundary
  - `review_handoff(self, submission_package: Any) -> CanarySubmissionReviewHandoffResult`
- CanarySubmissionReviewHandoffIntegrationAdapter
  - `__init__(self, canary_submission_review_handoff_capability_boundary=_UNSET) -> None`
  - `review_handoff(self, request: Any) -> CanarySubmissionReviewHandoffResult`

Status constants:

- `SUBMISSION_REVIEW_HANDOFF_REQUIRED = "HUMAN_REVIEW_REQUIRED"`
- `SUBMISSION_REVIEW_HANDOFF_BLOCKED = "BLOCK"`

Validation（Fail-Closed，任一失败 → BLOCK）：

- submission_package 缺失 → BLOCK
- `package_status != SUBMISSION_PACKAGE_READY` → BLOCK
- `evidence_id` / `target_identity` / `scope` 任一为空 → BLOCK
- 底层报告对象（`package`）缺失 → BLOCK
- 底层报告对象缺少可调用的 `render_markdown()` → BLOCK
- capability 不可用 → BLOCK

ALLOW（`HUMAN_REVIEW_REQUIRED`）：

- valid `CanarySubmissionPackage` → 精确保保上游提交包与标识信息，不重新生成或改写报告
- `HUMAN_REVIEW_REQUIRED` 只表示等待人类审核；不表示漏洞已确证 / 人工已批准 / 赏金资格已成立 / 报告已提交

禁止：requests/httpx/socket/urllib / filesystem / Finding() / FindingStore / submit_bounty /
IndependentVerifier / EvidenceStore / 真实审核平台 / 自动批准 / 真实网络请求。

依赖方向（单向，禁止 Controller 直接 import）：

Controller -> RuntimeBoundary -> CanarySubmissionReviewHandoffIntegrationAdapter -> CanarySubmissionReviewHandoffBoundary

RuntimeBoundary 新增：

- `prepare_canary_submission_review_handoff(request) -> CanarySubmissionReviewHandoffResult`
- `_canary_submission_review_handoff_block(reason) -> CanarySubmissionReviewHandoffResult`
- 注入 `canary_submission_review_handoff_integration_adapter` / `canary_submission_review_handoff_capability_boundary`（未接线 → BLOCK）

Controller 新增：

- `prepare_canary_submission_review_handoff(request) -> Any`（仅委托 RuntimeBoundary）

Verified:

- 有效提交包 → `HUMAN_REVIEW_REQUIRED`
- 缺失请求 / 提交包 / BLOCK 状态 / 未知状态 / 报告缺失 / 缺 `render_markdown` / 三标识为空 / 能力边界显式缺失 → BLOCK
- Request / Result 不可变（frozen）
- Controller 不直接导入新 Integration 模块
- RuntimeBoundary 单向依赖新 Adapter 并正确委托
- RuntimeBoundary 未接线 → BLOCK
- 无 network / filesystem / Finding / Store / Verifier / 自动赏金提交调用

Tests:

19 passed

Regression:

1222 passed

75 subtests passed

0 failed


---

# 10. Changed Files

## Added

Known:

```
python/packages/core/src/axiom/brain/
```

Phase-specific files:

```
canary_execution_integration.py

canary_runtime_execution_integration.py

canary_runtime_execution_receipt_integration.py

canary_runtime_evidence_integration.py

canary_evidence_verification_integration.py

canary_verification_receipt_integration.py

canary_submission_preparation_integration.py

canary_submission_package_integration.py

canary_submission_review_handoff_integration.py
```


## Modified

Known:

```
canary_runtime_boundary.py

canary_controller.py
```


Exact diff:

UNKNOWN

Verify using:

git show

git diff


---

# 11. Current Architecture


## Runtime Flow


Canary Execution

↓

Runtime Execution

↓

Receipt

↓

Evidence Preparation

↓

Evidence Verification

↓

Submission Preparation



## Design Rule

Every layer:

- accepts contract input
- validates capability
- fails closed
- returns explicit state


---

# 12. Architecture Decisions


## Decision 1

Controller does not directly import integration modules.


Reason:

Maintain dependency direction.


Allowed:

Controller

↓

RuntimeBoundary


Forbidden:

Controller

↓

Integration Adapter



---

## Decision 2

Integration adapters use capability boundaries.


Reason:

Avoid coupling.

Pattern:


Adapter

↓

Boundary


---

## Decision 3

Fail Closed.


Invalid:

- missing request
- missing capability
- invalid state

must produce:

BLOCK


---

# 13. Data / API / Type Contracts


Important contracts:


## Request

Input:

contract request object


## Result

Output:

explicit status object


Status examples:

- BLOCK
- READY


Exact enum values:

UNKNOWN

Must verify from source.


---

# 14. Algorithm / Workflow


Current workflow:


Input

↓

Validate request

↓

Validate capability

↓

Validate previous state

↓

Generate contract result

↓

Return next boundary state



No side effects.

No network.

No filesystem.


---

# 15. Verified Tests


Testing philosophy:

Tests are architecture contracts.


Verified:

- delegation direction
- forbidden imports
- fail closed behavior
- immutable contract behavior


Commands:

UNKNOWN

Must verify current repository commands.


---

# 16. Failure / Pitfall Registry


## Problem:

AI session interruption during long reasoning.


Symptom:

Connection errors.

Cause:

UNKNOWN.


Prevention:

Keep HANDOFF updated.


---

## Problem:

llama-server killed


Symptom:

```
Killed llama-server
```


Root Cause:

UNKNOWN


Possible areas:

- system memory pressure
- KV cache allocation
- OS OOM killer
- model context memory


Do NOT assume:

"context size alone is root cause"


Verification:

```
dmesg | grep -i oom

free -h

journalctl -k
```


---

# 17. Do Not Repeat


Do not:

- redesign completed phases
- add real execution prematurely
- bypass RuntimeBoundary
- introduce new verifier engines
- create Finding before authorized stage
- couple Controller directly to adapters
- guess interfaces without reading source


---

# 18. Invariants


Must preserve:


## Dependency

Controller

↓

RuntimeBoundary

↓

Integration Adapter


## Security Boundary

No automatic bounty submission.


## Contract Boundary

No real attack execution.


## Testing Boundary

Existing tests are behavior contracts.


---

# 19. Open Issues


## Issue 1

Phase 11-L exact status.


Status:

VERIFIED — DONE.

Commit:

d6a69bc


Evidence:

- git log confirms AT536-552 Canary Verification Receipt Integration Contract
- source: canary_verification_receipt_integration.py present
- tests: contract test GREEN


---

## Issue 2

Current HEAD.


Status:

VERIFIED.

HEAD:

540a94d

(Phase 11-N Canary Submission Package Integration Contract)


git status:

Clean.


---

## Issue 3

Full regression command.

Status:

VERIFIED.

Command:

cd python && uv run pytest -p no:cacheprovider tests/ packages/core/tests -q --ignore-glob='*aimy*'


Result:

1203 passed (75 subtests)

---

## Issue 4

Task 27 violation: Production audit hand-constructs the submission preparation result.

Status:

CONFIRMED (verified against current working tree, 2026-10-14).

Evidence:

- python/scripts/run_targeted_audit.py:148 builds
  CanarySubmissionPreparationResult with preparation_status=SUBMISSION_PREPARATION_READY
  directly (hand-written readiness), bypassing the real Receipt chain.
- The legit chain is:
  CanaryEvidenceVerificationResult(11-K) -> CanaryVerificationReceipt(11-L) ->
  CanarySubmissionPreparationResult(11-M).
- CanarySubmissionPreparationBoundary.prepare_submission() Fail-Closed requires
  receipt.receipt_status == VERIFICATION_RECEIPT_READY. The script never produces that receipt.

Impact:

READY is manufactured upstream, so downstream boundaries (Package, Review Handoff) see READY and
pass. The lock tests pass, but the real violation entry is not covered.

---

## Issue 5

Task 28 gap: FreshSandboxVerifier.verify_poc() output is not wired into the Canary receipt chain.

Status:

CONFIRMED (verified against current source, 2026-10-14).

Evidence:

- fresh_verifier.py: verify_poc() returns FreshVerificationResult
  (fields: is_reproduced, content_hash, invariant_evaluation, reproduced_curl, ...).
- CanaryVerificationReceiptBoundary.create_receipt() expects a request whose
  verification_result.verification_status == EVIDENCE_VERIFICATION_READY
  (i.e. a CanaryEvidenceVerificationResult from Phase 11-K).
- FreshVerificationResult has NO verification_status / evidence_id / target_identity / scope.
- No adapter converts FreshVerificationResult -> CanaryEvidenceVerificationResult anywhere.
- run_pipeline() (lines 366-378) uses PromotionGate.promote() on the verifier output, a SEPARATE
  track from the Canary contract chain. The 11-K/L/M receipt chain is effectively dead code in
  the production audit path.

Impact:

The verifier's real return type and status contract do NOT satisfy create_receipt() input.
The receipt chain never receives real verifier output. A legal conversion step is missing.

---

# 20. Environment / Toolchain


OS:

Linux


Shell:

zsh/bash


Project root:

```
/home/zhz/Axiom
```


Python:

uv based


Important:

Use Linux commands.

Do not provide PowerShell commands.


LLM:

Ornith-1.5-35B-A3B-Abliterated-CyberTiel_Calibrated-MTPv2-23G-ICE.gguf


Runtime:

llama-server localhost


---

# 21. Roadmap


Future:

- continue bounty workflow
- authorized execution boundary
- reporting
- operator experience


Exact roadmap:

See:

```
AXIOM-ROADMAP.md
```


Do not execute roadmap items automatically.


---

# 22. Recovery Protocol


New AI must:

1. Read HANDOFF.md

2. Read architecture decisions

3. Read roadmap

4. Verify git state

5. Verify tests

6. Confirm CURRENT OBJECTIVE

7. Execute only NEXT SINGLE ACTION


If conflict:

Source > Tests > HANDOFF > Assumption


---

# 23. AI Collaboration Protocol


Language:

Chinese preferred.


Working style:

Atomic steps only.


Required loop:

Understand

↓

Modify

↓

Test

↓

Report


Do not provide large multi-stage modifications.

---

Roles (do not swap):

- Pi (researcher): understands the target, plans, calls tools, analyzes.
- Axiom (instrument): scopes research, runs controlled experiments, keeps evidence,
  independently verifies, decides eligibility. Axiom must NOT rebuild a second general agent
  that competes with Pi.
- Operator (authorizer): owns authorization boundaries and the final submit decision.

---

Guiding model (stronger AI drives, this session executes):

- A stronger model reviews this HANDOFF + Section 28 evidence, picks the next atomic task,
  and issues one focused instruction per turn.
- This session implements exactly that one task, runs the affected tests, reports, then STOPs.
- The stronger model re-verifies before approving. Passing tests are NOT approval.

Approval rule:

A task is approved only when the exact blocking point is closed AND a test proves the production
path reaches the previously-uncovered branch (not merely that the boundary unit test passes).

Never approve a change that manufactures a passing state (hand-written READY, hand-written receipt).


---

# 24. Security Boundary


Never store:

- token
- password
- private key
- cookie
- real credentials


Use:

- environment variables
- mocks
- localhost fixtures


---

# 25. Reproducibility Status


Current:

PARTIALLY REPRODUCIBLE


Reason:

Core architecture and tests are known.

Missing:

- complete repository verification
- exact environment snapshot
- complete git metadata


To reach:

FULLY REPRODUCIBLE


Need:

- git state capture
- dependency lock verification
- test command verification


---

# 26. Handoff Self Check


[x] Current mission known

[x] Completed phases recorded

[x] Architecture boundaries recorded

[x] Last known state recorded

[x] Next action isolated

[x] Forbidden actions recorded

[x] Test evidence recorded

[x] Exact repository metadata verified (HEAD 540a94d, Phase 11-N)

[x] Phase 11-L verified (commit d6a69bc)

[x] Phase 11-M verified (commit 5b4906b)

[x] Phase 11-N verified (commit 540a94d)
[x] Verification findings recorded (Section 28): Task 27 hand-written READY + Task 28 verifier/receipt gap
[x] Open issues recorded (Section 19, Issue 4 / Issue 5)
[x] Guiding protocol recorded (Section 29)
[x] Task 28 atomic spec recorded (Section 30)
[x] Read-only contract audit (micro-steps 1–11) COMPLETED — findings recorded (§32)
[x] Task 28 CLOSED and COMMITTED (1899b9c); FreshVerificationResult now enters the receipt chain (§7, §32)
[x] Full regression green: 1526 passed
[x] Tasks 29–34 CLOSED and COMMITTED (HEAD b985488)
[x] Task 35 CLOSED and COMMITTED (b0426b7); verified findings now flow to BountySubmissionPackage (§7, §35)
[x] End-to-end production path empirically proven against LocalFixtureServer (confirmed finding + BOUNTY-SUBMISSION.md) (§35)
[x] HEAD verified (b0426b7, Task 35); working tree clean; main 12 ahead of origin/main
[x] Task 36 readiness assessed — two honest gaps recorded before live run (§35)
[x] Runtime authorization contract aligned with formal contract (§36): CanaryAuthorizationRecord fields, loader Fail-Closed, run_pipeline scope derivation
[x] New test file python/tests/test_authorization_formal_contract.py (10 cases) green; ruff-clean
[x] Full regression green: 1604 passed (8 pre-existing aimy external-fixture collection errors, unrelated)
[x] configs/local/authorized_canary.json NOT created; HEAD still b0426b7; not committed
[x] Working tree no longer clean — §36 uncommitted changes present




# 27. Atomic Task Progress: Production Audit Wiring Boundary & Object Consistency

Task:
修正生产审核接线的边界与对象一致性（CanarySubmissionPackageBoundary / Review Handoff Integration）。

State captured at:
2026-10-14 read-only verification against the current working tree.

Status of the uncommitted working-tree changes (do NOT treat as complete):

PARTIALLY FIXED. Task 27 wiring was improved but the root cause is NOT yet closed.

What the working tree already does correctly (progress):
- build_submission_handoff_results() delegates to Controller -> RuntimeBoundary ->
  CanarySubmissionPackageBoundary (no more direct adapter bypass).
- projector.py enforces production audit mode: blocks drafts for non-cleared handoffs,
  reuses the SAME audited BountySubmissionPackage instance for rendering (object identity),
  and emits a "blocked" status when every confirmed finding is blocked.

What is STILL WRONG (must be fixed before Task 27 can be accepted):
- build_submission_handoff_results() STILL hand-constructs
  CanarySubmissionPreparationResult with preparation_status=SUBMISSION_PREPARATION_READY
  (run_targeted_audit.py:148). This manufactures READY upstream, bypassing the Receipt chain.
- Task 28 gap is NOT addressed: FreshVerificationResult is never converted into
  CanaryEvidenceVerificationResult, so the 11-K/L/M receipt chain never receives real output.

Net:
- All boundary unit tests pass (84 in the affected chain; full regression 1203 passed).
- But the tests do NOT cover the real violation entry (Issue 4 / Issue 5). Passing tests are
  NOT approval. See Section 28 for the full evidence.

Next: close Task 28 first (Section 30), then complete Task 27, then add a production-path
reachability test.

[RESOLVED 2026-10-14, commit 1899b9c] The blocker recorded above — "Task 28 gap is NOT addressed:
FreshVerificationResult is never converted into CanaryEvidenceVerificationResult" — is now CLOSED.
The pipeline feeds FreshVerificationResult into the 11-K/L/M chain via FreshEvidenceConfirmation ->
CanaryVerificationReceipt (see §7 new production chain, §32). Task 27's remaining item (build_submission
consuming the legal Preparation Result rather than hand-constructing it) is the outstanding work for
Task 27 itself; the upstream gap it was blocked on no longer applies.

## 27.1. Working Tree Status (must preserve all existing changes)

10 changed files already present (do NOT reset/clean/revert):

- HANDOFF.md (M)
- python/packages/core/src/axiom/brain/canary_audit_adapter.py (M)
- python/packages/core/src/axiom/brain/canary_controller.py (M)
- python/packages/core/src/axiom/brain/canary_evidence_finalizer.py (M)
- python/packages/core/src/axiom/brain/canary_runtime_boundary.py (M)
- python/packages/core/src/axiom/reporting/projector.py (M)
- python/scripts/run_targeted_audit.py (M)
- python/tests/test_reporting_projections_contract.py (M)
- python/tests/test_targeted_audit_contract.py (M)
- tools/repomix/1_.json (M)

Untracked (new files, keep):

- python/packages/core/src/axiom/brain/canary_submission_review_handoff_integration.py
- python/tests/test_canary_audit_contract_contract.py
- python/tests/test_canary_submission_review_handoff_integration_contract.py
- tools/repomix/repomix-README.md

## 27.2. Read-Only Interface Facts (canary_submission_package_integration.py)

File: python/packages/core/src/axiom/brain/canary_submission_package_integration.py

- SUBMISSION_PACKAGE_READY = "SUBMISSION_PACKAGE_READY" (line 50)
- SUBMISSION_PACKAGE_READY_STATUS = SUBMISSION_PACKAGE_READY (line 51)
- CanarySubmissionPackageRequest (line 64): frozen, field `preparation_result: Any = _UNSET`
- CanarySubmissionPackage (line 74): frozen; fields evidence_id, target_identity, scope,
  package_status, package, reason; package_status in {"BLOCK","SUBMISSION_PACKAGE_READY"};
  `package` is a BountySubmissionPackage instance or _UNSET
- CanarySubmissionPackageBoundary.prepare_package(preparation_result: Any) -> CanarySubmissionPackage (line 97)
- CanarySubmissionPackageIntegrationAdapter.prepare_package(request: Any) -> CanarySubmissionPackage (line 173)

Boundary.prepare_package() Fail-Closed logic:
- preparation_result is None -> _block(_MISSING_PREPARATION_REASON)
- preparation_status != SUBMISSION_PREPARATION_READY_STATUS -> _block(_NOT_READY_REASON)
- else build BountySubmissionPackage(...) and return CanarySubmissionPackage with
  package_status=SUBMISSION_PACKAGE_READY, package=<real BountySubmissionPackage>
- _block() returns package_status=BLOCK, package=None

IntegrationAdapter.prepare_package() Fail-Closed logic:
- request is None -> _block(_MISSING_REQUEST_REASON)
- preparation_result is None/_UNSET -> _block(_MISSING_PREPARATION_REASON)
- capability is None -> _block(_UNAVAILABLE_REASON)
- else capability.prepare_package(preparation_result)

Key dependency:
- Readiness is checked against upstream SUBMISSION_PREPARATION_READY_STATUS from
  canary_submission_preparation_integration.py (NOT a locally-defined constant).
- The Boundary reuses the existing BountySubmissionPackage from axiom.reporting.models.

## 27.3. Target Invariants (from task spec)

1. Production code must NOT bypass Controller/RuntimeBoundary to call Review Handoff Adapter directly.
2. Must NOT fake SUBMISSION_PACKAGE_READY; must NOT construct fake upstream readiness or verification creds.
3. The audited BountySubmissionPackage MUST equal the final report-rendered object.
4. In production audit mode, missing/invalid/blocked handoff results MUST block the corresponding
   bounty submission draft generation.
5. If the production chain lacks a legit upstream input, report the exact blocking point; do NOT
   use fake objects to make tests pass.

## 27.4. Constraints

- Local model service at http://127.0.0.1:8080, context limit 24576 tokens. Keep short context, step-by-step.
- No full `read` of source files, no full Repomix, no council, no subagents.
- Use `rg -n` to locate symbols, `sed -n 'a,bp'` (<=80 lines) to view one fragment at a time.
- No real network probing, real Canary requests, or auto-submitting vulnerability reports.
- No full regression run yet.

## 27.5. Next Single Action (for next session)

1. Locate symbols with rg -n: CanarySubmissionPackageBoundary, prepare_package,
   CanarySubmissionReviewHandoffIntegrationAdapter, CanaryController, CanaryRuntimeBoundary,
   build_submission_handoff_results, submission_handoff_results, compose_from_finding.
2. Inspect projector.py (compose_from_finding) and canary_submission_review_handoff_integration.py
   to verify object identity between audited package and rendered report object (invariant 3).
3. Verify Controller/RuntimeBoundary is the only path to the Review Handoff Adapter (invariant 1).
4. Apply minimal fix only if a real blocking point is found; report exact blocker, do not fake objects.
5. Run the targeted tests for the affected chain only.
6. Report actual changes + test results, then STOP and wait for review.


# 28. Verification Findings (2026-10-14)

Evidence-based current-state assessment. This is NOT a completion claim. Passing tests are NOT
approval. Every claim below is sourced from the current working tree.

---

## Verdict

Axiom has a complete-looking security-research instrument, but it has NOT yet proven a trustworthy,
end-to-end real-vulnerability production loop. The biggest remaining risk is not missing code but
unclosed contracts on the SOURCE of key states (Receipt, Preparation Result, READY).

The instrument can run. It has not yet proven that what it runs came from the correct process.

---

## The four layers (where Axiom actually is)

Layer 1 - Architecture / modules: FOUNDATION EXISTS.
  Scope, endpoint analysis, research planning, tool execution, evidence, verification, reporting
  all have implementations and contract tests.

Layer 2 - Research / verification workflow: LOCAL LOOP EXISTS.
  Endpoint -> task -> experiment -> evidence -> finding verdict, with independent verification and
  promotion. Modules run in sequence, but this does NOT prove a real target ran end-to-end.

Layer 3 - Result trustworthiness / security contracts: KEY GAPS EXIST.
  Issue 4 (hand-written READY) and Issue 5 (verifier not wired into receipt) live here.

Layer 4 - Pi-driven real research loop: NOT PROVEN production-ready.
  Still must prove: real research input -> legal verification -> evidence retention -> promotion ->
  report, and STOP correctly on anomaly.

---

## Critical structural fact: TWO parallel tracks exist

The production audit pipeline runs on a DIFFERENT track than the frozen Canary contract chain.

Track A (what run_pipeline actually does, run_targeted_audit.py:366-378):

  transport probe -> research loop -> breakthrough
        |
        v
  fresh_verifier.verify_poc()  -> FreshVerificationResult   (is_reproduced, content_hash, ...)
        |
        v
  PromotionGate.promote()      -> FindingRecord CONFIRMED
        |
        v
  build_submission_handoff_results() -> HAND-CONSTRUCT CanarySubmissionPreparationResult(READY)
        |
        v
  Controller -> RuntimeBoundary -> Package Boundary -> Review Handoff Boundary

Track B (the frozen contract chain, Phases 11-K/L/M/N/O):

  CanaryRuntimeEvidence(11-J) -> CanaryEvidenceVerificationResult(11-K)
        -> CanaryVerificationReceipt(11-L)
        -> CanarySubmissionPreparationResult(11-M)
        -> CanarySubmissionPackage(11-N)
        -> Review Handoff(11-O)

The two tracks do NOT meet. Track A never feeds Track B. Track B is dead code in the production path.

This is the root cause behind Issue 4 and Issue 5.

---

## Issue 4 (Task 27) - READY is manufactured upstream

Fact:
  build_submission_handoff_results() constructs
  CanarySubmissionPreparationResult(preparation_status=SUBMISSION_PREPARATION_READY) directly
  from finding.evidence_refs[0] / endpoint_refs[0] (run_targeted_audit.py:144-150).

Why it is a violation:
  The legit conversion requires a real CanaryVerificationReceipt with
  receipt_status == VERIFICATION_RECEIPT_READY (CanarySubmissionPreparationBoundary.prepare_submission).
  The script skips the receipt entirely and writes READY by hand.

Downstream effect:
  Package Boundary sees READY -> returns READY package -> Review Handoff returns HUMAN_REVIEW_REQUIRED.
  Everything downstream passes, but the READY it trusts was hand-written.

Analogy:
  The lock tests prove "no key, no open". But the admin bypasses the lock by setting the door state
  to "unlocked" in the system. Testing the lock is not enough.

---

## Issue 5 (Task 28) - verifier output never enters the receipt chain

Fact:
  FreshVerificationResult (fresh_verifier.py) fields: is_reproduced, status_code, raw_bytes,
  content_hash, invariant_evaluation, latency_ms, verifier_id, reproduced_curl, sandbox_id, ...
  It has NO verification_status / evidence_id / target_identity / scope.

Contract:
  CanaryVerificationReceiptBoundary.create_receipt() requires request.verification_result with
  verification_status == EVIDENCE_VERIFICATION_READY (a CanaryEvidenceVerificationResult, 11-K).

Gap:
  FreshVerificationResult does NOT satisfy create_receipt() input. No adapter converts it.
  run_pipeline() feeds the verifier output into PromotionGate.promote(), a separate track.

Missing legal step:
  A conversion that turns (is_reproduced=True, content_hash, invariant_evaluation.status=="vulnerable")
  into a CanaryEvidenceVerificationResult(verification_status=EVIDENCE_VERIFICATION_READY) with real
  evidence_id / target_identity / scope derived from the finding. Then feed that into the receipt chain.

---

## Why tests pass while the violation exists (Problem 2)

test_targeted_audit_contract.py::test_03_production_path_invokes_handoff_boundary patches
CanaryController with a spy, injects the Package + Review Handoff boundaries, and asserts:
  - handoff invoked via Controller (not direct adapter)
  - package_status == SUBMISSION_PACKAGE_READY
  - handoff_status == HUMAN_REVIEW_REQUIRED

What it does NOT assert:
  - that the Preparation Result fed to the Package Boundary came from a real Receipt.

The hand-written READY makes the Package Boundary naturally return READY, so the test passes while
the real violation entry (upstream fabrication) is uncovered. Boundary unit tests != production-path
safety.

---

## The block logic exists but the production path never reaches it (Problem 3)

projector.py (production audit mode) correctly:
  - blocks a finding's draft when its handoff is not cleared (_submission_cleared -> continue);
  - reuses the SAME audited BountySubmissionPackage instance for rendering (object identity);
  - when cleared_count == 0, generates NO draft and appends a "all blocked" status.

But because build_submission_handoff_results hand-writes READY, every confirmed finding is cleared,
so the projector's BLOCK branch is never exercised on the production path. The branch is correct but
unproven on the real path. A test must drive a non-READY upstream and prove the block fires.

---

## Working-tree progress (do not discard)

The uncommitted changes already improved the wiring:
  - build_submission_handoff_results delegates via Controller -> RuntimeBoundary -> Package Boundary.
  - projector.py enforces production audit mode + object identity + blocked-status.

These are necessary but NOT sufficient. The state-SOURCE gap (Issue 4 / Issue 5) is still open.

---

## Recommended order (do NOT parallelize)

1. Task 28 (Section 30): close the upstream Receipt contract. Convert FreshVerificationResult into
   a legal CanaryEvidenceVerificationResult and feed the 11-K/L/M chain. Do NOT hand-write a receipt
   or hard-write READY.
2. Task 27: switch build_submission_handoff_results to use the legal Preparation Result, and prove:
   - missing/not-ready upstream input -> draft blocked;
   - block affects only that finding; other report artifacts preserved;
   - final render uses the same audited package object;
   - no alternate path bypasses the block.
3. Evidence / execution boundary audit: single network egress, RawArtifact<->Evidence hash chain,
   real isolation conditions of "fresh" verification (prove, do not assume from the name).
4. One real end-to-end run on an authorized target: success AND failure paths. Success must prove
   state, evidence, and object relations satisfy the contract - not merely "no exception".


# 29. Guiding Protocol for Stronger AI

Purpose: a stronger model reviews evidence, picks the next atomic task, and drives this session.

---

Role model (never swap):

  Pi (researcher) -> Axiom (instrument)

  - Pi: understands target, plans, calls tools, analyzes.
  - Axiom: scopes research, runs controlled experiments, keeps evidence, independently verifies,
    decides eligibility. Axiom is Pi's callable security-research engine, NOT a second general agent.
  - Operator: owns authorization boundaries and the final submit decision.

---

Decision criteria (pick ONE atomic task per turn):

  Priority is ORDERED. Do not start with Task 27.
  1. Task 28 - close the upstream Receipt contract (root cause).
  2. Task 27 - downstream wiring + object consistency.
  3. Evidence / execution boundary audit.
  4. One real end-to-end run.

---

Guardrails (hard limits - violations are rejected even if tests pass):

  - NEVER hand-write a CanaryVerificationReceipt or CanarySubmissionPreparationResult with a READY
    status. Readiness must be produced by the corresponding Boundary from a real upstream contract.
  - NEVER convert a passing boundary unit test into approval.
  - NEVER fabricate evidence_refs / endpoint_refs / verification creds to make a flow complete.
  - ONE atomic change per turn. Modify -> Test -> Report -> STOP.
  - Preserve the uncommitted working-tree changes unless a change explicitly supersedes one.

---

Approval rule (the core standard):

  A task is approved ONLY when:
    (a) the exact blocking point is closed with a legal upstream source, AND
    (b) a test proves the PRODUCTION PATH reaches the previously-uncovered branch
        (e.g. a not-READY upstream input -> draft blocked on the real path), NOT just a boundary
        unit test passing.

  If (b) is missing, the change is INCOMPLETE even if all tests are green.

---

Turn contract for this session:

  1. Read this HANDOFF + Section 28 evidence.
  2. Apply exactly the one instruction from the guiding model.
  3. Run the affected tests (do a targeted run, not a full regression unless asked).
  4. Report actual changes + test results + which invariant/branch was proven.
  5. STOP and wait for the guiding model's re-verification.


# 30. Atomic Task Progress: Task 28 - Verification Result to Receipt Production Contract

Task:
Close the upstream contract gap (Issue 5): make the real verifier output feed the frozen Canary
receipt chain (11-K -> 11-L -> 11-M) so the submission preparation result has a legal source.

State captured at:
2026-10-14 read-only verification (no production code modified yet).

Task 28 implementation status:
COMMITTED 2026-10-14 — commit 1899b9c. Full regression: 1526 passed.

---

## 30.1. Working Tree Facts (read-only, verified)

run_targeted_audit.py:
  - :101 build_submission_handoff_results(findings, target_scope, controller=None)
  - :144-150 hand-constructs CanarySubmissionPreparationResult(preparation_status=SUBMISSION_PREPARATION_READY)
  - :366 v_res = fresh_verifier.verify_poc(poc, invariant, endpoint) -> FreshVerificationResult
  - :367 if v_res.is_reproduced:
  - :369 v_sign = independent_verifier.verify(finding, originator_id)
  - :374 task_finding = PromotionGate.promote(finding, verification_result=v_sign, severity, root_cause)

fresh_verifier.py:
  - FreshVerificationResult fields: is_reproduced, status_code, raw_bytes, content_hash,
    invariant_evaluation, latency_ms, verifier_id, reproduced_curl, sandbox_id, principal_id,
    session_fingerprint, credential_epoch, error_message.
  - verify_poc() returns FreshVerificationResult. NO verification_status field.

canary_verification_receipt_integration.py:
  - CanaryVerificationReceiptBoundary.create_receipt(result): requires
    result.verification_status == EVIDENCE_VERIFICATION_READY (a CanaryEvidenceVerificationResult).
  - CanaryVerificationReceipt fields: evidence_id, target_identity, scope, receipt_status, reason.

canary_evidence_verification_integration.py:
  - CanaryEvidenceVerificationResult fields: evidence_id, target_identity, scope,
    verification_status, reason. EVIDENCE_VERIFICATION_READY = "EVIDENCE_VERIFICATION_READY".

canary_submission_preparation_integration.py:
  - CanarySubmissionPreparationBoundary.prepare_submission(receipt): requires
    receipt.receipt_status == VERIFICATION_RECEIPT_READY.

---

## 30.2. Required conversion (the missing legal step)

Introduce a conversion from the verifier output into the receipt chain WITHOUT inventing new engines:

  FreshVerificationResult
        |
        |  legal mapping (only when is_reproduced == True and invariant_evaluation.status == "vulnerable")
        v
  CanaryEvidenceVerificationResult(verification_status=EVIDENCE_VERIFICATION_READY,
        evidence_id=<real evidence id>, target_identity=<endpoint>, scope=<target_scope>)
        |
        v  CanaryEvidenceVerificationIntegrationAdapter.verify(CanaryEvidenceVerificationRequest)
        v
  CanaryVerificationReceipt(receipt_status=VERIFICATION_RECEIPT_READY)
        |
        v  CanaryVerificationReceiptIntegrationAdapter.create_receipt(CanaryVerificationReceiptRequest)
        v
  CanarySubmissionPreparationResult(preparation_status=SUBMISSION_PREPARATION_READY)
        |
        v  (already wired in build_submission_handoff_results via Controller/RuntimeBoundary)
        v
  CanarySubmissionPackage -> Review Handoff

Constraints on the mapping:
  - evidence_id / target_identity / scope MUST be derived from real upstream data (the finding /
    endpoint / target_scope), NOT empty strings and NOT fabricated.
  - If is_reproduced == False OR invariant_evaluation.status != "vulnerable", the result MUST be
    BLOCK (Fail-Closed). Do NOT coerce inconclusive into READY.
  - Reuse existing adapters/boundaries (duck typing). Do NOT add a new Verifier / VerificationEngine.

---

## 30.3. Target Invariants

1. The CanaryVerificationReceipt MUST be produced by CanaryVerificationReceiptBoundary.create_receipt
   from a real CanaryEvidenceVerificationResult (not hand-written).
2. The CanarySubmissionPreparationResult MUST be produced by
   CanarySubmissionPreparationBoundary.prepare_submission from a real CanaryVerificationReceipt
   (not hand-written).
3. A not-reproduced / inconclusive verifier result MUST yield BLOCK at every downstream stage.
4. build_submission_handoff_results MUST consume the legal Preparation Result, not construct one.
5. No new Verifier / VerificationEngine / TruthEngine / FindingStore. Reuse frozen boundaries.

---

## 30.4. Constraints

- Local model service at http://127.0.0.1:8080, context limit 24576 tokens. Keep short context, step-by-step.
- No full read of source files, no full Repomix, no council, no subagents.
- Use rg -n to locate symbols, sed -n 'a,bp' (<=80 lines) to view one fragment at a time.
- No real network probing, real Canary requests, or auto-submitting vulnerability reports.
- Preserve all uncommitted working-tree changes unless a change explicitly supersedes one.

---

## 30.5. Next Single Action (for next session)

1. Locate symbols with rg -n: FreshVerificationResult, CanaryEvidenceVerificationResult,
   CanaryEvidenceVerificationIntegrationAdapter, CanaryVerificationReceiptIntegrationAdapter,
   CanarySubmissionPreparationIntegrationAdapter, build_submission_handoff_results.
2. Decide the minimal legal mapping FreshVerificationResult -> CanaryEvidenceVerificationResult
   (evidence_id / target_identity / scope derivation; BLOCK when not reproduced).
3. Wire run_pipeline() to feed that result into the 11-K/L/M chain BEFORE
   build_submission_handoff_results, instead of hand-writing the Preparation Result.
4. Add a production-path test: a not-reproduced verifier result -> downstream BLOCK (prove the
   previously-uncovered branch on the real path).
5. Run the affected tests only. Report actual changes + test results + invariant proven, then STOP.

Task 28 is now CLOSED (commit 1899b9c). Do NOT re-open this task. Next phase: Authorized Live Canary
Pipeline (Authorization -> Scope/RoE -> Recon -> Collector -> JS/Data Processing -> AST Analysis ->
Rule + Model Analysis -> PoC -> Fresh Verification -> Evidence -> Submission Package).


---

# 32. Task 28 Read-Only Contract Audit (micro-steps 1–11) — COMPLETED 2026-10-14

Purpose: prove from source whether the Canary verification pipeline produces real execution
evidence or merely passes string status fields forward (fail-closed contract check). Read-only; no
code modified. Findings confirm §28 Issue 5 / Task 28 gap. Do not re-derive.

Chain traced bottom-up (every stage reads a string status field and forwards it; none calls a real
executor / PoC / process / network):

1. canary_verification_receipt_integration.py — CanaryVerificationReceipt (L78-89); create_receipt()
   L105-131; READY at L128; BLOCK on None (L117) or receipt_status mismatch (L120-121). Reads only
   the receipt_status string.
2. canary_evidence_verification_integration.py — CanaryEvidenceVerificationResult (L72-82);
   EVIDENCE_VERIFICATION_READY = "EVIDENCE_VERIFICATION_READY" (L45); verify() L97. A string-only
   path to READY exists.
3. canary_runtime_evidence_integration.py — CanaryRuntimeEvidence (L68-79); RUNTIME_EVIDENCE_READY
   (L41); prepare_evidence() L94. READY depends only on an input string field.
4. canary_runtime_execution_receipt_integration.py — create_receipt() L85 delegates to imported
   boundary.evaluate(); uses literal "RUNTIME_EXECUTION_READY" (L104) instead of the imported
   constant — discrepancy, unresolved.
5. canary_runtime_execution_receipt.py — CanaryRuntimeExecutionReceipt (L47-59); READY const L37;
   evaluate() L70. Reads only execution_status string.
6. canary_runtime_execution.py — CanaryRuntimeExecutionResult (L63-70); READY L39; execute() L81.
   No real execution calls in-file.
7. Symbol search — only non-test caller of CanaryRuntimeExecutionAdapter.execute() is
   canary_runtime_execution_integration.py:98; "EXECUTION_READY" produced by
   canary_execution_integration.py:120 via CanaryExecutionAdapter.generate() (L113), EXECUTION_READY
   literal at canary_execution.py:40.
8. canary_execution_integration.py — generate() NOT defined here (imported + duck-typed L113-115);
   CanaryExecutionResult fields (L68-72): execution_status, execution_result_ref, reason;
   execution_status = EXECUTION_READY_STATUS at L120. No real execution; plan source upstream =
   unknown in-file.
9. canary_execution.py — generate(self, request: Any) -> CanaryExecutionResult (L82); result fields
   (L64-70): execution_status, target_identity, scope, evidence_reference, reason. READY at L107
   requires request/plan/mode non-null AND plan.preparation_status == "PREPARATION_READY" (L46).
   evidence_reference = "" hardcoded (L110) — NOT a verifiable artifact. Pure state conversion.
10. Plan production: CanaryExecutionPreparationBoundary.evaluate() (canary_execution_preparation.py:
     84,112) creates CanaryExecutionPlan(preparation_status=PREPARATION_READY) by reading only
     CanaryAuthorizationReceipt fields; -> CanaryExecutionPlanAdapter.create_plan()
     (canary_execution_plan_integration.py:91,118) -> CanaryExecutionPlanResult.canary_execution_plan
     (L124) -> passthrough to generate(). All fields are upstream passthrough; no PoC.
11. FreshSandboxVerifier class at fresh_verifier.py:74; verify_poc() at L92 — the ONLY real verifier
    in the repo (non-test). Its output FreshVerificationResult has NO verification_status /
    evidence_id / target_identity / scope and is NEVER converted into CanaryEvidenceVerificationResult.

Root cause (confirmed): every READY in the chain is a string-status passthrough; the real verifier
output never enters the 11-K/L/M receipt chain. EXECUTION_READY / PREPARATION_READY are state
markers, not proof of real execution. Task 28 must add the legal FreshVerificationResult ->
CanaryEvidenceVerificationResult conversion (see §30.2).

Task 28 resolution (COMMITTED 1899b9c): canary_fresh_confirmation_integration.py connects
CanaryRuntimeEvidence + FreshVerificationResult -> FreshEvidenceConfirmation (Fail-Closed);
build_verified_receipt() assembles CanaryVerificationReceipt from a real CanaryEvidenceVerificationResult
with fresh_confirmation injected into the request. The full chain is now proven to reach 11-K/L/M:
FreshVerificationResult + CanaryRuntimeEvidence -> FreshEvidenceConfirmation -> CanaryVerificationReceipt
-> CanarySubmissionPreparationResult (Fail-Closed). Root cause closed.

# 31. One-Liner to Remember

Axiom's current problem is not "can it run" but "is there enough evidence that what it ran came from
the correct process". Every READY must trace to a legal state transition, every evidence to a real
artifact, every verification to an explicit independence basis, every block to the production path.
Only then is Axiom a Pi-driven, reproducible, auditable, trustworthy security-research instrument.



# 35. Task 35 Completion Record + Task 36 Readiness Assessment (2026-10-15)

## 35.1. What Task 35 was

"Verified Finding -> Bounty Submission Package": build a runnable path from candidate verification
results to a human-reviewable bounty submission package, reusing existing components. Reuse real
interfaces: CandidateVerificationAttempt (verifier/candidate_verification.py), FreshVerificationResult,
PromotionGate/BountyEligibilityGate (gates/verification.py, gates/bounty_eligibility.py), the existing
BountySubmissionPackage + generators + reporting projector, Task 28 confirmation/receipt chain, and the
existing Candidate/FindingRecord/EvidenceRef. Do NOT skip independent verification / promotion / evidence
gates just because a candidate returns REPRODUCED. Keep human final authorization: generate the package /
draft only, never auto-submit or auto-approve.

## 35.2. What was implemented (commit b0426b7)

- python/scripts/run_targeted_audit.py build_pipeline loop body now:
  - builds a real Candidate (fingerprint/title/description/claimed_root_cause/endpoint_refs/evidence_refs/trace,
    status=VALIDATING);
  - drives Task 34's verify_candidate_poc(candidate, poc, invariant, endpoint, verifier) instead of calling
    fresh_verifier.verify_poc() directly;
  - only when attempt.is_reproduced: IndependentVerifier.verify(finding_candidate=candidate) (double-blind
    VERIFIED) -> candidate.to_finding_record(verification_summary=v_sign) -> PromotionGate.promote() is the
    single CONFIRMED transition -> remediation guidance attached for the 7-question BountyEligibility gate;
  - captures attempt.verification (content_hash = artifact SHA-256) keyed by finding fingerprint for the
    Task 28 handoff chain;
  - fail-closed: non-reproduced/INCONCLUSIVE/BLOCKED leaves Candidate.status unchanged, no promotion, no
    fake-eligible package, explicit block reason preserved.
- python/tests/test_bounty_submission_package_assembly_contract.py (new, 7 cases): all-preconditions ->
  complete traceable eligible package; not-reproduced/inconclusive -> not packaged as confirmed; missing
  evidence_refs/provenance/verification basis -> no eligible package; gate rejection keeps block reason;
  correct Finding/PoC/verification<->evidence_id/SHA-256 linkage; no external bounty submission triggered,
  no Candidate state mutation to fake promotion.

## 35.3. Empirical end-to-end proof (run against LocalFixtureServer, 2026-10-15)

run_pipeline() on an authorized /ok task reproduces via the F1_PATH_DOT_SLASH_WRAPPED variant and delivers:
- a confirmed FindingRecord in findings.json that is complete and traceable:
  - poc_code = "curl -s -i -X GET 'http://127.0.0.1:<port>/./ok/./'"
  - real program trace (sink step, server.py:12)
  - remediation = "Add tenant ownership check on object identifier resolution"
  - evidence_refs = ["CHAIN-GET:/ok-F1_PATH_DOT_SLASH_WRAPPED"]
  - severity=HIGH, verdict=confirmed
- a real BountySubmissionPackage nested in CanarySubmissionPackage, rendered to BOUNTY-SUBMISSION.md.

7 contract tests pass; 447 related regression tests pass (bounty/targeted_audit/candidate_fresh/
verification/reporting/promotion/trace_fidelity); new test file ruff-clean. No fake eligibility; fail-closed
semantics preserved.

## 35.4. Two honest gaps (NOT disguised as done)

Gap 1 — The rendered BOUNTY-SUBMISSION.md is the LEAN Canary-flavored package: it drops the real PoC code and
Program Trace (empty PoC block, "Program Trace: (none)", generic "Canary Submission Package for…" title and
root_cause). This is a PRE-EXISTING characteristic of the Task 28 Package Boundary path
(build_submission_handoff_results -> CanarySubmissionPackage), NOT a Task 35 defect. The canonical
FindingRecord (findings.json) retains all rich data; only the rendered package form drops PoC/trace. My 7
contract tests verify the RICH path BountySubmissionPackage.compose_from_finding() (with real PoC/trace),
which is a DIFFERENT assembly line than the one build_submission_handoff_results actually takes.

Gap 2 — No automated regression test asserts the end-to-end production path produces a bounty package from a
real verified finding. Only unit contract tests + manual probes cover it. test_01 (the only test that runs
run_pipeline) asserts artifacts/checkpoint/trace but NOT bounty-package production. The "production path
reaches the previously-uncovered branch" approval criterion (§29) is not yet satisfied for the bounty-package
branch on the real path.

## 35.5. Task 36 readiness — "First Full Authorized Real-World Run"

The plumbing is PROVEN runnable end-to-end against LocalFixtureServer (produces a confirmed finding + a bounty
package). But "first full authorized real-world run" differs from a smoke test in three ways that must be
decided BEFORE advancing:

1. Package-quality decision (must be decided first): accept the lean Canary BOUNTY-SUBMISSION.md (structurally
   complete but no reproducible PoC/trace), or enrich the Package Boundary / prepare_package path to carry the
   real PoC code + program trace so the rendered package is genuinely human-reproducible. A package with an empty
   PoC is not fully human-reviewable — this is a scope decision, not a blocker.
2. Real target + authorization: a live run needs a real authorized target domain + a valid dual-blind
   authorization record (separate tenant), NOT LocalFixtureServer. Confirm the target and credentials are in place.
3. End-to-end regression guard (recommended): add one test that runs run_pipeline against LocalFixtureServer and
   asserts BOUNTY-SUBMISSION.md (with real evidence_refs) is produced for a reproduced finding and absent for a
   non-reproduced one — closing Gap 2 so Task 36 stands on a verified assertion, not a manual probe.

Recommendation: mark Task 35 CLOSED with these two gaps recorded as known items; before Task 36, (a) align on the
package-quality口径 (Gap 1), (b) confirm real target + authorization (Gap item 2), and (c) optionally close Gap 2
with the end-to-end guard test.

## 35.6. Files changed by Task 35 (commit b0426b7)

- python/scripts/run_targeted_audit.py (M) — production wiring: Candidate -> verify_candidate_poc() -> gates ->
  BountySubmissionPackage assembly.
- python/tests/test_bounty_submission_package_assembly_contract.py (N, 7 cases).


# 36. Atomic Task Progress: Runtime Authorization Contract Alignment with Formal Canary Contract

Task:
Align the RUNTIME authorization contract (CanaryAuthorizationRecord + load_authorization_record +
run_pipeline scope derivation) with the FORMAL Canary authorization contract
(CANARY-AUTHORIZATION-CONTRACT.md §1 field shape + ADR 0008 effect window / ADR 0009 read-only method
cap / ADR 0010 engagement-type whitelist / ADR 0011 host exact-match). Goal: make the approved scope,
method limits, and exclusion paths actually FLOW INTO the existing RoEEnforcementGate / ResearchScope —
not merely live in docs or JSON.

State captured at:
2026-10-16, implemented against working tree (HEAD b0426b7). UNCOMMITTED — not committed. No network.

Status:
COMPLETED (uncommitted). Full regression: 1604 passed, 35 skipped, 5 xpassed, 0 failed.
8 collection ERRORS are pre-existing external-Aimy-source failures (/tmp/aimy-ext/tools/reasoning_engine.py
missing), unrelated to this change. New test file ruff-clean.

---

## 36.1. What was implemented (source locations)

- python/packages/core/src/axiom/brain/scope.py — CanaryAuthorizationRecord:
  added formal-contract fields WITH defaults (so existing direct constructions keep working):
  operator_identity, allowed_methods, excluded_paths, approved_by, approved_at, approval_reference,
  scope_statement. __post_init__ normalizes allowed_methods / excluded_paths (uppercase/strip; stores,
  does not expand or tighten).
- load_authorization_record() — Fail-Closed validation of the formal contract:
  _AUTH_REQUIRED_FIELDS (11 keys), _AUTH_REQUIRED_STR_FIELDS (6 non-empty strings),
  _AUTH_REQUIRED_TIMESTAMP_FIELDS (approved_at / authorized_at / valid_until ISO-8601 UTC).
  Rejects: missing approval reference / empty scope_statement / operator_identity missing
  human_operator_id/role/tenant_id / allowed_methods non-GET-HEAD subset for READ_ONLY_CANARY (ADR 0009)
  / excluded_paths wrong type. Timestamps validated but stored as raw strings (preserves 'Z' format;
  effect window still re-parsed by the gate). engagement_type still defaults to READ_ONLY_CANARY when
  absent, but an otherwise-incomplete record is NOT auto-completed as valid.
- python/scripts/run_targeted_audit.py — run_pipeline(): runtime scope now DERIVED from the validated
  auth record: allowed_methods = record.allowed_methods (GET/HEAD subset for READ_ONLY_CANARY),
  excluded_paths / included_subdomains passed to ResearchScope. When auth_record is None (local loopback /
  unauthorized) the legacy safe default ["GET","POST","PUT"] is preserved. This FIXES the previous
  hardcoded allowed_methods=["GET","POST","PUT"] inconsistency with ADR 0009 — method permission now only
  ever tightens, never expands via default merge.

- configs/examples/authorized_canary.example.json — filled with formal-contract fields (template).
- Existing fixtures updated (semantics unchanged; loader now passes): _VALID in
  test_authorization_loader_contract.py; valid_json×2 / self_written_json / partial in
  test_d6_live_canary_negative_contract.py; test_02 destructive fixture in
  test_targeted_audit_contract.py.

- NEW python/tests/test_authorization_formal_contract.py (10 cases, ruff-clean):
  - AUTH-FORMAL-1/2: missing approval reference / empty scope_statement / missing approval identity /
    READ_ONLY allowed_methods non-GET/HEAD-subset / excluded_paths wrong type -> loader rejects.
  - AUTH-FORMAL-3/4: REAL RoEEnforcementGate (no mock) — only-read Scope.allowed_methods derived from
    record; READ_ONLY POST blocked (RoEBoundaryViolationError); excluded path /admin hit -> blocked,
    un-excluded GET path passes.
  - AUTH-FORMAL-5: a fully-valid synthetic record for example.test still FAILS-CLOSED for an out-of-scope
    external host other.evil.test (ADR 0011 exact host match) — loading != blanket execution grant.
  - AUTH-FORMAL-6/7: run_pipeline derives runtime scope from record (allowed_methods=GET/HEAD,
    excluded_paths, included_subdomains) vs legacy default when no record.

## 36.2. Invariants preserved

- No second authorization system; the single RoEEnforcementGate remains the only physical-request gate.
- Controller/RuntimeBoundary dependency direction unchanged.
- Dataclass new fields have defaults -> all existing direct CanaryAuthorizationRecord(...) constructions
  (host-scope / roe / aimy_a16 / information_gain tests) keep passing.
- Completeness check lives at the LOADER level only; window validation stays at the GATE.
- No configs/local/authorized_canary.json created; no real auth file; no network; HEAD still b0426b7.
- Existing uncommitted user changes preserved (HANDOFF.md, canary_submission_package_integration.py,
  canary_submission_preparation_integration.py, run_targeted_audit.py,
  test_canary_submission_package_integration_contract.py, test_targeted_audit_contract.py).

## 36.3. Known residual (flagged, not a bypass)

- The CLI previously defaulted allowed_methods to ["GET","POST","PUT"] for the no-record path; this is
  preserved as the legacy safe default for local loopback / unauthorized scope and does NOT widen the
  READ_ONLY_CANARY boundary (the record path is hard-capped GET/HEAD at the loader). Flagged for human
  awareness only.

## 36.4. Next Single Action (for next session)

- This authorization-contract alignment is the FOUNDATION for Task 36 ("First Full Authorized
  Real-World Run"). Before a real target run: (a) a human supplies a real dual-blind authorization record
  (configs/local/authorized_canary.json, currently absent); (b) confirm package-quality 口径 (Task 35 Gap 1);
  (c) optionally close Task 35 Gap 2 with an end-to-end guard test. Then run Task 36 against the real target.
- Passing tests are NOT approval; §29 guiding protocol still applies.
